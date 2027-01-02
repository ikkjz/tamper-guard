# -*- coding: utf-8 -*-
"""Tamper Guard 在线补丁中心 + 在线更新 + 首次使用隐私协议（纯 Python 标准库）。

能力：
1. 隐私协议：首次使用未同意时面板锁定，同意后版本/time 落 meta 表并写审计。
2. 在线补丁：从 GitHub 仓库指定目录拉取 .diff / .patch，SHA256 校验、纯标准库
   unified diff 预检、自动备份、应用、逐文件回滚；目标路径严格白名单防穿越。
3. 在线更新：检查 GitHub Release / main 分支最新提交，下载源码包、备份当前插件、
   同步源码并按顺序重放增量补丁链，最后 self-seal 与可选重启；支持一键回滚备份。
4. 所有配置受原 config.json 的 HMAC 签名保护；可选 GitHub Token 用机器密钥加密存储。
"""
import base64
import datetime
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

PRIVACY_VERSION = '1.0'
PRIVACY_TITLE = 'Tamper Guard 隐私与使用协议'
PRIVACY_TEXT = """欢迎使用 Tamper Guard（以下简称「本插件」）。首次使用请先阅读并同意以下条款：

一、本地数据处理
1. 本插件运行在你的服务器本地，用于保护网站文件与数据库。它会读取受保护目录的文件路径、内容哈希、进程/用户/命令等溯源信息，并将告警、基线、审计链与邮件发送记录保存在你自己的服务器本地 SQLite 数据库中。
2. 为检测 Webshell 与内容挂马，插件会在本地计算哈希、扫描文件内容；不会把你的网站源码、数据库业务内容或文件内容自动上传到任何第三方服务器。
3. 若你启用「邮件提醒」，SMTP 账号与密码/授权码会经本机机器密钥加密后保存在本地 config.json 中，面板接口不会回传明文或密文；邮件仅发往你自行填写的收件人。
4. 若你启用「数据库防篡改」，数据库连接密码同样经本机机器密钥加密保存，SQL 代理只监听本机回环地址，不接触也不保存数据库密码。

二、在线更新与补丁功能
1. 「在线更新 / 补丁中心」为可选功能，会向你配置的 GitHub 仓库发起只读 HTTPS 请求，用于检查版本、拉取 .diff/.patch 补丁与源码包。
2. 该过程仅传输仓库地址、分支、补丁目录与（可选）你填写的 GitHub Token；不会上传服务器文件、网站内容或数据库数据。
3. 打补丁与在线更新前会自动备份被修改的文件或整个插件目录到本机数据目录，你可以随时回滚；GitHub Token 使用本机机器密钥加密保存，接口不回传明文或密文。
4. 如不需要在线功能，可在「在线更新」页关闭或直接使用离线包升级，不影响本地防护运行。

三、使用责任
1. 本插件用于保护你自己管理的服务器；启用前置拦截、自动恢复与数据库 SQL 代理前，建议先做好网站与数据库备份，并在业务低峰验证规则。
2. 请妥善保管本机 HMAC 密钥、SMTP 授权码与 GitHub Token；密钥丢失会导致加密配置无法解密。

四、协议更新
本协议如有变更，会在插件升级后重新提示确认。点击「我已阅读并同意」即表示你已阅读并接受上述条款。"""

DEFAULT_REPO = 'ikkjz/tamper-guard'
DEFAULT_BRANCH = 'main'
DEFAULT_PATCH_DIR = 'prehook_upgrade/patches'
_API_BASE = 'https://api.github.com'
_CLOUDFLARE = 'https://codeload.github.com'

# 仅允许补丁修改插件目录内的以下路径（相对路径，禁止 .. 与绝对路径）
_ALLOWED_EXACT = {
    'tg_core.py', 'tamper_guard_main.py', 'tamper_daemon.py', 'index.html', 'tg_ctl.py',
    'info.json', 'install.sh', 'uninstall.sh', 'prehook_panel_api.py', 'db_guard_panel_api.py',
    'mail_notify_api.py', 'online_center_api.py', 'mail_notify.py', 'online_update.py', 'update_cli.py',
}
_ALLOWED_PREFIX = (
    'static/', 'prehook_kit/', 'prehook/', 'db_guard/', 'rules/', 'tests/', 'docs/',
)
_UPGRADE_CHAIN = (
    'apply_upgrade.py', 'apply_dbg_upgrade.py', 'apply_mail_upgrade.py', 'apply_online_upgrade.py',
)

ONLINE_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(
    k TEXT PRIMARY KEY,
    v TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS online_patch_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    patch_name TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    backup_dir TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS online_update_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    action TEXT NOT NULL DEFAULT '',
    ref TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    backup_path TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_online_patch_ts ON online_patch_logs(ts);
CREATE INDEX IF NOT EXISTS idx_online_update_ts ON online_update_logs(ts);
"""


def _core():
    import tg_core
    return tg_core


def default_online_config():
    return {
        'online_enabled': True,
        'online_repo': DEFAULT_REPO,
        'online_branch': DEFAULT_BRANCH,
        'online_patch_dir': DEFAULT_PATCH_DIR,
        'online_token_enc': '',
        'online_auto_check': False,
    }


def merge_online_config(cfg):
    out = default_online_config()
    if isinstance(cfg, dict):
        for k in out:
            if k in cfg and cfg[k] is not None:
                out[k] = cfg[k]
    return out


def apply_defaults_to_config(cfg):
    if isinstance(cfg, dict):
        for k, v in default_online_config().items():
            cfg.setdefault(k, v)
    return cfg


# ---------------------------------------------------------------------------
# Token 加密（机器密钥，域分离 Encrypt-then-MAC）
# ---------------------------------------------------------------------------

def _machine_key(core_mod=None):
    cm = core_mod or _core()
    try:
        k = cm.read_key()
        if k:
            return k.encode('utf-8') if isinstance(k, str) else k
    except Exception:
        pass
    return None


def _keystream(enc_key, nonce, length):
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hmac.new(enc_key, nonce + str(ctr).encode('ascii'), hashlib.sha256).digest())
        ctr += 1
    return bytes(out[:length])


def encrypt_token(plain, core_mod=None):
    if not plain:
        return ''
    key = _machine_key(core_mod)
    if not key:
        raise RuntimeError('机器密钥不可用，无法安全保存 GitHub Token')
    enc = hmac.new(key, b'tg-online-enc-v1', hashlib.sha256).digest()
    mac = hmac.new(key, b'tg-online-mac-v1', hashlib.sha256).digest()
    data = str(plain).encode('utf-8')
    nonce = os.urandom(16)
    ct = bytes(a ^ b for a, b in zip(data, _keystream(enc, nonce, len(data))))
    tag = hmac.new(mac, nonce + ct, hashlib.sha256).digest()[:16]
    return 'v1:' + base64.b64encode(nonce + tag + ct).decode('ascii')


def decrypt_token(token, core_mod=None):
    if not token:
        return ''
    if not str(token).startswith('v1:'):
        raise ValueError('未知的在线 Token 密文格式')
    key = _machine_key(core_mod)
    if not key:
        raise RuntimeError('机器密钥不可用，无法解密 GitHub Token')
    enc = hmac.new(key, b'tg-online-enc-v1', hashlib.sha256).digest()
    mac = hmac.new(key, b'tg-online-mac-v1', hashlib.sha256).digest()
    raw = base64.b64decode(str(token)[3:].encode('ascii'))
    if len(raw) < 32:
        raise ValueError('密文长度异常')
    nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    if not hmac.compare_digest(tag, hmac.new(mac, nonce + ct, hashlib.sha256).digest()[:16]):
        raise ValueError('密文完整性校验失败')
    return bytes(a ^ b for a, b in zip(ct, _keystream(enc, nonce, len(ct)))).decode('utf-8')


def online_config_public(cfg):
    out = merge_online_config(cfg)
    out.pop('online_token_enc', None)
    out['has_token'] = bool((cfg or {}).get('online_token_enc'))
    return out


# ---------------------------------------------------------------------------
# 隐私协议状态
# ---------------------------------------------------------------------------

META_CONSENT_VERSION = 'privacy_consent_version'
META_CONSENT_AT = 'privacy_consent_at'


def migrate_online(con):
    for stmt in ONLINE_SCHEMA.strip().split(';'):
        s = stmt.strip()
        if s:
            con.execute(s)
    con.commit()


def privacy_state(core_mod=None):
    cm = core_mod or _core()
    con = cm.get_db()
    try:
        migrate_online(con)
        ver = str(cm.get_meta(con, META_CONSENT_VERSION, '') or '')
        at = str(cm.get_meta(con, META_CONSENT_AT, '') or '')
    finally:
        con.close()
    accepted = ver == PRIVACY_VERSION
    return {
        'accepted': accepted,
        'need_accept': not accepted,
        'version': PRIVACY_VERSION,
        'accepted_version': ver,
        'accepted_at': at,
        'title': PRIVACY_TITLE,
        'text': PRIVACY_TEXT,
    }


def accept_privacy(core_mod=None, version=None):
    ver = str(version or PRIVACY_VERSION)
    if ver != PRIVACY_VERSION:
        return False, '协议版本不匹配'
    cm = core_mod or _core()
    con = cm.get_db()
    try:
        migrate_online(con)
        cm.set_meta(con, META_CONSENT_VERSION, ver)
        cm.set_meta(con, META_CONSENT_AT, str(int(time.time())))
        try:
            cm.audit_append(con, 'privacy_accept', 'panel://privacy',
                            '用户已同意隐私协议 v%s' % ver, 'panel')
        except Exception:
            pass
    finally:
        con.close()
    return True, '已同意隐私协议 v%s' % ver


def log_online(con, table, **fields):
    cols = ', '.join(fields.keys())
    marks = ', '.join('?' for _ in fields)
    con.execute('INSERT INTO %s(%s) VALUES(%s)' % (table, cols, marks), list(fields.values()))
    con.commit()


# ---------------------------------------------------------------------------
# GitHub API 客户端
# ---------------------------------------------------------------------------

def validate_repo(repo):
    if not re.match(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$', str(repo or '')):
        raise ValueError('仓库格式应为 owner/repo')
    return str(repo).strip()


def validate_rel_path(path, allow_empty=False):
    p = str(path or '').strip().strip('/')
    if not p:
        if allow_empty:
            return ''
        raise ValueError('路径不能为空')
    if '..' in p.split('/') or p.startswith('/') or '\\' in p or ':' in p:
        raise ValueError('非法路径（禁止目录穿越或绝对路径）: %s' % path)
    return p


def safe_target_path(rel, plugin_dir):
    """把补丁中的目标路径限制在插件目录白名单内。"""
    p = validate_rel_path(rel)
    if p not in _ALLOWED_EXACT and not any(p.startswith(pre) for pre in _ALLOWED_PREFIX):
        raise ValueError('补丁目标不在允许修改的白名单内: %s' % p)
    full = os.path.abspath(os.path.join(plugin_dir, *p.split('/')))
    root = os.path.abspath(plugin_dir)
    if not (full == root or full.startswith(root + os.sep)):
        raise ValueError('补丁目标越出插件目录: %s' % p)
    return p, full


def _http_get(url, cfg=None, timeout=20, token=None):
    c = merge_online_config(cfg or {})
    headers = {'User-Agent': 'tamper-guard-online-center', 'Accept': 'application/vnd.github+json'}
    tok = token
    if tok is None and c.get('online_token_enc'):
        tok = decrypt_token(c['online_token_enc'])
    if tok:
        headers['Authorization'] = 'Bearer ' + tok
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read()
            return data.encode('utf-8') if isinstance(data, str) else data
    except urllib.error.HTTPError as e:
        body = e.read(400).decode('utf-8', 'replace')
        raise RuntimeError('GitHub 请求失败 HTTP %s: %s' % (e.code, body[:200]))


def _http_text(url, cfg=None, timeout=20):
    raw = _http_get(url, cfg, timeout=timeout)
    if isinstance(raw, str):
        return raw
    return raw.decode('utf-8', 'replace')


def github_api(path, cfg=None, timeout=20):
    c = merge_online_config(cfg or {})
    repo = validate_repo(c['online_repo'])
    url = '%s/repos/%s/%s' % (_API_BASE, repo, path.lstrip('/'))
    return json.loads(_http_text(url, c, timeout=timeout))


def list_patches(cfg=None, timeout=20):
    """列出 GitHub 仓库补丁目录中的 .diff / .patch 文件，并读取内容与 SHA256。"""
    c = merge_online_config(cfg or {})
    pdir = validate_rel_path(c['online_patch_dir'], allow_empty=True)
    branch = validate_rel_path(c['online_branch'])
    qs = '?ref=' + urllib.parse.quote(branch) if branch else ''
    path = 'contents/' + (pdir + '/' if pdir else '') + qs
    data = github_api(path, c, timeout=timeout)
    if isinstance(data, dict):
        raise RuntimeError('补丁目录不存在或不是目录: %s (%s)' % (c['online_patch_dir'], data.get('message', '')))
    out = []
    for item in data:
        if item.get('type') != 'file':
            continue
        name = item.get('name', '')
        if not name.lower().endswith(('.diff', '.patch')):
            continue
        item_path = item.get('path', '')
        try:
            content = get_patch_content(item_path, c, timeout=timeout, download_url=item.get('download_url'))
        except Exception as e:
            content = ''
            out.append({'name': name, 'path': item_path, 'sha': item.get('sha', ''),
                        'size': item.get('size', 0), 'error': str(e), 'content': ''})
            continue
        out.append({
            'name': name, 'path': item_path, 'sha': item.get('sha', ''),
            'size': item.get('size', 0),
            'sha256': hashlib.sha256(content.encode('utf-8')).hexdigest(),
            'download_url': item.get('download_url', ''),
            'content': content,
            'preview': '\n'.join(content.splitlines()[:12]),
        })
    return out


def get_patch_content(path, cfg=None, timeout=20, download_url=None):
    c = merge_online_config(cfg or {})
    validate_rel_path(path)
    if download_url:
        return _http_text(download_url, c, timeout=timeout)
    branch = validate_rel_path(c['online_branch'])
    qs = '?ref=' + urllib.parse.quote(branch) if branch else ''
    data = github_api('contents/' + path + qs, c, timeout=timeout)
    if data.get('encoding') == 'base64':
        return base64.b64decode(data['content']).decode('utf-8', 'replace')
    return _http_text(data['download_url'], c, timeout=timeout)


def check_update(cfg=None, local_version=None, core_mod=None, timeout=20):
    """优先查 Release，无 Release 则回退 main 分支最新提交。"""
    c = merge_online_config(cfg or {})
    cm = core_mod or _core()
    try:
        v = str(local_version or cm.VERSION)
    except Exception:
        v = '0.0.0'
    info = {'local_version': v, 'repo': c['online_repo'], 'channel': 'release', 'update_available': False}
    try:
        rel = github_api('releases/latest', c, timeout=timeout)
        tag = str(rel.get('tag_name') or '')
        info.update({
            'ref': tag, 'name': rel.get('name') or tag,
            'published_at': rel.get('published_at') or '',
            'notes': (rel.get('body') or '')[:3000],
            'html_url': rel.get('html_url') or '',
        })
        m = re.search(r'(\d+)\.(\d+)\.(\d+)', v)
        rm = re.search(r'(\d+)\.(\d+)\.(\d+)', tag)
        if m and rm:
            info['update_available'] = tuple(map(int, rm.groups())) > tuple(map(int, m.groups()))
        else:
            info['update_available'] = bool(tag) and tag != v
        return info
    except Exception as rel_err:
        info['channel'] = 'commit'
        info['release_note'] = str(rel_err)
    branch = validate_rel_path(c['online_branch'])
    commit = github_api('commits/' + (branch or 'main'), c, timeout=timeout)
    sha = commit.get('sha', '')
    con = cm.get_db()
    try:
        migrate_online(con)
        known = str(cm.get_meta(con, 'online_last_known_sha', '') or '')
    finally:
        con.close()
    info.update({
        'ref': branch or 'main', 'remote_sha': sha[:12], 'known_sha': known[:12],
        'name': (commit.get('commit', {}).get('message') or '').splitlines()[0][:160],
        'published_at': commit.get('commit', {}).get('committer', {}).get('date') or '',
        'html_url': 'https://github.com/%s/commit/%s' % (c['online_repo'], sha),
        'update_available': bool(sha[:12] and sha[:12] != known[:12]),
    })
    return info


# ---------------------------------------------------------------------------
# 纯标准库 unified diff 解析与应用
# ---------------------------------------------------------------------------

_HUNK_RE = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def parse_unified_diff(text):
    """返回 [{old_path, new_path, is_new, is_delete, hunks:[(old_start, old_lines, new_lines)]}]"""
    lines = str(text or '').replace('\r\n', '\n').replace('\r', '\n').split('\n')
    while lines and lines[-1] == '':
        lines.pop()
    files, cur = [], None
    i = 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith('--- '):
            old = ln[4:].strip()
            if old.startswith('a/'):
                old = old[2:]
            if old == '/dev/null':
                old = None
            if i + 1 < len(lines) and lines[i + 1].startswith('+++ '):
                new = lines[i + 1][4:].strip()
                if new.startswith('b/'):
                    new = new[2:]
                if new == '/dev/null':
                    new = None
                i += 2
                cur = {'old_path': old, 'new_path': new,
                       'is_new': old is None, 'is_delete': new is None, 'hunks': []}
                files.append(cur)
                continue
        if cur is not None:
            m = _HUNK_RE.match(ln)
            if m:
                old_start = int(m.group(1))
                old_lines, new_lines = [], []
                i += 1
                while i < len(lines):
                    hl = lines[i]
                    if hl.startswith('@@ ') or hl.startswith('--- ') or hl.startswith('diff --git '):
                        break
                    if hl.startswith('+'):
                        new_lines.append(hl[1:] + '\n')
                    elif hl.startswith('-'):
                        old_lines.append(hl[1:] + '\n')
                    elif hl.startswith(' ') or hl == '':
                        if hl == '' and (i + 1 >= len(lines) or
                                         lines[i + 1].startswith(('@@ ', '--- ', 'diff --git '))):
                            break
                        old_lines.append((hl[1:] if hl else '') + '\n')
                        new_lines.append((hl[1:] if hl else '') + '\n')
                    elif hl.startswith('\\'):
                        pass
                    else:
                        break
                    i += 1
                cur['hunks'].append((old_start, old_lines, new_lines))
                continue
        i += 1
    return [f for f in files if (f['hunks'] or f['is_new'] or f['is_delete'])]


def _find_hunk(orig_lines, old_lines, expected_start):
    """精确匹配优先，其次全文件相同内容匹配，最后忽略行首空白的宽松匹配。"""
    n = len(old_lines)
    if n == 0:
        return min(max(0, expected_start - 1), len(orig_lines)), 'exact'
    idx = max(0, expected_start - 1)
    if orig_lines[idx:idx + n] == old_lines:
        return idx, 'exact'
    for k in range(len(orig_lines) - n + 1):
        if orig_lines[k:k + n] == old_lines:
            return k, 'offset'
    norm = lambda s: s.strip()
    target = [norm(x) for x in old_lines]
    for k in range(len(orig_lines) - n + 1):
        if [norm(x) for x in orig_lines[k:k + n]] == target:
            return k, 'fuzzy'
    return -1, 'not_found'


def apply_file_patch(orig_text, fpatch):
    """返回 (new_text, ok, reason)。按倒序应用 hunk，避免行号偏移。"""
    if fpatch['is_new']:
        return ''.join(line for _, _, nl in fpatch['hunks'] for line in nl), True, 'new_file'
    if fpatch['is_delete']:
        return '', True, 'delete_file'
    lines = orig_text.replace('\r\n', '\n').splitlines(True)
    hits = []
    for old_start, old_lines, new_lines in fpatch['hunks']:
        idx, how = _find_hunk(lines, old_lines, old_start)
        if idx < 0:
            return orig_text, False, 'hunk 上下文不匹配（起始行 %d）' % old_start
        hits.append((idx, len(old_lines), new_lines, how))
    for idx, count, new_lines, _ in sorted(hits, key=lambda x: x[0], reverse=True):
        lines[idx:idx + count] = new_lines
    return ''.join(lines), True, 'applied'


def apply_patch_text(patch_text, target_dir, dry_run=False, backup_dir=None):
    """预检并应用一个 unified diff；任何文件失败则整体不写入。"""
    target_dir = os.path.abspath(target_dir)
    fpatches = parse_unified_diff(patch_text)
    if not fpatches:
        return {'ok': False, 'error': '补丁中没有可识别的 unified diff 内容', 'changed': [], 'backup_dir': ''}
    plan = []
    for fp in fpatches:
        rel_raw = fp['new_path'] or fp['old_path']
        if not rel_raw:
            return {'ok': False, 'error': '补丁缺少目标文件路径', 'changed': [], 'backup_dir': ''}
        try:
            rel, full = safe_target_path(rel_raw, target_dir)
        except Exception as e:
            return {'ok': False, 'error': str(e), 'changed': [], 'backup_dir': ''}
        old_full = None
        if fp['old_path']:
            try:
                _, old_full = safe_target_path(fp['old_path'], target_dir)
            except Exception as e:
                return {'ok': False, 'error': str(e), 'changed': [], 'backup_dir': ''}
        old_text = ''
        if not fp['is_new'] and os.path.isfile(old_full):
            with open(old_full, encoding='utf-8', newline='') as f:
                old_text = f.read()
        elif not fp['is_new']:
            return {'ok': False, 'error': '目标文件不存在: %s' % rel, 'changed': [], 'backup_dir': ''}
        new_text, ok, why = apply_file_patch(old_text, fp)
        if not ok:
            return {'ok': False, 'error': '%s: %s' % (rel, why), 'changed': [], 'backup_dir': ''}
        plan.append((rel, full, old_text, new_text, fp['is_delete']))
    if dry_run:
        return {'ok': True, 'changed': [p[0] for p in plan], 'backup_dir': '', 'error': ''}
    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    bak = backup_dir or os.path.join(target_dir, '..', 'tamper_guard_online_patch_backup_%s' % ts)
    bak = os.path.abspath(bak)
    os.makedirs(bak, exist_ok=True)
    manifest = {'version': 1, 'backed': [], 'created': [], 'deleted': []}
    for rel, full, old_text, _, is_delete in plan:
        if os.path.isfile(full):
            dst = os.path.join(bak, rel.replace('/', '__'))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copyfile(full, dst)
            manifest['deleted' if is_delete else 'backed'].append(rel)
        elif not is_delete:
            manifest['created'].append(rel)
    with open(os.path.join(bak, 'tg_manifest.json'), 'w', encoding='utf-8') as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    for rel, full, _, new_text, is_delete in plan:
        if is_delete:
            if os.path.isfile(full):
                os.remove(full)
        else:
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, 'w', encoding='utf-8', newline='') as f:
                f.write(new_text)
    return {'ok': True, 'changed': [p[0] for p in plan], 'backup_dir': bak, 'error': ''}


def rollback_patch_backup(backup_dir, target_dir):
    """按备份还原；含 tg_manifest.json 的新备份同时删除补丁新建的文件。"""
    target_dir = os.path.abspath(target_dir)
    backup_dir = os.path.abspath(backup_dir)
    if not os.path.isdir(backup_dir):
        return False, '备份目录不存在'
    manifest_path = os.path.join(backup_dir, 'tg_manifest.json')
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, encoding='utf-8') as f:
                mf = json.load(f)
        except Exception as e:
            return False, '备份清单损坏: %s' % e
        count = 0
        try:
            for rel in mf.get('created', []):
                _, full = safe_target_path(rel, target_dir)
                if os.path.isfile(full):
                    os.remove(full)
                    count += 1
            for rel in mf.get('backed', []) + mf.get('deleted', []):
                src = os.path.join(backup_dir, rel.replace('/', '__'))
                _, full = safe_target_path(rel, target_dir)
                if not os.path.isfile(src):
                    return False, '备份文件缺失: %s' % rel
                os.makedirs(os.path.dirname(full), exist_ok=True)
                shutil.copyfile(src, full)
                count += 1
        except Exception as e:
            return False, str(e)
        return True, '已从备份恢复 %d 个文件' % count
    count = 0
    for fn in os.listdir(backup_dir):
        src = os.path.join(backup_dir, fn)
        if not os.path.isfile(src):
            continue
        rel = fn.replace('__', '/')
        try:
            _, full = safe_target_path(rel, target_dir)
        except Exception:
            continue
        os.makedirs(os.path.dirname(full), exist_ok=True)
        shutil.copyfile(src, full)
        count += 1
    return True, '已从备份恢复 %d 个文件' % count


# ---------------------------------------------------------------------------
# 在线更新（下载源码包 → 备份 → 同步 → 重放增量补丁链 → self-seal）
# ---------------------------------------------------------------------------

def _plugin_dir(core_mod=None):
    cm = core_mod or _core()
    return os.path.abspath(getattr(cm, 'PLUGIN_DIR', os.path.dirname(os.path.abspath(__file__))))


def _data_dir(core_mod=None):
    cm = core_mod or _core()
    return os.path.abspath(getattr(cm, 'DATA_DIR', '/www/server/tamper_guard'))


def _safe_extract_tar(tar_path, dest):
    with tarfile.open(tar_path, 'r:gz') as tf:
        for m in tf.getmembers():
            if m.name.startswith('/') or '..' in m.name.split('/') or m.issym() or m.islnk():
                raise RuntimeError('源码包包含不安全的路径或链接: %s' % m.name)
        tf.extractall(dest)
    root = dest
    for dp, dns, fns in os.walk(dest):
        if 'tg_core.py' in fns and 'tamper_guard' in dns:
            return dp
    return root


def _backup_plugin_dir(plugin_dir, data_dir):
    bak_dir = os.path.join(data_dir, 'backups')
    os.makedirs(bak_dir, exist_ok=True)
    path = os.path.join(bak_dir, 'online_update_%s.tar.gz' % datetime.datetime.now().strftime('%Y%m%d_%H%M%S'))
    with tarfile.open(path, 'w:gz') as tf:
        tf.add(plugin_dir, arcname='tamper_guard')
    return path


def _resume_plugin(plugin_dir, data_dir, restart=True):
    env = dict(os.environ)
    env['TG_DATA_DIR'] = data_dir
    ctl = os.path.join(plugin_dir, 'tg_ctl.py')
    seal_msg = ''
    if os.path.isfile(ctl):
        r = subprocess.run([sys.executable, ctl, 'self-seal'], env=env, capture_output=True, text=True)
        seal_msg = 'self-seal: %s' % ('OK' if r.returncode == 0 else (r.stdout or r.stderr)[-120:])
    restart_msg = ''
    if restart and sys.platform.startswith('linux'):
        try:
            r = subprocess.run(['systemctl', 'restart', 'tamper_guard'], capture_output=True, text=True, timeout=20)
            restart_msg = 'daemon: %s' % ('restarted' if r.returncode == 0 else 'restart skipped')
        except Exception as e:
            restart_msg = 'daemon: %s' % e
    return (seal_msg + '; ' + restart_msg).strip('; ')


def perform_online_update(cfg=None, core_mod=None, dry_run=False, restart=True, timeout=180):
    """执行在线升级；返回 {ok, msg, ref, backup_path, log}。"""
    c = merge_online_config(cfg or {})
    cm = core_mod or _core()
    repo = validate_repo(c['online_repo'])
    branch = validate_rel_path(c['online_branch'])
    if not branch:
        branch = 'main'
    info = check_update(c, core_mod=cm, timeout=min(timeout, 30))
    if dry_run:
        return {'ok': True, 'msg': '预检通过：可下载 %s@%s 并检查更新' % (repo, branch),
                'ref': info.get('ref', branch), 'backup_path': '', 'log': ''}
    plugin_dir, data_dir = _plugin_dir(cm), _data_dir(cm)
    tmp = tempfile.mkdtemp(prefix='tg_online_update_')
    try:
        url = '%s/%s/tar.gz/refs/heads/%s' % (_CLOUDFLARE, repo, urllib.parse.quote(branch))
        raw = _http_get(url, c, timeout=timeout)
        arc = os.path.join(tmp, 'src.tar.gz')
        with open(arc, 'wb') as f:
            f.write(raw)
        src = os.path.join(tmp, 'extract')
        os.makedirs(src, exist_ok=True)
        root = _safe_extract_tar(arc, src)
        if not os.path.isdir(os.path.join(root, 'tamper_guard')) or not os.path.isfile(os.path.join(root, 'tamper_guard', 'tg_core.py')):
            raise RuntimeError('下载的源码包结构不符合预期（缺少 tamper_guard/tg_core.py）')
        backup_path = _backup_plugin_dir(plugin_dir, data_dir)
        # 只同步原插件源码，不覆盖数据目录
        for item in os.listdir(os.path.join(root, 'tamper_guard')):
            s = os.path.join(root, 'tamper_guard', item)
            d = os.path.join(plugin_dir, item)
            if os.path.isdir(s):
                if os.path.isdir(d):
                    shutil.rmtree(d)
                shutil.copytree(s, d)
            else:
                shutil.copyfile(s, d)
        # 按顺序重放增量补丁链
        applied = []
        for script in _UPGRADE_CHAIN:
            sp = os.path.join(root, 'prehook_upgrade', script)
            if not os.path.isfile(sp):
                continue
            env = dict(os.environ)
            env['TG_DATA_DIR'] = data_dir
            r = subprocess.run([sys.executable, sp, '--target', plugin_dir], env=env,
                               capture_output=True, text=True, timeout=180)
            applied.append('%s:%s' % (script, 'OK' if r.returncode == 0 else 'FAIL'))
        log = _resume_plugin(plugin_dir, data_dir, restart=restart)
        detail = '分支 %s，源码已同步；补丁链 %s；%s' % (branch, ', '.join(applied) or '无', log)
        con = cm.get_db()
        try:
            migrate_online(con)
            log_online(con, 'online_update_logs', ts=int(time.time()), action='update',
                       ref=branch, status='ok', detail=detail[:1900], backup_path=backup_path)
            cm.set_meta(con, 'online_last_known_sha', info.get('remote_sha', '') or (info.get('ref') or ''))
        finally:
            con.close()
        return {'ok': True, 'msg': '在线更新完成：' + detail, 'ref': branch,
                'backup_path': backup_path, 'log': log}
    except Exception as e:
        con = cm.get_db()
        try:
            migrate_online(con)
            log_online(con, 'online_update_logs', ts=int(time.time()), action='update',
                       ref=branch, status='failed', detail=str(e)[:1900], backup_path='')
        finally:
            con.close()
        return {'ok': False, 'msg': '在线更新失败: %s' % e, 'ref': branch, 'backup_path': '', 'log': ''}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def rollback_online_update(backup_path, core_mod=None, restart=True):
    cm = core_mod or _core()
    data_dir = _data_dir(cm)
    plugin_dir = _plugin_dir(cm)
    bp = os.path.abspath(str(backup_path or ''))
    if not bp.startswith(os.path.join(data_dir, 'backups') + os.sep) or not os.path.isfile(bp):
        return False, '备份路径无效或不在数据目录 backups/ 下'
    tmp = tempfile.mkdtemp(prefix='tg_online_rb_')
    try:
        root = _safe_extract_tar(bp, tmp)
        src = root if os.path.isfile(os.path.join(root, 'tg_core.py')) else os.path.join(root, 'tamper_guard')
        if not os.path.isfile(os.path.join(src, 'tg_core.py')):
            return False, '备份包内找不到 tg_core.py'
        for item in os.listdir(src):
            s, d = os.path.join(src, item), os.path.join(plugin_dir, item)
            if os.path.isdir(s):
                if os.path.isdir(d):
                    shutil.rmtree(d)
                shutil.copytree(s, d)
            else:
                shutil.copyfile(s, d)
        log = _resume_plugin(plugin_dir, data_dir, restart=restart)
        con = cm.get_db()
        try:
            migrate_online(con)
            log_online(con, 'online_update_logs', ts=int(time.time()), action='rollback',
                       ref=os.path.basename(bp), status='ok', detail=log[:1900], backup_path=bp)
        finally:
            con.close()
        return True, '已回滚到更新前备份：%s（%s）' % (os.path.basename(bp), log)
    except Exception as e:
        return False, '回滚失败: %s' % e
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
