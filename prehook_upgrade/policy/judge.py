# -*- coding: utf-8 -*-
"""
前置拦截判定引擎（纯函数 + SQLite 读取，零第三方依赖，兼容 Python 3.7+）
====================================================================
严格按需求给定的判定顺序短路执行：
    0. 总开关检查（未开启前置拦截 → 直接放行，交由旧模式处理）
    1. 路径匹配（保护目录命中 + 单条目录独立配置覆盖全局配置）
    2. 后缀过滤（rename 源/目标任一后缀命中即纳入，防止 mv a.php a.txt 绕过）
    3. 白名单校验（排除目录 / 单文件 / 进程名或路径 / 用户或UID / 组或GID / 临时放行任务）
    4. 操作类型校验（9 类动作独立开关）
    5. 放行 / 拒绝

设计要点：
- 本模块不 import tg_core，既可被面板后端与守护服务直接调用，也能在测试/离线环境独立运行；
  传入 core.path_excluded 等函数时可替换默认 glob 语义。
- 本模块与内核 eBPF Map 中的紧凑策略同源（均由 build_kernel_policy() 从同一批 DB 记录生成）。
- 进程绝对路径 / 通配符白名单在内核中无法直接读 /proc/<pid>/exe（开销大），由后台服务在策略同步时
  扫描 /proc 解析成 allow_pids 精确 PID 集合下发内核；judge.py 用户态判定则直接匹配 exe。
"""
import os
import re
import json
import time
import fnmatch

# 9 类拦截动作（顺序固定，内核掩码位序号与此一致：1 << index）
ACTIONS = [
    ('create_file', '创建文件'),
    ('modify_file', '修改文件'),
    ('delete_file', '删除文件'),
    ('mkdir', '新建文件夹'),
    ('rmdir', '删除文件夹'),
    ('rename', '重命名'),
    ('symlink', '创建软链接'),
    ('chmod', '修改权限'),
    ('chown', '修改所有者'),
]
ACTION_KEYS = [a[0] for a in ACTIONS]
ACTION_LABELS = dict(ACTIONS)
ACTION_MASK = {name: (1 << i) for i, name in enumerate(ACTION_KEYS)}
ACTION_BY_MASK = {1 << i: name for i, name in enumerate(ACTION_KEYS)}

WL_KINDS = ('process', 'user', 'group', 'exclude_dir', 'file')

CFG_KEY = 'prehook_cfg'


def default_actions():
    return dict((k, True) for k in ACTION_KEYS)


def default_prehook_cfg():
    """存放在 tg_core 配置 JSON 的 prehook_cfg 键下（自动获得原项目 HMAC 配置签名保护）。"""
    return {
        'enabled': False,           # 前置拦截总开关（关闭时完全回到旧的事件检测+恢复/监控模式）
        'backend': 'auto',          # auto=优先 eBPF 其次 AppArmor | ebpf | apparmor
        'actions': default_actions(),
        'ext_filter': '',           # 全局后缀筛选，如 'php,html,js,.htaccess'；空=不限后缀
        'include_site_dirs': True,  # 自动把现有 dirs 表中的保护目录纳入保护范围（走全局配置）
        'sync_alerts': True,        # 拦截事件同时写一条摘要到原 alerts(source='prehook')
        'webhook_enabled': True,    # 触发 Webhook 推送（复用原 notify_url，受 notify_enabled 约束）
        'audit_allow': False,       # True=拦截钩子也上报白名单放行事件（量大，默认关）
    }


def merge_cfg(cfg):
    base = default_prehook_cfg()
    if isinstance(cfg, dict):
        for k, v in cfg.items():
            if k == 'actions' and isinstance(v, dict):
                acts = default_actions()
                for ak in ACTION_KEYS:
                    if ak in v:
                        acts[ak] = bool(v[ak])
                base['actions'] = acts
            else:
                base[k] = v
    return base


# ---------------------------------------------------------------------------
# 通用匹配工具
# ---------------------------------------------------------------------------

def norm_path(p):
    """规范化路径，消除 ../、重复斜杠与反斜杠，避免路径逃逸绕过保护目录匹配。"""
    if not p:
        return '/'
    p = str(p).replace('\\', '/')
    if not p.startswith('/'):
        p = '/' + p
    # posixpath.normpath 在任意平台行为一致
    import posixpath
    out = posixpath.normpath(p)
    return out if out else '/'


def parse_exts(ext_filter):
    """把 'php, .html, *.js, htaccess' 解析为规范化后缀 token 列表（带点、小写）。"""
    if not ext_filter:
        return []
    raw = re.split(r'[,;\s]+', str(ext_filter).strip())
    out = []
    for t in raw:
        t = t.strip().lower()
        if not t:
            continue
        if t.startswith('*'):
            # *.php / *.tar.gz → 取最后一段后缀；含其它通配符的保留原样按 glob 匹配
            if re.match(r'^\*\.[a-z0-9_.-]+$', t):
                t = t[1:]
            else:
                out.append(t)
                continue
        if not t.startswith('.'):
            t = '.' + t
        if t not in out:
            out.append(t)
    return out


def match_ext(path, ext_filter):
    """后缀匹配。空 ext_filter 表示不限制（返回 True）。支持 .htaccess 点文件全名与 *.tar.gz 复合后缀。"""
    exts = parse_exts(ext_filter)
    if not exts:
        return True
    base = norm_path(path).rsplit('/', 1)[-1].lower()
    if not base:
        return False
    for t in exts:
        if '*' in t or '?' in t:
            if fnmatch.fnmatchcase(base, t):
                return True
            continue
        if not t or t == '.':
            continue
        if t.startswith('.'):
            # .php 匹配 a.php（主名非空），.htaccess 额外允许文件名本身就是 .htaccess
            if base == t or (len(base) > len(t) and base.endswith(t)):
                return True
        else:
            if base == t or base.endswith('.' + t):
                return True
    return False


def path_in_dir(path, root):
    """路径是否位于 root 目录下（含 root 自身；root 支持 glob）。"""
    p = norm_path(path)
    r = (root or '').replace('\\', '/').strip()
    if not r:
        return False
    if any(ch in r for ch in '*?['):
        rr = r.rstrip('/')
        return bool(fnmatch.fnmatchcase(p, rr) or fnmatch.fnmatchcase(p, rr + '/*'))
    r = norm_path(r).rstrip('/') or '/'
    if r == '/':
        return True
    return p == r or p.startswith(r + '/')


def match_glob_path(path, pattern):
    """与 tg_core.path_excluded 同语义的路径 glob 匹配（排除目录 / 单文件 / 放行任务共用）。"""
    p = norm_path(path)
    pat = (pattern or '').strip().replace('\\', '/')
    if not pat:
        return False
    if '/' in pat:
        if fnmatch.fnmatchcase(p, pat) or fnmatch.fnmatchcase(p, pat.rstrip('/') + '/*'):
            return True
        return False
    base = p.rsplit('/', 1)[-1]
    if fnmatch.fnmatchcase(base, pat):
        return True
    return any(fnmatch.fnmatchcase(seg, pat) for seg in p.split('/') if seg)


def _has_glob(s):
    return any(ch in s for ch in '*?[')


def match_process_wl(rule, comm, exe):
    """进程白名单匹配：支持进程名、绝对路径与通配符。"""
    pat = (rule['pattern'] or '').strip()
    vt = rule.get('value_type') or 'auto'
    comm = (comm or '').strip()
    exe = (exe or '').strip()
    base_exe = exe.rsplit('/', 1)[-1] if exe else ''
    if vt == 'path' or (vt == 'auto' and pat.startswith('/')):
        if not exe:
            return False
        return fnmatch.fnmatchcase(exe, pat)
    # name 或 auto 非路径：匹配 comm 或 exe 基名
    if fnmatch.fnmatchcase(comm, pat) or (base_exe and fnmatch.fnmatchcase(base_exe, pat)):
        return True
    # 内核 comm 上限 15 字符（旧内核 15，TASK_COMM_LEN=16），做前缀兼容
    if len(pat) == 15 and not _has_glob(pat) and comm.startswith(pat[:14]):
        return True
    return False


# ---------------------------------------------------------------------------
# 配置 / 策略读取
# ---------------------------------------------------------------------------

def load_policy_from_db(con, global_cfg=None):
    """一次性读出判定所需策略，供单次判定或批量模拟复用。"""
    gcfg = merge_cfg(global_cfg)
    dkeys = ['id', 'path', 'source', 'enabled', 'use_global', 'actions', 'ext_filter', 'priority', 'note']
    dirs = []
    for r in con.execute(
            'SELECT id, path, source, enabled, use_global, actions, ext_filter, priority, note '
            'FROM prehook_dir_rules WHERE enabled=1 ORDER BY priority ASC, id ASC').fetchall():
        if isinstance(r, tuple):
            dirs.append(dict(zip(dkeys, r)))
        else:
            dirs.append(dict((k, r[k]) for k in dkeys))
    wl = []
    for r in con.execute(
            'SELECT id, kind, pattern, value_type, enabled FROM prehook_whitelist WHERE enabled=1').fetchall():
        if isinstance(r, tuple):
            d = {'id': r[0], 'kind': r[1], 'pattern': r[2], 'value_type': r[3], 'enabled': r[4]}
        else:
            d = {'id': r['id'], 'kind': r['kind'], 'pattern': r['pattern'],
                 'value_type': r['value_type'], 'enabled': r['enabled']}
        wl.append(d)
    wins = []
    for r in con.execute(
            'SELECT id, pattern, note, expires_at, hits FROM allow_windows '
            'WHERE expires_at=0 OR expires_at>? ORDER BY id DESC', (int(time.time()),)).fetchall():
        vals = (r[0], r[1], r[2], r[3], r[4]) if isinstance(r, tuple) else (
            r['id'], r['pattern'], r['note'], r['expires_at'], r['hits'])
        # 前置拦截只认 channel='prehook' 或全部渠道（若表无 channel 列则全部认）
        wins.append({'id': vals[0], 'pattern': vals[1], 'note': vals[2],
                     'expires_at': vals[3], 'hits': vals[4]})
    win_channels = {}
    try:
        for r in con.execute('SELECT id, channel FROM allow_windows').fetchall():
            wid, ch = (r[0], r[1]) if isinstance(r, tuple) else (r['id'], r['channel'])
            win_channels[wid] = ch
    except Exception:
        pass
    wins = [w for w in wins if win_channels.get(w['id'], 'prehook') in ('prehook', 'all')]
    return {'global': gcfg, 'dirs': dirs, 'whitelist': wl, 'windows': wins,
            'win_channels': win_channels, 'loaded_at': int(time.time())}


def _parse_dir_actions(rule, global_actions):
    if not rule or int(rule.get('use_global', 1)):
        return dict(global_actions), True
    raw = rule.get('actions') or ''
    acts = dict(global_actions)
    if isinstance(raw, str) and raw.strip():
        try:
            j = json.loads(raw)
            if isinstance(j, dict):
                for k in ACTION_KEYS:
                    if k in j:
                        acts[k] = bool(j[k])
        except Exception:
            pass
    elif isinstance(raw, dict):
        for k in ACTION_KEYS:
            if k in raw:
                acts[k] = bool(raw[k])
    return acts, False


def resolve_dir_rule(path, policy):
    """路径匹配阶段：返回 (命中的保护目录根, 生效的目录规则或None, 生效动作dict, 生效后缀filter)。

    优先级（严格保证「单条目录独立配置 > 全局配置」）：
      1. 显式配置的目录规则（prehook_dir_rules）优先于「仅由现有 dirs 表带入的隐式全局目录」；
      2. 同为显式规则时，路径前缀更长（更具体）者优先，其次 priority 数值更小者优先；
      3. 命中隐式保护目录（site dirs）时返回 rule=None → 使用全局配置。
    """
    g = policy['global']
    best_explicit = None
    best_root = None
    # 候选根集合（显式规则 + 隐式站点目录）
    candidates = []
    for r in policy['dirs']:
        candidates.append((r['path'], r))
    if g.get('include_site_dirs', True):
        for s in policy.get('site_dirs', []):
            # 显式规则已覆盖的 path 不重复作为隐式候选
            if not any(norm_path(d['path']) == norm_path(s) for d in policy['dirs']):
                candidates.append((s, None))

    best_key = None
    best_item = None
    for root, r in candidates:
        if path_in_dir(path, root):
            is_exp = r is not None
            plen = len(norm_path(root))
            prio = int(r['priority']) if r else 999999
            # key 排序：显式(1) 优先于隐式(0)，前缀更长优先，priority 更小优先
            key = (1 if is_exp else 0, plen, -prio)
            if best_key is None or key > best_key:
                best_key = key
                best_item = (norm_path(root), r)
    if best_item is None:
        return None, None, dict(g['actions']), g.get('ext_filter', '')
    root, r = best_item
    acts, _ = _parse_dir_actions(r, g['actions'])
    ext = g.get('ext_filter', '') if (not r or int(r.get('use_global', 1))) else (r.get('ext_filter') or '')
    return root, r, acts, ext


def check_whitelist(ev, policy, now=None):
    """第 3 步：白名单校验。返回 (是否命中, 原因, 命中的临时放行任务id或None)。"""
    now = int(now or time.time())
    wl = policy['whitelist']
    path = ev.get('path') or ''
    src_path = ev.get('src_path') or ''
    comm = ev.get('comm') or ''
    exe = ev.get('exe') or ''
    uid = int(ev.get('uid') or 0)
    gid = int(ev.get('gid') or 0)
    gids = [int(x) for x in (ev.get('gids') or [gid])]
    uname = ev.get('uname') or ''
    gname = ev.get('gname') or ''

    # 3.1 排除目录白名单
    for r in wl:
        if r['kind'] != 'exclude_dir':
            continue
        pat = r['pattern']
        if path_in_dir(path, pat) or match_glob_path(path, pat) or (src_path and match_glob_path(src_path, pat)):
            return True, '命中排除目录白名单: %s' % pat, None
    # 3.2 单文件白名单
    for r in wl:
        if r['kind'] != 'file':
            continue
        pat = r['pattern']
        if match_glob_path(path, pat) or (src_path and match_glob_path(src_path, pat)):
            return True, '命中单文件白名单: %s' % pat, None
    # 3.3 进程白名单（进程名 / 绝对路径 / 通配）
    for r in wl:
        if r['kind'] != 'process':
            continue
        if match_process_wl(r, comm, exe):
            return True, '命中进程白名单: %s' % r['pattern'], None
    # 3.4 用户白名单（用户名或 UID）
    for r in wl:
        if r['kind'] != 'user':
            continue
        pat = r['pattern'].strip()
        vt = r.get('value_type') or 'auto'
        if vt == 'uid' or (vt == 'auto' and pat.isdigit()):
            try:
                if uid == int(pat):
                    return True, '命中用户白名单(UID): %s' % pat, None
            except Exception:
                pass
        elif uname and fnmatch.fnmatchcase(uname, pat):
            return True, '命中用户白名单(用户名): %s' % pat, None
    # 3.5 用户组白名单（组名或 GID，含附加组）
    for r in wl:
        if r['kind'] != 'group':
            continue
        pat = r['pattern'].strip()
        vt = r.get('value_type') or 'auto'
        if vt == 'gid' or (vt == 'auto' and pat.isdigit()):
            try:
                if int(pat) in gids or int(pat) == gid:
                    return True, '命中用户组白名单(GID): %s' % pat, None
            except Exception:
                pass
        elif gname and fnmatch.fnmatchcase(gname, pat):
            return True, '命中用户组白名单(组名): %s' % pat, None
    # 3.6 临时放行任务（allow_windows 中未过期的放行任务；到期自动失效）
    for w in policy.get('windows', []):
        exp = int(w.get('expires_at') or 0)
        if exp and exp <= now:
            continue
        if match_glob_path(path, w['pattern']) or (src_path and match_glob_path(src_path, w['pattern'])):
            return True, '处于临时放行任务有效期内: %s' % (w.get('note') or w['pattern']), w['id']
    return False, '', None


def judge(ev, policy, now=None, touch_windows=False):
    """按固定顺序执行拦截判定，返回完整结果与步骤轨迹（trace 便于测试验证顺序与面板展示命中原因）。

    ev: {action, path, src_path?, pid?, uid?, gid?, gids?, comm?, exe?, uname?, gname?}
    """
    now = int(now or time.time())
    g = policy['global']
    action = (ev.get('action') or '').strip()
    path = norm_path(ev.get('path') or '/')
    trace = []

    # 0. 总开关（未开启前置拦截则直接放行，不干扰旧模式）
    if not g.get('enabled', False):
        return _result('allow', 'disabled', '前置拦截总开关未开启，按旧模式处理', 0, '', action, trace)

    # 1. 路径匹配
    root, rule, acts, ext_filter = resolve_dir_rule(path, policy)
    if root is None:
        trace.append(('path', 'miss', '未命中保护目录'))
        return _result('allow', 'path', '路径不在保护目录范围内', 0, '', action, trace)
    trace.append(('path', 'hit', '命中保护目录: %s%s' % (root, ' (目录独立规则 #' + str(rule['id']) + ')' if rule else ' (全局配置)')))
    rule_id = int(rule['id']) if rule else 0

    # 2. 后缀过滤（rename 同时检查源与目标，防改名绕过）
    if (ext_filter or '').strip():
        ext_hit = match_ext(path, ext_filter) or (
            action == 'rename' and ev.get('src_path') and match_ext(ev['src_path'], ext_filter))
        if not ext_hit:
            trace.append(('suffix', 'miss', '后缀不在筛选范围: %s' % ext_filter))
            return _result('allow', 'suffix', '文件后缀未命中后缀筛选 (%s)' % ext_filter,
                           rule_id, root, action, trace)
        trace.append(('suffix', 'hit', '后缀命中筛选: %s' % ext_filter))

    # 3. 白名单校验（进程 / UID / 组 / 排除目录 / 单文件 / 临时放行）
    wl_hit, wl_reason, win_id = check_whitelist(ev, policy, now=now)
    if wl_hit:
        trace.append(('whitelist', 'pass', wl_reason))
        return _result('allow', 'whitelist', wl_reason, rule_id, root, action, trace, win_id=win_id)
    trace.append(('whitelist', 'pass', '未命中任何白名单'))

    # 4. 操作类型校验
    if not acts.get(action, False):
        trace.append(('action', 'skip', '该操作类型未开启拦截: %s' % ACTION_LABELS.get(action, action)))
        return _result('allow', 'action', '操作类型 [%s] 未开启拦截' % ACTION_LABELS.get(action, action),
                       rule_id, root, action, trace)

    # 5. 放行 / 拒绝
    trace.append(('final', 'deny', '落地前拒绝该操作'))
    reason = '命中前置拦截规则: %s' % ACTION_LABELS.get(action, action)
    if (ext_filter or '').strip():
        reason += ' (后缀筛选 %s)' % ext_filter
    return _result('deny', 'final', reason, rule_id, root, action, trace)


def _result(verdict, stage, reason, rule_id, root, action, trace, win_id=None):
    return {
        'verdict': verdict,
        'stage': stage,
        'reason': reason,
        'rule_id': rule_id,
        'dir_path': root or '',
        'action': action,
        'action_label': ACTION_LABELS.get(action, action),
        'allow_window_id': win_id,
        'trace': [{'stage': s, 'result': r, 'msg': m} for s, r, m in trace],
    }


def build_kernel_policy(con, global_cfg=None, daemon_pids=None):
    """把 DB 策略编译为可下发给内核 eBPF Map 的扁平结构（与 loader.c 的策略文件格式一一对应）。

    返回：
      cfg: {'enabled': 0/1}
      dirs: [(rule_id, actions_mask, ext_hash_csv, path), ...]  （只含启用行；内核按前缀最长匹配）
      uids / gids / comms / pids: 精确集合（通配项由后台服务解析后并入 pids）
    说明：通配进程路径、用户名→UID 转换在这里解析为具体值，保证内核查找是 O(1) 哈希。
    """
    policy = load_policy_from_db(con, global_cfg)
    policy['site_dirs'] = [r[0] for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
    g = policy['global']
    enabled = 1 if g.get('enabled') else 0
    dirs_out = []
    # 汇总所有需下发的前缀：显式规则 + 隐式站点目录（site 用全局动作掩码）
    explicit_paths = set(norm_path(d['path']) for d in policy['dirs'])
    for d in policy['dirs']:
        acts, _ = _parse_dir_actions(d, g['actions'])
        mask = sum(ACTION_MASK[k] for k in ACTION_KEYS if acts.get(k))
        ext_csv = ','.join(parse_exts(d['ext_filter'])) if not int(d.get('use_global', 1)) else ','.join(parse_exts(g.get('ext_filter')))
        dirs_out.append((d['id'], mask, ext_csv, norm_path(d['path'])))
    if g.get('include_site_dirs', True):
        for sd in policy['site_dirs']:
            if norm_path(sd) not in explicit_paths:
                mask = sum(ACTION_MASK[k] for k in ACTION_KEYS if g['actions'].get(k))
                dirs_out.append((0, mask, ','.join(parse_exts(g.get('ext_filter'))), norm_path(sd)))

    uids, gids, comms, pids = set(), set(), set(), set(daemon_pids or [])
    for r in policy['whitelist']:
        pat = (r['pattern'] or '').strip()
        vt = r.get('value_type') or 'auto'
        if r['kind'] == 'user' and (vt == 'uid' or (vt == 'auto' and pat.isdigit())):
            try:
                uids.add(int(pat))
            except ValueError:
                pass
        elif r['kind'] == 'group' and (vt == 'gid' or (vt == 'auto' and pat.isdigit())):
            try:
                gids.add(int(pat))
            except ValueError:
                pass
        elif r['kind'] == 'process':
            if vt == 'path' or (vt == 'auto' and pat.startswith('/')):
                if not _has_glob(pat):
                    for pid in _pids_by_exe_prefix(pat):
                        pids.add(pid)
            else:
                if not _has_glob(pat):
                    comms.add(pat[:15])
                for pid in _pids_by_comm_glob(pat):
                    pids.add(pid)
    # 注意：排除目录/单文件 glob、临时放行窗口属于带通配的规则，内核只处理明确前缀/单文件精确匹配，
    # 对含通配的放行窗口与排除目录，后台服务会在事件入库前用 judge() 复核（内核为粗筛防误拦，
    # 若内核配置为 DENY 后用户态复核为 ALLOW 的极端情况，可在窗口开始前将窗口路径展开为精确规则）。
    return {
        'enabled': enabled, 'dirs': dirs_out,
        'uids': sorted(uids), 'gids': sorted(gids),
        'comms': sorted(comms), 'pids': sorted(pids),
    }


def _pids_by_exe_prefix(path):
    out = []
    if os.name != 'posix':
        return out
    base = path.rstrip('*')
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                exe = os.readlink('/proc/%s/exe' % name)
                if exe.startswith(base):
                    out.append(int(name))
            except OSError:
                continue
    except OSError:
        pass
    return out


def _pids_by_comm_glob(pat):
    out = []
    if os.name != 'posix' or '*' not in pat and '?' not in pat:
        return out
    try:
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                with open('/proc/%s/comm' % name, 'r') as f:
                    c = f.read().strip()
                if fnmatch.fnmatchcase(c, pat):
                    out.append(int(name))
            except OSError:
                continue
    except OSError:
        pass
    return out
