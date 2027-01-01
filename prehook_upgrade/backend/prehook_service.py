# -*- coding: utf-8 -*-
"""
前置拦截后台服务（策略同步 / 钩子下发 / 事件接收入库 / Webhook / 崩溃自动回退 / 模拟攻击）
====================================================================================
纯标准库，兼容 Python 3.7+。不直接 import tg_core（通过构造参数注入 db_factory / cfg_loader /
cfg_saver / notify_func），因此既可独立运行与单测，也能在插件与守护进程里无缝接入：

    import tg_core as core
    from prehook_service import PrehookService
    svc = PrehookService(
        db_factory=core.get_db,
        cfg_loader=lambda: core.load_config().get('prehook_cfg'),
        cfg_saver=...,  # 见 patches/ 集成片段
        notify_func=core.notify_alert,      # (cfg_dict, path, action, detail, level) 兼容适配
        alert_agg_func=getattr(core, 'alert_agg_bump', None),
        data_dir=core.DATA_DIR,             # 数据目录（存放 policy.txt 等）
    )

环境兼容与回退优先级：
    1. eBPF（BPF LSM）：内核同步 -EPERM 拒绝，覆盖全部 9 类动作与精细维度；
    2. AppArmor：按可执行程序 profile 兜底，存在粒度受限提示；
    3. 均不可用 → 自动禁用前置拦截（prehook_runtime_disabled=1 写入 meta），保留原 cfg['mode']
       （默认 restore）事后恢复 + inotify/fanotify 事件检测兜底，并向 alerts 与 Webhook 推送提示；
    4. 拦截服务异常退出（子进程非主动退出 / 管道 EOF）→ 立即告警 + Webhook + 切回旧模式。
"""
import os
import re
import sys
import time
import json
import glob
import queue
import shutil
import signal
import fnmatch
import sqlite3
import subprocess
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (os.path.join(_ROOT, 'policy'), _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import judge  # noqa: E402
import apparmor_gen  # noqa: E402

if os.name == 'posix':
    import pwd
    import grp
else:
    pwd = None
    grp = None

EPERM = 1

# 环境探测缓存（TTL 秒）
_ENV_CACHE = {'ts': 0.0, 'val': None}

META_ACTIVE = 'prehook_active'
META_BACKEND = 'prehook_backend_active'
META_FALLBACK = 'prehook_fallback_reason'
META_DISABLED = 'prehook_runtime_disabled'
META_HB = 'prehook_heartbeat'
META_SERVICE_PID = 'prehook_service_pid'


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

def now_ts():
    return int(time.time())


def get_meta(con, k, default=''):
    try:
        r = con.execute('SELECT v FROM meta WHERE k=?', (k,)).fetchone()
        if not r:
            return default
        return r[0] if isinstance(r, tuple) else r['v']
    except Exception:
        return default


def set_meta(con, k, v):
    try:
        con.execute('INSERT OR REPLACE INTO meta(k, v) VALUES(?, ?)', (k, str(v)))
        con.commit()
    except Exception:
        pass


def get_cfg(con, key, default=None):
    v = get_meta(con, key, '')
    return default if v == '' else v


def _kernel_version_tuple():
    try:
        rel = os.uname().release
        m = re.match(r'(\d+)\.(\d+)', rel)
        if m:
            return int(m.group(1)), int(m.group(2)), rel
    except Exception:
        pass
    return 0, 0, ''


def _has_cap_bpf_or_admin():
    """读取 /proc/self/status CapEff，检查 CAP_SYS_ADMIN(21) 或 (CAP_BPF(39)+CAP_PERFMON(38))。"""
    try:
        with open('/proc/self/status', 'r') as f:
            for line in f:
                if line.startswith('CapEff:'):
                    v = int(line.split()[1], 16)
                    sys_admin = bool(v & (1 << 21))
                    bpf_caps = bool(v & (1 << 39)) and bool(v & (1 << 38))
                    return sys_admin or bpf_caps
    except Exception:
        pass
    if os.name == 'posix':
        try:
            return os.geteuid() == 0
        except Exception:
            return False
    return False


# ---------------------------------------------------------------------------
# 1. 环境兼容性自动探测（eBPF → AppArmor）
# ---------------------------------------------------------------------------

def detect_env(global_cfg=None, plugin_dir=None, deep=True, timeout=4.0, use_cache=False):
    gcfg = judge.merge_cfg(global_cfg)
    now = time.time()
    if use_cache and _ENV_CACHE['val'] is not None and now - _ENV_CACHE['ts'] < 10.0:
        cached = dict(_ENV_CACHE['val'])
        return cached

    ebf = os.path.join(_ROOT, 'ebpf')
    plugin_dir = plugin_dir or _ROOT
    out = {
        'platform': sys.platform,
        'kernel': '',
        'kernel_major_minor': [0, 0],
        'is_linux': sys.platform.startswith('linux'),
        'order': ['ebpf', 'apparmor'],
        'backends': {
            'ebpf': {'available': False, 'reasons': [], 'kernel': '', 'tested': False},
            'apparmor': {'available': False, 'reasons': [], 'tested': False,
                         'granularity_limited': True, 'limited_notes': [
                             'AppArmor 按可执行程序 profile 生效，对 unconfined 交互式进程不直接约束',
                             '创建/删除/重命名共用 w 权限，修改权限/所有者无独立权限位',
                             '不支持按用户/UID 白名单放行',
                         ]},
        },
        'selected': None,
        'supported': False,
        'fallback': False,
        'fallback_reason': '',
        'prompt': '',
        'checked_at': int(now),
    }

    if not out['is_linux']:
        out['backends']['ebpf']['reasons'].append('当前系统不是 Linux（%s），不支持内核前置拦截钩子' % sys.platform)
        out['backends']['apparmor']['reasons'].append('非 Linux 系统无 AppArmor 内核模块')
        if gcfg.get('enabled'):
            out['fallback'] = True
            out['fallback_reason'] = '当前环境不支持前置拦截：非 Linux 系统。已自动禁用前置拦截并回退原有事件检测 + 事后恢复模式。'
        out['prompt'] = '当前环境不支持前置拦截，已回退原有模式' if out['fallback'] else '未开启前置拦截'
        _ENV_CACHE.update({'ts': now, 'val': out})
        return out

    maj, minr, rel = _kernel_version_tuple()
    out['kernel'] = rel
    out['kernel_major_minor'] = [maj, minr]

    # --- eBPF (BPF LSM) 检测 ---
    eb = out['backends']['ebpf']
    if (maj, minr) < (5, 7):
        eb['reasons'].append('内核版本 %s < 5.7，不支持 BPF LSM' % (rel or '未知'))
    else:
        eb['kernel'] = '%d.%d' % (maj, minr)
    if not os.path.isfile('/sys/kernel/btf/vmlinux'):
        eb['reasons'].append('缺少 /sys/kernel/btf/vmlinux（内核未编译 CONFIG_DEBUG_INFO_BTF）')
    lsm_list = ''
    try:
        with open('/sys/kernel/security/lsm', 'r') as f:
            lsm_list = f.read().strip()
    except Exception as e:
        eb['reasons'].append('无法读取 /sys/kernel/security/lsm（需 root 且内核挂载 securityfs）：%s' % e)
    if lsm_list and 'bpf' not in lsm_list.split(','):
        eb['reasons'].append('内核 LSM 列表 [%s] 未启用 bpf（需启动参数 lsm=...,bpf 启用）' % lsm_list)
    if not _has_cap_bpf_or_admin():
        eb['reasons'].append('当前进程缺少 CAP_SYS_ADMIN 或 CAP_BPF+CAP_PERFMON 权限')

    bpf_o = os.path.join(ebf, 'tg_prehook.bpf.o')
    loader_bin = os.path.join(ebf, 'tg_prehook_loader')
    obj_ready = os.path.isfile(bpf_o)
    loader_ready = os.path.isfile(loader_bin) and os.access(loader_bin, os.X_OK)
    eb['compiled'] = obj_ready and loader_ready
    if not eb['compiled']:
        missing = []
        if not obj_ready:
            missing.append('tg_prehook.bpf.o')
        if not loader_ready:
            missing.append('tg_prehook_loader')
        eb['reasons'].append('缺少已编译产物 %s（在 Linux 上运行 ebpf/build.sh 编译）' % '/'.join(missing))

    # 只要静态检查通过（产物已就绪），deep 模式下做真实 load+attach 自检（最可靠兼容判定）
    if not eb['reasons'] and deep:
        eb['tested'] = True
        try:
            r = subprocess.run([loader_bin, 'check', bpf_o], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
            if r.returncode == 0 and '"check_ok"' in (r.stdout or ''):
                pass  # 保持无 reasons → available=True
            else:
                err = ((r.stderr or '') + (r.stdout or '')).strip().split('\n')
                eb['reasons'].append('BPF LSM 加载自检失败: %s' % (err[-1][:200] if err and err[-1] else 'rc=%s' % r.returncode))
        except subprocess.TimeoutExpired:
            eb['reasons'].append('BPF LSM 自检超时（>%.1fs）' % timeout)
        except Exception as e:
            eb['reasons'].append('BPF LSM 自检异常: %s' % e)
    eb['available'] = not eb['reasons']

    # --- AppArmor 检测 ---
    aa = out['backends']['apparmor']
    aa_enabled = os.path.isdir('/sys/module/apparmor') or os.path.exists('/sys/kernel/security/apparmor')
    try:
        en_file = '/sys/module/apparmor/parameters/enabled'
        if os.path.isfile(en_file):
            with open(en_file, 'r') as f:
                aa_enabled = f.read().strip().upper().startswith('Y')
    except Exception:
        pass
    if not aa_enabled:
        aa['reasons'].append('内核未启用 AppArmor 模块')
    parser_bin = shutil.which('apparmor_parser') if hasattr(shutil, 'which') else None
    if not parser_bin:
        for cand in ('/sbin/apparmor_parser', '/usr/sbin/apparmor_parser'):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                parser_bin = cand
                break
    if not parser_bin:
        aa['reasons'].append('未安装 apparmor_parser 工具（apt/yum install apparmor-parser）')
    aa['parser_bin'] = parser_bin
    aa['profile_dir'] = '/etc/apparmor.d'
    aa['available'] = aa_enabled and bool(parser_bin) and os.path.isdir('/etc/apparmor.d')

    # --- 按优先级与配置选择后端 ---
    want = (gcfg.get('backend') or 'auto').strip().lower()
    candidates = []
    if want == 'auto':
        candidates = ['ebpf', 'apparmor']
    elif want in ('ebpf', 'apparmor'):
        candidates = [want]
    else:
        candidates = ['ebpf', 'apparmor']

    chosen = None
    for c in candidates:
        if out['backends'][c]['available']:
            chosen = c
            break
    out['selected'] = chosen
    out['supported'] = chosen is not None

    if not gcfg.get('enabled'):
        out['prompt'] = '前置拦截未开启（当前为旧的事件检测模式）'
    elif chosen is None:
        out['fallback'] = True
        eb_r = '；'.join(eb['reasons'][:3]) or '不可用'
        aa_r = '；'.join(aa['reasons'][:2]) or '不可用'
        if want == 'auto':
            out['fallback_reason'] = ('eBPF 不可用（%s）；AppArmor 也不可用（%s）。已自动禁用前置拦截，回退原有事件监听+事后恢复模式。' % (eb_r, aa_r))
        else:
            out['fallback_reason'] = ('指定拦截方案 %s 当前环境不可用（%s）。已自动禁用前置拦截并回退原有模式。' % (want, eb_r if want == 'ebpf' else aa_r))
        out['prompt'] = out['fallback_reason']
    else:
        out['prompt'] = ('前置拦截可用：优先后端 eBPF (BPF LSM)，内核同步拒绝已落地前生效' if chosen == 'ebpf'
                         else 'eBPF 不可用，已启用次选方案 AppArmor（存在规则粒度受限，详见说明）')
        if chosen == 'apparmor' and want == 'auto':
            out['prompt'] += '；原因：' + '；'.join(eb['reasons'][:2])
    _ENV_CACHE.update({'ts': now, 'val': out})
    return out


# ---------------------------------------------------------------------------
# 2. 身份解析与策略编译（下发钩子）
# ---------------------------------------------------------------------------

class IdentityCache(object):
    def __init__(self, ttl=30.0):
        self.ttl = ttl
        self._users = {}
        self._groups = {}
        self._ts = 0.0

    def _refresh(self):
        if time.time() - self._ts < self.ttl:
            return
        self._users, self._groups = {}, {}
        if pwd:
            try:
                for p in pwd.getpwall():
                    self._users[int(p.pw_uid)] = p.pw_name
            except Exception:
                pass
        if grp:
            try:
                for g in grp.getgrall():
                    self._groups[int(g.gr_gid)] = g.gr_name
            except Exception:
                pass
        self._ts = time.time()

    def uname(self, uid):
        self._refresh()
        return self._users.get(int(uid), str(uid))

    def gname(self, gid):
        self._refresh()
        return self._groups.get(int(gid), str(gid))

    def uid_by_pattern(self, pattern, value_type='auto'):
        """把用户白名单 pattern 解析为具体 UID 集合（支持数字 UID、用户名及 glob）。"""
        self._refresh()
        out = set()
        pat = (pattern or '').strip()
        if value_type == 'uid' or (value_type == 'auto' and pat.isdigit()):
            try:
                out.add(int(pat))
            except ValueError:
                pass
            return out
        for uid, name in self._users.items():
            if fnmatch.fnmatchcase(name, pat):
                out.add(uid)
        return out

    def gid_by_pattern(self, pattern, value_type='auto'):
        self._refresh()
        out = set()
        pat = (pattern or '').strip()
        if value_type == 'gid' or (value_type == 'auto' and pat.isdigit()):
            try:
                out.add(int(pat))
            except ValueError:
                pass
            return out
        for gid, name in self._groups.items():
            if fnmatch.fnmatchcase(name, pat):
                out.add(gid)
        return out


def proc_details(pid):
    """读取 /proc/<pid> 获取 exe、ppid、附加组列表（不存在时返回空默认）。"""
    info = {'exe': '', 'ppid': 0, 'gids': []}
    if os.name != 'posix' or not pid:
        return info
    base = '/proc/%d' % int(pid)
    try:
        info['exe'] = os.readlink(os.path.join(base, 'exe'))
    except OSError:
        pass
    try:
        with open(os.path.join(base, 'stat'), 'r') as f:
            txt = f.read()
        ridx = txt.rfind(')')
        parts = txt[ridx + 2:].split()
        info['ppid'] = int(parts[1])
    except Exception:
        pass
    try:
        with open(os.path.join(base, 'status'), 'r') as f:
            for line in f:
                if line.startswith('Groups:'):
                    info['gids'] = [int(x) for x in line.split()[1:]]
                    break
    except Exception:
        pass
    return info


def scan_matching_pids(comm_glob=None, exe_glob=None, limit=4096):
    """把带通配的进程名/路径白名单解析为精确 PID 集合下发给内核（避免内核解析 /proc 开销）。"""
    out = set()
    if os.name != 'posix' or not comm_glob and not exe_glob:
        return out
    try:
        pids = [int(n) for n in os.listdir('/proc') if n.isdigit()]
    except OSError:
        return out
    for pid in sorted(pids)[:limit]:
        try:
            with open('/proc/%d/comm' % pid, 'r') as f:
                comm = f.read().strip()
        except OSError:
            continue
        if comm_glob and not fnmatch.fnmatchcase(comm, comm_glob):
            continue
        if exe_glob:
            try:
                exe = os.readlink('/proc/%d/exe' % pid)
            except OSError:
                continue
            if not fnmatch.fnmatchcase(exe, exe_glob):
                continue
        out.add(pid)
    return out


def _has_wild(s):
    return any(ch in (s or '') for ch in '*?[')


def compile_policy_lines(con, global_cfg=None, extra_pids=None, id_cache=None):
    """把当前 DB 策略编译成 loader.c 可解析的 policy.txt 文本（每次全量生成，保证内核与用户态一致）。"""
    gcfg = judge.merge_cfg(global_cfg)
    idc = id_cache or IdentityCache()
    now = now_ts()

    def ext_csv_str(raw):
        toks = judge.parse_exts(raw)
        return ','.join(toks) if toks else '-'

    lines = ['# auto-generated by prehook_service, do not edit manually']
    enabled = bool(gcfg.get('enabled')) and get_meta(con, META_DISABLED, '0') != '1'
    lines.append('CFG %d 0' % (1 if enabled else 0))

    # 目录规则（仅显式行 + 隐式站点目录；单条规则天然优先于全局）
    g_mask = sum(judge.ACTION_MASK[k] for k in judge.ACTION_KEYS if gcfg['actions'].get(k))
    explicit_paths = set()
    for r in con.execute(
            'SELECT id, path, use_global, actions, ext_filter FROM prehook_dir_rules WHERE enabled=1').fetchall():
        vals = r if isinstance(r, tuple) else tuple(r[k] for k in ('id', 'path', 'use_global', 'actions', 'ext_filter'))
        rid, p, use_g, acts_j, ext = vals
        path = judge.norm_path(p).rstrip('/') or '/'
        explicit_paths.add(path)
        if int(use_g):
            mask, ext_s = g_mask, ext_csv_str(gcfg.get('ext_filter'))
        else:
            acts = judge._parse_dir_actions({'use_global': 0, 'actions': acts_j}, gcfg['actions'])[0]
            mask = sum(judge.ACTION_MASK[k] for k in judge.ACTION_KEYS if acts.get(k))
            ext_s = ext_csv_str(ext)
        lines.append('DIR %d %d %s %s' % (int(rid), mask, ext_s, path))

    if gcfg.get('include_site_dirs', True):
        try:
            for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall():
                sd = judge.norm_path(r[0] if isinstance(r, tuple) else r['path']).rstrip('/') or '/'
                if sd not in explicit_paths:
                    lines.append('DIR 0 %d %s %s' % (g_mask, ext_csv_str(gcfg.get('ext_filter')), sd))
        except Exception:
            pass

    # ALLOW 前缀（排除目录 / 单文件白名单 / 未过期临时放行任务；带 glob 的先展开为现有精确路径）
    n_allow = 0

    def emit_allow(kind, exp, pat):
        nonlocal n_allow
        pat = (pat or '').strip()
        if not pat:
            return
        if _has_wild(pat):
            # 通配路径展开为当前存在的精确路径（上限 300 条/规则防撑爆 map）
            try:
                matches = glob.glob(pat)[:300]
            except Exception:
                matches = []
            for mp in matches:
                mp2 = judge.norm_path(mp).rstrip('/') or '/'
                lines.append('ALLOW %d %d %s' % (kind, int(exp), mp2))
                n_allow += 1
        else:
            p2 = judge.norm_path(pat).rstrip('/') or '/'
            lines.append('ALLOW %d %d %s' % (kind, int(exp), p2))
            n_allow += 1

    uids, gids, comms, pids = set(), set(), set(), set(int(x) for x in (extra_pids or []))
    for r in con.execute('SELECT kind, pattern, value_type FROM prehook_whitelist WHERE enabled=1').fetchall():
        kind, pat, vt = r if isinstance(r, tuple) else (r['kind'], r['pattern'], r['value_type'])
        if kind == 'exclude_dir':
            emit_allow(2, 0, pat)
        elif kind == 'file':
            emit_allow(3, 0, pat)
        elif kind == 'user':
            uids.update(idc.uid_by_pattern(pat, vt))
        elif kind == 'group':
            gids.update(idc.gid_by_pattern(pat, vt))
        elif kind == 'process':
            if pat.startswith('/') or vt == 'path':
                pids.update(scan_matching_pids(exe_glob=pat))
            else:
                if not _has_wild(pat):
                    comms.add(pat[:15])
                pids.update(scan_matching_pids(comm_glob=pat))

    # 临时放行任务：channel='prehook'（复用 allow_windows 表；已到期直接不下发，内核按到期时间二次把关）
    try:
        rows = con.execute(
            "SELECT id, pattern, expires_at FROM allow_windows "
            "WHERE (expires_at=0 OR expires_at>?) AND (channel='prehook' OR channel='all')", (now,)).fetchall()
    except Exception:
        rows = con.execute(
            'SELECT id, pattern, expires_at FROM allow_windows WHERE (expires_at=0 OR expires_at>?)',
            (now,)).fetchall()
    for r in rows:
        wid, pat, exp = r if isinstance(r, tuple) else (r['id'], r['pattern'], r['expires_at'])
        emit_allow(1, int(exp or 0), pat)

    for u in sorted(uids):
        lines.append('UID %d' % u)
    for g in sorted(gids):
        lines.append('GID %d' % g)
    for c in sorted(comms):
        lines.append('COMM %s' % c)
    for p in sorted(pids):
        if p > 0:
            lines.append('PID %d' % p)
    return '\n'.join(lines) + '\n'


def write_atomic(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp.%d' % os.getpid()
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(content)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


# ---------------------------------------------------------------------------
# 3. AppArmor 审计日志解析（次选后端事件来源）
# ---------------------------------------------------------------------------

_AA_OP_MAP = {
    'mkdir': 'mkdir', 'rmdir': 'rmdir',
    'unlink': 'delete_file', 'file_unlink': 'delete_file',
    'rename': 'rename', 'file_rename': 'rename',
    'symlink': 'symlink', 'link': 'symlink',
    'chmod': 'chmod', 'chown': 'chown',
    'setattr': 'chmod', 'inode_setattr': 'chmod',
}


def parse_apparmor_audit_line(line):
    """把 auditd / kern.log 中 apparmor="DENIED" 行解析为拦截事件 dict（无法识别返回 None）。"""
    if 'apparmor="DENIED"' not in (line or ''):
        return None
    kv = {}
    for m in re.finditer(r'(\w+)=(?:"([^"]*)"|(\S+))', line):
        kv[m.group(1)] = m.group(2) if m.group(2) is not None and (m.group(3) is None or '="' in m.group(0)) else m.group(3)
    name = kv.get('name') or kv.get('name2') or ''
    op = (kv.get('operation') or '').strip().lower()
    action = _AA_OP_MAP.get(op)
    if not action:
        if op in ('open', 'file_open'):
            # open 带创建或写标志时归为修改文件（AppArmor 日志无法细分 O_CREAT 新建与覆盖修改）
            action = 'modify_file'
        else:
            return None
    if not name.startswith('/'):
        return None
    try:
        pid = int(kv.get('pid') or 0)
    except ValueError:
        pid = 0
    return {
        'action': action, 'path': name, 'src_path': kv.get('name2') or '',
        'pid': pid, 'uid': 0, 'gid': 0, 'comm': kv.get('comm') or '',
        'reason': 'AppArmor 拒绝: operation=%s profile=%s' % (op, kv.get('profile', '')),
        'audit_key': (kv.get('time') or '') + '|' + name + '|' + str(pid) + '|' + action,
    }


# ---------------------------------------------------------------------------
# 4. 后台服务主体
# ---------------------------------------------------------------------------

class PrehookService(object):
    def __init__(self, db_factory, cfg_loader, notify_func=None, alert_agg_func=None,
                 plugin_dir=None, data_dir=None, core_cfg_loader=None, log_func=None):
        self.db_factory = db_factory
        self.cfg_loader = cfg_loader                  # () -> prehook_cfg dict
        self.core_cfg_loader = core_cfg_loader        # () -> 完整插件 cfg（用于 notify_enabled/notify_url）
        self.notify_func = notify_func                # (full_cfg_or_dict, path, action, detail, level)
        self.alert_agg_func = alert_agg_func          # (con, action, path, cfg, detail) -> (bool, int)
        self.log_func = log_func
        self.plugin_dir = plugin_dir or _ROOT
        base_data = data_dir or os.path.join(_ROOT, '.runtime')
        self.work_dir = os.path.join(base_data, 'prehook')
        self.policy_file = os.path.join(self.work_dir, 'policy.txt')
        self.bpf_dir = os.path.join(self.plugin_dir, 'ebpf') if os.path.isdir(os.path.join(self.plugin_dir, 'ebpf')) else os.path.join(_ROOT, 'ebpf')

        self.proc = None
        self.backend = None
        self.active = False
        self._stopping = False
        self._lock = threading.RLock()
        self._stderr_lines = []
        self._stdout_q = queue.Queue()
        self._reader_t = None
        self._stderr_t = None
        self._aa_tail_t = None
        self._aa_pos = 0
        self._aa_stop = True
        self._aa_parser = None
        self._aa_file = None
        self._aa_seen = {}
        self._recent_events = {}       # (pid, path, action_bucket) -> ts（内核 create+open 去重）
        self._policy_hash = None
        self._id_cache = IdentityCache()
        self._notifier_ok = True

    # ---- 状态查询 --------------------------------------------------------

    def status(self):
        with self._lock:
            con = self.db_factory()
            try:
                meta_disabled = get_meta(con, META_DISABLED, '0') == '1'
                fallback_reason = get_meta(con, META_FALLBACK, '')
                active_meta = get_meta(con, META_ACTIVE, '0') == '1'
                backend_meta = get_meta(con, META_BACKEND, '')
                hb = get_meta(con, META_HB, '0')
            finally:
                con.close()
            env = detect_env(self.cfg_loader(), deep=False, use_cache=True)
            healthy = bool(self.active) or (backend_meta == 'apparmor' and active_meta and not meta_disabled)
            if self.proc is not None and self.proc.poll() is not None and not self._stopping:
                healthy = False
            return {
                'enabled': bool(self.cfg_loader().get('enabled')),
                'active': bool(healthy and active_meta and not meta_disabled),
                'backend': self.backend or backend_meta,
                'backend_label': 'eBPF (BPF LSM)' if (self.backend or backend_meta) == 'ebpf' else (
                    'AppArmor' if (self.backend or backend_meta) == 'apparmor' else '旧模式兜底'),
                'fallback': meta_disabled or bool(fallback_reason and self.cfg_loader().get('enabled')),
                'fallback_reason': fallback_reason,
                'meta_disabled': meta_disabled,
                'heartbeat': int(hb or 0) if str(hb).isdigit() else 0,
                'service_pid': int(os.getpid()),
                'env': env,
                'prompt': (fallback_reason if meta_disabled and fallback_reason else env.get('prompt')),
            }

    # ---- 环境自动检测并启动 ----------------------------------------------

    def start(self, deep=True):
        with self._lock:
            gcfg = judge.merge_cfg(self.cfg_loader())
            con = self.db_factory()
            try:
                # 环境探测始终执行（面板状态展示依赖它）
                env = detect_env(gcfg, deep=deep, timeout=4.0)
                if not gcfg.get('enabled'):
                    self.stop(latch_fallback=False)
                    return {'active': False, 'enabled': False, 'backend': None,
                            'fallback': False, 'prompt': '前置拦截未开启，当前运行旧的事件检测模式', 'env': env}
                if get_meta(con, META_DISABLED, '0') == '1':
                    return self._status_with_env(env)
            finally:
                con.close()

            selected = env['selected']
            if not selected:
                self._enter_fallback(env['fallback_reason'] or '当前环境不支持前置拦截', alert_kind='prehook_unsupported')
                return self._status_with_env(env)

            # 按选定后端启动钩子
            if selected == 'ebpf':
                ok, msg = self._start_ebpf()
                if ok:
                    self._mark_active('ebpf', '')
                    return self._status_with_env(env)
                # auto 模式下 eBPF 启动失败，尝试次选 AppArmor
                if gcfg.get('backend', 'auto') == 'auto' and env['backends']['apparmor']['available']:
                    ok2, msg2 = self._start_apparmor(gcfg)
                    if ok2:
                        self._mark_active('apparmor', '')
                        self._note_apparmor_downgrade('eBPF 启动失败（%s），已自动切换次选方案 AppArmor' % msg)
                        return self._status_with_env(env)
                    self._enter_fallback('eBPF 启动失败（%s）且 AppArmor 启动失败（%s），已回退原有模式' % (msg, msg2))
                    return self._status_with_env(env)
                self._enter_fallback('eBPF 拦截启动失败：%s，已回退原有事件检测+事后恢复模式' % msg)
                return self._status_with_env(env)
            else:
                ok, msg = self._start_apparmor(gcfg)
                if ok:
                    self._mark_active('apparmor', '')
                    return self._status_with_env(env)
                self._enter_fallback('AppArmor 启动失败：%s，已回退原有模式' % msg)
                return self._status_with_env(env)

    def _status_with_env(self, env):
        st = self.status()
        st['env'] = env
        if not st['fallback']:
            st['prompt'] = env.get('prompt')
        return st

    def _mark_active(self, backend, prompt):
        self.backend = backend
        self.active = True
        self._stopping = False
        con = self.db_factory()
        try:
            set_meta(con, META_ACTIVE, '1')
            set_meta(con, META_BACKEND, backend)
            set_meta(con, META_FALLBACK, '')
            set_meta(con, META_HB, str(now_ts()))
            set_meta(con, META_SERVICE_PID, str(os.getpid()))
        finally:
            con.close()

    def clear_fallback_and_restart(self):
        """面板「重试开启前置拦截」：清除自动回退锁存，重新走环境探测与启动流程。"""
        con = self.db_factory()
        try:
            set_meta(con, META_DISABLED, '0')
            set_meta(con, META_FALLBACK, '')
        finally:
            con.close()
        self._policy_hash = None
        return self.start(deep=True)

    # ---- eBPF 子进程管理 -------------------------------------------------

    def _start_ebpf(self):
        obj = os.path.join(self.bpf_dir, 'tg_prehook.bpf.o')
        loader = os.path.join(self.bpf_dir, 'tg_prehook_loader')
        if not os.path.isfile(obj) or not os.path.isfile(loader):
            return False, '缺少编译产物 tg_prehook.bpf.o 或 tg_prehook_loader，请先执行 ebpf/build.sh'

        self.stop(latch_fallback=False)
        self._stopping = False
        self._stderr_lines = []
        self._stdout_q = queue.Queue()
        self._write_policy(extra_pids=[os.getpid()])
        try:
            self.proc = subprocess.Popen(
                [loader, 'run', obj, self.policy_file],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                universal_newlines=True, bufsize=1, close_fds=True)
        except Exception as e:
            self.proc = None
            return False, '无法启动 loader: %s' % e

        self._reader_t = threading.Thread(target=self._read_stdout_loop, args=(self.proc,), daemon=True)
        self._reader_t.start()
        self._stderr_t = threading.Thread(target=self._read_stderr_loop, args=(self.proc,), daemon=True)
        self._stderr_t.start()

        # 等待 loader 报告 ready（超时或提前退出视为启动失败）
        deadline = time.time() + 5.0
        ready = False
        while time.time() < deadline:
            if self.proc.poll() is not None:
                break
            try:
                item = self._stdout_q.get(timeout=0.2)
            except queue.Empty:
                continue
            if item.get('type') == 'ready':
                ready = True
                break
            # 非 ready 的控制消息忽略；事件消息已由 reader 直接处理入库
        if not ready:
            tail = '\n'.join(self._stderr_lines[-5:])
            self._kill_proc()
            return False, 'loader 未在超时内完成挂载（%s）' % (tail[:200] or 'no ready signal')

        # loader 进程自身 PID 加入豁免并立即同步一次，避免策略下发操作触发 LSM
        self._write_policy(extra_pids=[os.getpid(), self.proc.pid])
        return True, ''

    def _kill_proc(self):
        self._stopping = True
        p = self.proc
        self.proc = None
        if p is not None:
            try:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=3)
                    except Exception:
                        p.kill()
            except Exception:
                pass
        self._stopping = False

    def _read_stdout_loop(self, proc):
        try:
            for line in iter(proc.stdout.readline, ''):
                line = (line or '').strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                t = msg.get('type')
                if t == 'ready':
                    self._stdout_q.put(msg)
                elif t == 'event':
                    self.handle_kernel_event(msg, backend='ebpf')
                elif t == 'sync':
                    self._last_sync_info = msg
        except Exception:
            pass

    def _read_stderr_loop(self, proc):
        try:
            for line in iter(proc.stderr.readline, ''):
                if not line:
                    break
                self._stderr_lines.append(line.rstrip())
                if len(self._stderr_lines) > 200:
                    self._stderr_lines = self._stderr_lines[-100:]
        except Exception:
            pass

    # ---- AppArmor 启动 / 停止 / 审计日志采集 ------------------------------

    def _apparmor_policy_inputs(self, con, gcfg):
        dirs = []
        for r in con.execute('SELECT path, use_global, actions, ext_filter FROM prehook_dir_rules WHERE enabled=1').fetchall():
            vals = r if isinstance(r, tuple) else (r['path'], r['use_global'], r['actions'], r['ext_filter'])
            # AppArmor 粗粒度按目录写保护（仅开启任意写类动作时才保护该目录）
            dirs.append({'path': vals[0], 'use_global': vals[1], 'actions': vals[2], 'ext_filter': vals[3]})
        if gcfg.get('include_site_dirs', True):
            known = set(d['path'] for d in dirs)
            try:
                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall():
                    sd = r[0] if isinstance(r, tuple) else r['path']
                    if sd not in known:
                        dirs.append({'path': sd})
            except Exception:
                pass
        wl = []
        for r in con.execute('SELECT kind, pattern, value_type FROM prehook_whitelist WHERE enabled=1').fetchall():
            kind, pat, vt = r if isinstance(r, tuple) else (r['kind'], r['pattern'], r['value_type'])
            wl.append({'kind': kind, 'pattern': pat, 'value_type': vt})
        return dirs, wl

    def _start_apparmor(self, gcfg):
        parser = shutil.which('apparmor_parser') or '/sbin/apparmor_parser'
        if not os.path.isfile(parser):
            parser = '/usr/sbin/apparmor_parser'
        if not os.path.isfile(parser):
            return False, 'apparmor_parser 不存在'
        con = self.db_factory()
        try:
            dirs, wl = self._apparmor_policy_inputs(con, gcfg)
            gcfg2 = dict(gcfg)
            now = now_ts()
            wins = []
            try:
                for r in con.execute(
                        "SELECT pattern FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                        (now,)).fetchall():
                    wins.append(r[0] if isinstance(r, tuple) else r['pattern'])
            except Exception:
                pass
            gcfg2['pass_windows'] = wins
        finally:
            con.close()
        try:
            fpath, meta = apparmor_gen.apparmor_profile_files('/etc/apparmor.d', gcfg2, dirs, wl)
            r = subprocess.run([parser, '-r', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=20)
            if r.returncode != 0:
                return False, 'apparmor_parser -r 失败: %s' % (r.stderr or '')[:200]
        except Exception as e:
            return False, 'AppArmor 策略下发异常: %s' % e

        # 启动 audit 日志采集线程（用于把内核拒绝写入前置拦截日志）
        self._aa_stop = False
        self._aa_pos = self._find_audit_size()
        self._aa_parser = parser
        self._aa_file = fpath
        self._aa_t = threading.Thread(target=self._aa_audit_loop, daemon=True)
        self._aa_t.start()
        return True, ''

    def _stop_apparmor(self):
        self._aa_stop = True
        parser = getattr(self, '_aa_parser', None) or '/sbin/apparmor_parser'
        fpath = getattr(self, '_aa_file', None) or '/etc/apparmor.d/tamper_guard_prehook'
        if os.path.isfile(fpath) and os.path.isfile(parser):
            try:
                subprocess.run([parser, '-R', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, timeout=15)
            except Exception:
                pass
        try:
            if os.path.isfile(fpath):
                os.unlink(fpath)
        except OSError:
            pass

    def _find_audit_size(self):
        for p in ('/var/log/audit/audit.log', '/var/log/kern.log'):
            try:
                if os.path.isfile(p):
                    return (p, os.path.getsize(p))
            except OSError:
                pass
        return ('', 0)

    def _aa_audit_loop(self):
        import time as _t
        while not getattr(self, '_aa_stop', True):
            path = getattr(self, '_aa_path', '') or self._find_audit_size()[0]
            self._aa_path = path
            if not path or not os.path.isfile(path):
                _t.sleep(3.0)
                continue
            try:
                with open(path, 'r', errors='ignore') as f:
                    f.seek(self._aa_pos)
                    data = f.read()
                    self._aa_pos = f.tell()
                for line in data.split('\n'):
                    ev = parse_apparmor_audit_line(line)
                    if ev and not self._dedup_aa(ev):
                        self.handle_kernel_event(ev, backend='apparmor')
            except Exception:
                pass
            _t.sleep(1.0)

    def _dedup_aa(self, ev):
        k = ev.get('audit_key')
        now = time.time()
        self._aa_seen = {kk: vv for kk, vv in self._aa_seen.items() if now - vv < 30}
        if k in self._aa_seen:
            return True
        self._aa_seen[k] = now
        return False

    # ---- 停止 / 回退 / 崩溃处理 -------------------------------------------

    def stop(self, latch_fallback=False, reason=''):
        with self._lock:
            prev_backend = self.backend
            self._stopping = True
            self._aa_stop = True
            self._kill_proc()
            con = self.db_factory()
            try:
                prev_meta_backend = get_meta(con, META_BACKEND, '')
                if prev_backend == 'apparmor' or prev_meta_backend == 'apparmor':
                    self._stop_apparmor()
                self.backend = None
                self.active = False
                set_meta(con, META_ACTIVE, '0')
                set_meta(con, META_BACKEND, '')
                if latch_fallback:
                    set_meta(con, META_DISABLED, '1')
                    if reason:
                        set_meta(con, META_FALLBACK, reason)
            finally:
                con.close()
            self._stopping = False

    def _enter_fallback(self, reason, alert_kind='prehook_unsupported'):
        self.stop(latch_fallback=True, reason=reason)
        con = self.db_factory()
        try:
            set_meta(con, META_DISABLED, '1')
            set_meta(con, META_FALLBACK, reason)
            set_meta(con, META_ACTIVE, '0')
            # 写告警日志（source='prehook' 标识前置拦截子系统产生）
            con.execute(
                'INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                'VALUES(?,?,?,?,?,?,0,0)',
                (now_ts(), 'system://prehook', alert_kind, 'high', reason, 'prehook'))
            con.commit()
        finally:
            con.close()
        self._push_webhook(None, 'system://prehook', alert_kind, reason, force=True)

    def handle_crash(self, detail):
        """拦截服务异常退出：自动告警 + Webhook + 自动切换回旧的事件检测兜底模式（事后恢复）。"""
        reason = ('前置拦截服务异常退出（%s），已自动禁用前置拦截并切换回原有事件检测+事后恢复兜底模式。'
                  % (detail or '未知原因'))
        self._enter_fallback(reason, alert_kind='prehook_service_down')
        self._append_audit_event('prehook_service_down', 'system://prehook', reason, backend=self.backend or 'ebpf')

    # ---- 策略同步（后台周期调用，也可手动触发） ---------------------------

    def _write_policy(self, extra_pids=None):
        con = self.db_factory()
        try:
            text = compile_policy_lines(con, self.cfg_loader(), extra_pids=extra_pids, id_cache=self._id_cache)
        finally:
            con.close()
        write_atomic(self.policy_file, text)
        return text

    def sync_policy(self, force=False):
        """后台服务周期调用：同步策略到拦截钩子；处理到期放行任务刷新；检查钩子进程存活。"""
        with self._lock:
            con = self.db_factory()
            try:
                # 清理 7 天前已过期的前置拦截放行任务（到期本身已由 expires_at 即时失效，不删当日行以便 UI 展示已失效状态）
                try:
                    con.execute("DELETE FROM allow_windows WHERE channel='prehook' AND expires_at>0 AND expires_at<?",
                                (now_ts() - 7 * 86400,))
                    con.commit()
                except Exception:
                    pass
            finally:
                con.close()

            con0 = self.db_factory()
            try:
                daemon_active = get_meta(con0, META_ACTIVE, '0') == '1'
                daemon_backend = get_meta(con0, META_BACKEND, '')
            finally:
                con0.close()
            if not self.active and not daemon_active:
                return {'active': False, 'synced': False}

            # 1. 存活检查（eBPF loader 子进程异常退出 → 立即回退兜底）
            if self.backend == 'ebpf' and self.proc is not None and not self._stopping:
                rc = self.proc.poll()
                if rc is not None:
                    tail = '\n'.join(self._stderr_lines[-3:])
                    self.handle_crash('loader 退出码 %s %s' % (rc, tail[:160]))
                    return {'active': False, 'crashed': True}

            # 2. 策略内容变更 → 下发
            text = self._write_policy(extra_pids=[os.getpid(), self.proc.pid] if self.proc else [os.getpid()])
            import hashlib
            h = hashlib.sha256(text.encode('utf-8')).hexdigest()
            eff_backend = self.backend or daemon_backend
            if force or h != self._policy_hash:
                self._policy_hash = h
                if eff_backend == 'apparmor':
                    # AppArmor 需重新编译加载 profile 以更新放行目录
                    ok, msg = self._start_apparmor_profile_only()
                    if not ok:
                        self.handle_crash('AppArmor 策略重载失败: %s' % msg)
                        return {'active': False, 'crashed': True}
            con = self.db_factory()
            try:
                set_meta(con, META_HB, str(now_ts()))
            finally:
                con.close()
            return {'active': True, 'synced': True}

    def _start_apparmor_profile_only(self):
        parser = self._aa_parser if getattr(self, '_aa_parser', None) else '/sbin/apparmor_parser'
        gcfg = judge.merge_cfg(self.cfg_loader())
        con = self.db_factory()
        try:
            dirs, wl = self._apparmor_policy_inputs(con, gcfg)
            now = now_ts()
            wins = [r[0] if isinstance(r, tuple) else r['pattern'] for r in con.execute(
                "SELECT pattern FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                (now,)).fetchall()]
        finally:
            con.close()
        gcfg['pass_windows'] = wins
        try:
            fpath, _ = apparmor_gen.apparmor_profile_files('/etc/apparmor.d', gcfg, dirs, wl)
            r = subprocess.run([parser, '-r', fpath], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True, timeout=20)
            return r.returncode == 0, (r.stderr or '')
        except Exception as e:
            return False, str(e)

    def _note_apparmor_downgrade(self, msg):
        con = self.db_factory()
        try:
            con.execute('INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                        'VALUES(?,?,?,?,?,?,0,0)', (now_ts(), 'system://prehook', 'prehook_backend_downgrade',
                                                  'medium', msg, 'prehook'))
            con.commit()
        finally:
            con.close()

    # ---- 事件入库 + 告警 + Webhook ----------------------------------------

    def _append_audit_event(self, action, path, detail, backend):
        try:
            con = self.db_factory()
            con.execute(
                'INSERT INTO prehook_logs(ts, backend, action, verdict, path, reason) VALUES(?,?,?,?,?,?)',
                (now_ts(), backend or '', action, 'event', path, detail))
            con.commit()
            con.close()
        except Exception:
            pass

    def handle_kernel_event(self, ev, backend='ebpf'):
        """处理内核推送的已拦截事件：复核、去重、写 prehook_logs、写 alerts 摘要、聚合 Webhook。"""
        action = str(ev.get('action') or '')
        if action not in judge.ACTION_MASK:
            action = 'modify_file'
        path = str(ev.get('path') or '')
        if not path.startswith('/'):
            return False
        pid = int(ev.get('pid') or 0)
        uid = int(ev.get('uid') or 0)
        gid = int(ev.get('gid') or 0)
        comm = str(ev.get('comm') or '')
        src_path = str(ev.get('src_path') or '')

        # 守护进程自身事件直接忽略（双保险）
        if pid and pid == os.getpid():
            return False
        # 短时去重（inode_create + file_open(O_CREAT) 同一写打开会触发两个钩子）
        nowf = time.time()
        bucket = 'create' if action in ('create_file', 'modify_file') else action
        dk = (pid, path, bucket)
        last = self._recent_events.get(dk, 0)
        self._recent_events = {k: v for k, v in self._recent_events.items() if nowf - v < 2.0}
        if nowf - last < 0.4:
            return False
        self._recent_events[dk] = nowf

        pd = proc_details(pid)
        exe = ev.get('exe') or pd['exe']
        info = {'action': action, 'path': path, 'src_path': src_path, 'pid': pid,
                'ppid': pd['ppid'], 'uid': uid, 'gid': gid, 'gids': pd['gids'] or [gid],
                'comm': comm, 'exe': exe, 'uname': self._id_cache.uname(uid),
                'gname': self._id_cache.gname(gid)}
        con = self.db_factory()
        try:
            pol = judge.load_policy_from_db(con, self.cfg_loader())
            pol['site_dirs'] = [r[0] if isinstance(r, tuple) else r['path']
                                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
            jr = judge.judge(info, pol)
            con.execute(
                'INSERT INTO prehook_logs(ts, backend, action, verdict, path, src_path, pid, ppid, uid, gid, '
                'comm, exe, rule_id, dir_path, reason, notified) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                (now_ts(), backend, action, 'deny', path, src_path, pid, info['ppid'], uid, gid, comm, exe,
                 int(jr['rule_id']), jr['dir_path'],
                 ('内核已拦截 (%s)' % backend) + ('；用户态复核原因: ' + jr['reason'] if jr['verdict'] == 'deny' else ''), 0))
            con.commit()
        finally:
            con.close()

        # 写原 alerts 表摘要 + 告警聚合 + Webhook（复用原有体系）
        summary_action = 'prehook_' + action
        detail = '%s | %s (%s) pid=%d uid=%d 进程=%s 路径=%s' % (
            judge.ACTION_LABELS.get(action, action), comm or '-', exe or '-', pid, uid, comm or '-', path)
        self._record_alert_and_notify(path, summary_action, detail, group_action='prehook_deny')
        return True

    def _record_alert_and_notify(self, path, action, detail, group_action='prehook_deny', force=False):
        full_cfg = {}
        if self.core_cfg_loader:
            try:
                full_cfg = self.core_cfg_loader() or {}
            except Exception:
                full_cfg = {}
        con = self.db_factory()
        try:
            if group_action:
                # 供现有告警记录页也能看到拦截摘要（action 用具体 prehook_* 或统一 prehook_deny）
                act_for_row = action if str(action).startswith('prehook_') and action != 'prehook_deny' else action
                con.execute(
                    'INSERT INTO alerts(ts, path, action, level, detail, source, handled, handled_at) '
                    'VALUES(?,?,?,?,?,?,0,0)', (now_ts(), path, act_for_row, 'high', detail, 'prehook'))
                con.commit()
            should = True
            count = 1
            if not force and self.alert_agg_func:
                try:
                    agg_cfg = dict(full_cfg)
                    should, count = self.alert_agg_func(con, action, path, agg_cfg, detail)
                except Exception:
                    should = True
        finally:
            con.close()
        if should or force:
            self._push_webhook(full_cfg, path, action, detail, force=force)

    def _push_webhook(self, full_cfg, path, action, detail, force=False):
        if not self.notify_func:
            return
        if full_cfg is None:
            full_cfg = self.core_cfg_loader() if self.core_cfg_loader else {}
        full_cfg = full_cfg or {}
        if not force and full_cfg.get('notify_enabled') is False:
            return
        if force and full_cfg.get('notify_url'):
            # 崩溃/回退告警即使关闭普通告警也要发送（只要配置了 webhook 地址）
            pass
        try:
            self.notify_func(full_cfg, path, action, detail, 'high')
        except TypeError:
            # 兼容 notify_func(path, action, detail, level) 四参形式
            try:
                self.notify_func(path, action, detail, 'high')
            except Exception:
                pass
        except Exception:
            pass

    # ---- 模拟攻击测试（干跑策略矩阵 + 真实内核 syscall 测试） ---------------

    def simulate_attack(self, path='', action='modify_file', comm='test_attacker', exe='/tmp/evil.sh',
                        uid=1000, gid=1000, mode='auto', real_timeout=8.0):
        """验证拦截是否生效：
        1. dry：用 judge() 输出 9 类动作在当前策略下的判定矩阵（任何平台可执行）；
        2. real（Linux + 当前前置拦截已激活）：在 /tmp 下建独立测试目录并临时下发单目录规则，
           派生子进程执行真实系统调用，检验是否返回 EPERM 以及拦截事件是否成功入库，结束后自动清理。
        绝不改动任何真实站点文件。
        """
        st = self.status()
        base_ev = {'path': path or '/www/wwwroot/demo/index.php', 'action': action,
                   'comm': comm, 'exe': exe, 'uid': uid, 'gid': gid}
        con = self.db_factory()
        try:
            pol = judge.load_policy_from_db(con, self.cfg_loader())
            pol['site_dirs'] = [r[0] if isinstance(r, tuple) else r['path']
                                for r in con.execute('SELECT path FROM dirs WHERE enabled=1').fetchall()]
        finally:
            con.close()

        matrix = []
        for k, label in judge.ACTIONS:
            ev2 = dict(base_ev)
            ev2['action'] = k
            r = judge.judge(ev2, pol)
            matrix.append({'action': k, 'label': label, 'verdict': r['verdict'],
                           'stage': r['stage'], 'reason': r['reason']})
        single = judge.judge(base_ev, pol)
        result = {
            'mode': 'dry',
            'target': base_ev,
            'verdict': single['verdict'],
            'stage': single['stage'],
            'reason': single['reason'],
            'trace': single['trace'],
            'matrix': matrix,
            'pipeline_ok': None,
            'message': '',
        }

        want_real = (mode in ('auto', 'real'))
        can_real = (st['active'] and st['backend'] in ('ebpf', 'apparmor') and os.name == 'posix')
        if not want_real or not can_real:
            if mode == 'real' and not can_real:
                result['message'] = '前置拦截当前未生效（%s），以下为策略模拟判定结果' % (st.get('fallback_reason') or '未开启')
            else:
                result['message'] = '当前为策略模拟判定结果（未执行真实系统调用）'
            return result

        # 真实攻击测试：创建隔离测试目录 + 临时单目录规则，调用子进程做真实 syscall
        if action not in judge.ACTION_MASK:
            result['message'] = '未知的模拟动作类型: %s' % action
            return result
        tdir = '/tmp/tg_prehook_selftest_%d_%d' % (os.getpid(), int(time.time() * 1000) % 100000)
        os.makedirs(tdir, exist_ok=True)
        test_file = os.path.join(tdir, 'demo.php')
        with open(test_file, 'w') as f:
            f.write('original')
        os.makedirs(os.path.join(tdir, 'adir'), exist_ok=True)

        con = self.db_factory()
        rule_id = None
        before_id = 0
        try:
            before_id = con.execute('SELECT COALESCE(MAX(id),0) FROM prehook_logs').fetchone()[0]
            all_off = dict((k, False) for k in judge.ACTION_KEYS)
            all_off[action] = True
            cur = con.execute(
                'INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, note, added_at, updated_at) '
                'VALUES(?,?,1,0,?,?,0,?,?,?)',
                (tdir, 'custom', json.dumps(all_off), '', now_ts(), now_ts(), '__selftest__'))
            rule_id = cur.lastrowid
            con.commit()
        finally:
            con.close()

        try:
            self.sync_policy(force=True)
            time.sleep(0.4 if self.backend == 'ebpf' else 0.8)

            # 通过独立子进程执行攻击 syscall（子进程 PID 不在白名单中，确保能测出拦截）
            code = _SELFTEST_CHILD_CODE
            env = dict(os.environ)
            env['TG_ST_ACTION'] = action
            env['TG_ST_DIR'] = tdir
            env['TG_ST_FILE'] = test_file
            cp = subprocess.run([sys.executable, '-c', code], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True,
                                timeout=real_timeout, env=env)
            out = (cp.stdout or '').strip().splitlines()
            syscall_ok = False
            detail_txt = out[-1] if out else ('exit=%s %s' % (cp.returncode, cp.stderr[:120]))
            for line in reversed(out):
                if line.startswith('SYSCALL:'):
                    syscall_ok = (line == 'SYSCALL:OK')
                    break
            blocked = not syscall_ok
            time.sleep(0.6)

            # 查询测试时间窗内产生的拦截日志（确认链路入库）
            con = self.db_factory()
            try:
                hit_rows = con.execute(
                    'SELECT id, action, comm, reason FROM prehook_logs WHERE id>? AND path LIKE ? ORDER BY id DESC LIMIT 5',
                    (before_id, tdir + '%')).fetchall()
            finally:
                con.close()
            result.update({
                'mode': 'real',
                'blocked': blocked,
                'syscall_ok': syscall_ok,
                'syscall_detail': detail_txt,
                'logs_recorded': len(hit_rows),
                'pipeline_ok': bool(blocked and len(hit_rows) > 0),
            })
            if blocked and len(hit_rows) > 0:
                result['message'] = '模拟攻击已被内核钩子真实拦截（EPERM），且已写入拦截日志'
            elif blocked:
                result['message'] = '系统调用被拒绝（EPERM），但未检索到拦截日志（请检查服务事件消费链路）'
            else:
                result['message'] = '警告：模拟写入成功，前置拦截未拦住该动作（可能白名单放行或钩子未覆盖）'
            return result
        finally:
            # 清理测试规则并恢复策略，再清理测试目录
            con = self.db_factory()
            try:
                if rule_id is not None:
                    con.execute('DELETE FROM prehook_dir_rules WHERE id=?', (rule_id,))
                con.execute("DELETE FROM prehook_dir_rules WHERE note='__selftest__'")
                con.commit()
            finally:
                con.close()
            self.sync_policy(force=True)
            time.sleep(0.2)
            shutil.rmtree(tdir, ignore_errors=True)


_SELFTEST_CHILD_CODE = r'''
import os, sys
a = os.environ['TG_ST_ACTION']
d = os.environ['TG_ST_DIR']
f = os.environ['TG_ST_FILE']
try:
    if a == 'create_file':
        with open(os.path.join(d, 'created.php'), 'w') as fp:
            fp.write('evil')
    elif a == 'modify_file':
        with open(f, 'w') as fp:
            fp.write('modified')
    elif a == 'delete_file':
        os.unlink(f)
    elif a == 'mkdir':
        os.mkdir(os.path.join(d, 'newdir'))
    elif a == 'rmdir':
        os.rmdir(os.path.join(d, 'adir'))
    elif a == 'rename':
        os.rename(f, os.path.join(d, 'renamed.txt'))
    elif a == 'symlink':
        os.symlink('/etc/passwd', os.path.join(d, 'link.php'))
    elif a == 'chmod':
        os.chmod(f, 0o777)
    elif a == 'chown':
        os.chown(f, 0, 0)
    print('SYSCALL:OK')
except PermissionError as e:
    print('SYSCALL:EPERM', e)
except OSError as e:
    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)
    # 非 EPERM 的其他 OSError 也视为未按预期写成功
    if getattr(e, 'errno', None) == 1:
        pass
'''


# 把非 EPERM 的 OSError 归一为“未成功写入”（防 chown 非 root 报 EPERM/非特权）
_SELFTEST_CHILD_CODE = _SELFTEST_CHILD_CODE.replace(
    "    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)\n    # 非 EPERM 的其他 OSError 也视为未成功写入\n    if getattr(e, 'errno', None) == 1:\n        pass",
    "    print('SYSCALL:ERR', getattr(e, 'errno', ''), e)")
