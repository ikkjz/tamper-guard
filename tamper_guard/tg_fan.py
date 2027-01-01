# -*- coding: utf-8 -*-
"""
tamper_guard fanotify 预拦截与进程溯源引擎
==========================================
纯标准库 ctypes 直调 libc，不依赖第三方包。提供三层能力：

1. 权限事件预拦截（写入/执行前决策，返回 FAN_ALLOW / FAN_DENY）
   - FAN_OPEN_EXEC_PERM：受保护目录内任何文件被执行前拦截
   - FAN_OPEN_PERM：高危路径（上传目录脚本、用户配置、隔离区、判定为 Webshell
     的文件、自定义 protect 规则）被任何进程 open 前拦截
2. 通知事件携带 pid：与 inotify 并跑，给每一次文件变更补上
   uid / gid / pid / ppid / exe / cmdline 与进程链，解决 inotify 无来源的问题
3. 策略决策纯函数 decide()：不依赖内核，可离线单测

内核要求：Linux >= 5.0（FAN_OPEN_EXEC_PERM）/ >= 4.15（基础权限事件）；
容器内需具备 CAP_SYS_ADMIN。初始化失败时抛出 FanUnavailable，由调用方降级回 inotify。
"""
import os
import re
import time
import errno
import ctypes
import ctypes.util
import struct
import fnmatch

# ---- fanotify 常量（linux/fanotify.h） ------------------------------------
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_CLASS_NOTIF = 0x00000000
FAN_CLASS_CONTENT = 0x00000004
FAN_CLASS_PRE_CONTENT = 0x00000008

FAN_MODIFY = 0x00000002
FAN_ATTRIB = 0x00000004
FAN_CLOSE_WRITE = 0x00000008
FAN_MOVED_FROM = 0x00000040
FAN_MOVED_TO = 0x00000080
FAN_CREATE = 0x00000100
FAN_DELETE = 0x00000200
FAN_DELETE_SELF = 0x00000400
FAN_MOVE_SELF = 0x00000800
FAN_Q_OVERFLOW = 0x00004000
FAN_IGNORED = 0x00008000
FAN_OPEN_PERM = 0x00010000
FAN_ACCESS_PERM = 0x00020000
FAN_OPEN_EXEC_PERM = 0x00040000
FAN_ONDIR = 0x40000000
FAN_EVENT_ON_CHILD = 0x08000000

FAN_MARK_ADD = 0x00000001
FAN_MARK_REMOVE = 0x00000002
FAN_MARK_FLUSH = 0x00000008
FAN_MARK_ONLYDIR = 0x00000008
FAN_MARK_MOUNT = 0x00000010
FAN_MARK_FILESYSTEM = 0x00000100

FAN_ALLOW = 0x01
FAN_DENY = 0x02
FAN_NOFD = -1
AT_FDCWD = -100

O_RDONLY = 0
O_LARGEFILE = 0x8000 if os.name == 'posix' else 0
O_CLOEXEC = 0o2000000 if os.name == 'posix' else 0

# struct fanotify_event_metadata { u32 event_len; u8 vers; u8 reserved; u16 metadata_len;
#                                  u64 mask; s32 fd; s32 pid; }
_EVENT_HDR = struct.Struct('IBBHQii')
# struct fanotify_response { s32 fd; u32 response; }
_RESP = struct.Struct('iI')

PERM_MASK = FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM | FAN_ACCESS_PERM
NOTIFY_MASK = (FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE | FAN_CREATE | FAN_DELETE
               | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_DELETE_SELF | FAN_MOVE_SELF)
BASE_NOTIFY_MASK = FAN_MODIFY | FAN_ATTRIB | FAN_CLOSE_WRITE | FAN_MOVED_FROM | FAN_MOVED_TO \
    | FAN_CREATE | FAN_DELETE | FAN_DELETE_SELF | FAN_MOVE_SELF


class FanUnavailable(Exception):
    """fanotify 不可用（内核过低 / 权限不足 / 容器限制），调用方应降级。"""


def _load_libc():
    name = ctypes.util.find_library('c')
    lib = None
    for cand in ([name] if name else []) + ['libc.so.6', None]:
        try:
            lib = ctypes.CDLL(cand, use_errno=True) if cand else ctypes.CDLL(None, use_errno=True)
            break
        except Exception:
            continue
    if lib is None:
        raise FanUnavailable('libc 不可用')
    return lib


class FanEvent(object):
    __slots__ = ('mask', 'pid', 'path', 'is_perm', 'fd')

    def __init__(self, mask, pid, path, is_perm, fd):
        self.mask = mask
        self.pid = pid
        self.path = path
        self.is_perm = is_perm
        self.fd = fd

    def __repr__(self):
        return 'FanEvent(mask=0x%x pid=%d perm=%s path=%s)' % (self.mask, self.pid, self.is_perm, self.path)


class Fanotify(object):
    """轻量封装：init / mark / 读事件 / 回复权限决策。"""

    def __init__(self):
        self.libc = _load_libc()
        self.libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        self.libc.fanotify_init.restype = ctypes.c_int
        self.libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64,
                                            ctypes.c_int, ctypes.c_char_p]
        self.libc.fanotify_mark.restype = ctypes.c_int
        flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK
        ev_flags = O_RDONLY | O_LARGEFILE | O_CLOEXEC
        fd = self.libc.fanotify_init(flags, ev_flags)
        if fd < 0:
            err = ctypes.get_errno()
            raise FanUnavailable('fanotify_init 失败: %s (errno=%d)' % (os.strerror(err), err))
        self.fd = fd
        self._closed = False

    def mark(self, path, mask):
        rc = self.libc.fanotify_mark(self.fd, FAN_MARK_ADD, mask, AT_FDCWD, path.encode('utf-8'))
        if rc < 0:
            err = ctypes.get_errno()
            raise OSError(err, 'fanotify_mark %s 失败: %s' % (path, os.strerror(err)))
        return True

    def unmark(self, path, mask):
        if self._closed:
            return False
        rc = self.libc.fanotify_mark(self.fd, FAN_MARK_REMOVE, mask, AT_FDCWD, path.encode('utf-8'))
        if rc < 0:
            return False
        return True

    def read(self):
        """读取一批事件。返回 (events, overflow)。权限事件必须调用 respond()。"""
        events = []
        overflow = False
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except (BlockingIOError, InterruptedError):
                break
            except OSError as e:
                if e.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise
            if not buf:
                break
            off = 0
            n = len(buf)
            while off + _EVENT_HDR.size <= n:
                event_len, vers, _res, meta_len, mask, efd, pid = _EVENT_HDR.unpack_from(buf, off)
                if event_len < _EVENT_HDR.size:
                    break
                next_off = off + event_len
                if mask & FAN_Q_OVERFLOW:
                    overflow = True
                else:
                    path = ''
                    if efd >= 0:
                        try:
                            path = os.readlink('/proc/self/fd/%d' % efd)
                        except OSError:
                            path = ''
                    is_perm = bool(mask & PERM_MASK)
                    if is_perm:
                        # 权限事件：fd 由 respond() 负责回复并关闭，未回复会挂住调用进程
                        ev = FanEvent(mask, pid, path, True, efd)
                    else:
                        if efd >= 0:
                            try:
                                os.close(efd)
                            except OSError:
                                pass
                        ev = FanEvent(mask, pid, path, False, -1)
                    events.append(ev)
                off = next_off
        return events, overflow

    def respond(self, ev, allow):
        """回复权限事件并关闭 fd。任何异常都不能让 fd 泄漏。"""
        if not ev.is_perm or ev.fd < 0:
            return
        try:
            os.write(self.fd, _RESP.pack(ev.fd, FAN_ALLOW if allow else FAN_DENY))
        except OSError:
            pass
        try:
            os.close(ev.fd)
        except OSError:
            pass
        ev.fd = -1

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            os.close(self.fd)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# 进程溯源：/proc/<pid> 读取
# ---------------------------------------------------------------------------

_PROC_CACHE = {}
_PROC_CACHE_TTL = 1.0


def _read_text(path, limit=4096):
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return f.read(limit)
    except Exception:
        return ''


def pid_info(pid, use_cache=True):
    """返回进程信息 dict：pid, ppid, uid, gid, name, exe, cmd。读不到返回尽量多的默认值。"""
    pid = int(pid or 0)
    if pid <= 0:
        return {'pid': 0, 'ppid': 0, 'uid': -1, 'gid': -1, 'name': '', 'exe': '', 'cmd': ''}
    now = time.time()
    if use_cache:
        hit = _PROC_CACHE.get(pid)
        if hit and now - hit[0] < _PROC_CACHE_TTL:
            return dict(hit[1])
    info = {'pid': pid, 'ppid': 0, 'uid': -1, 'gid': -1, 'name': '', 'exe': '', 'cmd': ''}
    base = '/proc/%d' % pid
    status = _read_text(base + '/status', 8192)
    if status:
        for line in status.splitlines():
            if line.startswith('Name:'):
                info['name'] = line[5:].strip()
            elif line.startswith('PPid:'):
                try:
                    info['ppid'] = int(line[5:].strip())
                except ValueError:
                    pass
            elif line.startswith('Uid:'):
                parts = line[4:].split()
                if parts:
                    try:
                        info['uid'] = int(parts[0])
                    except ValueError:
                        pass
            elif line.startswith('Gid:'):
                parts = line[4:].split()
                if parts:
                    try:
                        info['gid'] = int(parts[0])
                    except ValueError:
                        pass
    try:
        info['exe'] = os.readlink(base + '/exe')
    except OSError:
        info['exe'] = ''
    raw = _read_text(base + '/cmdline', 2048)
    if raw:
        parts = [p for p in raw.split('\x00') if p]
        info['cmd'] = ' '.join(parts)[:400]
    if use_cache:
        if len(_PROC_CACHE) > 4096:
            _PROC_CACHE.clear()
        _PROC_CACHE[pid] = (now, dict(info))
    return info


def process_chain(pid, depth=4):
    """向上回溯父进程，返回 [{'pid','name','exe'}, ...]（由近到远，最多 depth 层）。"""
    chain = []
    seen = set()
    cur = int(pid or 0)
    while cur > 0 and len(chain) < depth and cur not in seen:
        seen.add(cur)
        info = pid_info(cur, use_cache=False)
        chain.append({'pid': cur, 'name': info.get('name') or '', 'exe': info.get('exe') or ''})
        cur = int(info.get('ppid') or 0)
    return chain


def prov_text(proc):
    """把进程信息压缩成一行，写入告警 / 审计的 detail。"""
    if not proc:
        return ''
    pid = proc.get('pid') or proc.get('_pid') or 0
    uid = proc.get('uid', -1)
    exe = proc.get('exe') or ''
    cmd = (proc.get('cmd') or '')[:160]
    chain = proc.get('chain') or []
    parts = []
    if pid:
        parts.append('pid=%s' % pid)
    if uid is not None and uid >= 0:
        parts.append('uid=%s' % uid)
    if exe:
        parts.append('exe=%s' % exe)
    if cmd:
        parts.append('cmd=%s' % cmd)
    if len(chain) > 1:
        parts.append('ppid=%s(%s)' % (chain[1].get('pid'), chain[1].get('name') or ''))
    if not parts:
        return ''
    return 'by[' + ' '.join(parts) + ']'


# ---------------------------------------------------------------------------
# 策略：纯函数，可离线单测
# ---------------------------------------------------------------------------

# 高危路径默认规则：pattern 语法同 path_excluded（fnmatch 子串形式），按顺序匹配
DEFAULT_DEFEND_RULES = [
    # 上传目录里的可执行脚本：正常业务不存在，任何 open 直接拒绝
    ('*/uploads/*.php', 'open', '上传目录中的 PHP 脚本被访问'),
    ('*/uploads/*.phtml', 'open', '上传目录中的 PHTML 脚本被访问'),
    ('*/uploads/*.php5', 'open', '上传目录中的 PHP5 脚本被访问'),
    ('*/uploads/*.phar', 'open', '上传目录中的 PHAR 文件被访问'),
    ('*/upload/*.php', 'open', '上传目录中的 PHP 脚本被访问'),
    ('*/attachment/*.php', 'open', '附件目录中的 PHP 脚本被访问'),
    ('*/attachments/*.php', 'open', '附件目录中的 PHP 脚本被访问'),
    # 用户级配置注入：.user.ini 的 auto_prepend_file 会让任意目录被挂马
    ('*/.user.ini', 'open', '用户级 ini 配置被访问'),
    ('*/.htaccess', 'open', 'Apache 目录配置被访问'),
    # 隔离区
    ('*/quarantine/*', 'open', '隔离区文件被访问'),
    ('*/quarantine/*', 'exec', '隔离区文件被执行'),
]

# 受保护目录内允许执行的后缀（业务脚本本来就不该被 exec 语义执行，除了解释器本身）
DEFAULT_EXEC_EXT = (
    '.php', '.php3', '.php4', '.php5', '.php7', '.phtml', '.pht', '.phar', '.inc',
    '.jsp', '.jspx', '.asp', '.aspx', '.ashx', '.cer', '.cgi', '.pl', '.py', '.sh', '.lua',
)


def match_pattern(path, pattern):
    """pattern 匹配：支持三种写法
    - 以 / 开头：整路径 glob，如 /www/wwwroot/*/uploads/*.php
    - 以 */ 开头或含 *：先按 fnmatch 整路径匹配，再按目录段包含匹配
    - 其它：当 basename 后缀/名称匹配
    """
    if not pattern:
        return False
    p = path.replace('\\', '/')
    pat = pattern.strip()
    if fnmatch.fnmatchcase(p, pat):
        return True
    if pat.startswith('*/'):
        tail = pat[2:]
        return fnmatch.fnmatchcase(p, '*' + tail)
    if '/' not in pat:
        return fnmatch.fnmatchcase(os.path.basename(p), pat)
    return fnmatch.fnmatchcase(p, '*' + pat)


def policy_allows(path, kind, rules, allow_pids=None, allow_uids=None, proc=None, pid=0):
    """core 决策：返回 (allow: bool, rule: dict|None, reason: str)

    判定顺序：
      1. 白名单进程（pid）→ 放行
      2. 白名单 uid（默认只信任 root 自身）→ 放行
      3. 命中规则（kind 对应 open / exec）→ 拒绝
      4. 其余放行
    """
    allow_pids = allow_pids or ()
    allow_uids = allow_uids or ()
    if pid and pid in allow_pids:
        return True, None, 'allow_pid'
    uid = (proc or {}).get('uid', -1)
    if uid is not None and uid in allow_uids:
        return True, None, 'allow_uid'
    for r in rules or ():
        if not r.get('enabled', True):
            continue
        rk = r.get('kind') or 'open'
        if rk != 'both' and rk != kind:
            continue
        if match_pattern(path, r.get('pattern') or ''):
            return False, r, r.get('note') or ('规则命中: ' + (r.get('pattern') or ''))
    return True, None, 'no_rule'


def norm_rules(rows):
    """把数据库 defend_rules 行（sqlite3.Row / dict）转成纯 dict 列表。"""
    out = []
    for r in rows or ():
        try:
            d = dict(r)
        except Exception:
            d = r
        out.append({
            'id': d.get('id'),
            'pattern': d.get('pattern') or '',
            'kind': d.get('kind') or 'open',
            'enabled': bool(d.get('enabled', 1)),
            'note': d.get('note') or '',
            'source': d.get('source') or 'manual',
        })
    return out


def doc():
    """返回一段能力说明（面板展示用）。"""
    return (
        'fanotify 预拦截：内核在文件被 open/exec 之前询问插件，命中保护规则直接返回拒绝，'
        '攻击进程拿不到文件句柄，也不存在「写完再还原」的时间窗；同时每个事件都带 pid，'
        '插件据此补齐 uid / exe / cmdline / 父进程链，回答「谁在什么时候改的」。'
    )
