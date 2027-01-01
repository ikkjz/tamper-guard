# -*- coding: utf-8 -*-
"""
tamper_guard 实时防护守护进程
=============================
基于 Linux inotify（ctypes 直调 libc，无第三方依赖）递归监听受保护目录：
- 事件去抖后调用 Guard.verify_path 做内容校验 / 自动恢复 / 拦截
- 保护目录、白名单、配置变更自动热加载（2 秒轮询数据库与配置文件签名）
- 按 scan_interval 定时执行全量扫描兜底（防止 inotify 队列溢出漏事件）
"""
import os
import sys
import time
import select
import signal
import struct
import ctypes
import ctypes.util
import logging
import threading
from logging.handlers import RotatingFileHandler

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import tg_core as core
try:
    import tg_fan as fan
except Exception:  # 非 Linux 环境（本地单测）没有 fanotify 支持
    fan = None

IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000

WATCH_MASK = (IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO
              | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF)
EVENT_HDR = struct.Struct('iIII')
SYSTEM_SKIP = ('/proc', '/sys', '/dev', '/run')


class Inotify(object):
    def __init__(self):
        libname = ctypes.util.find_library('c')
        if libname:
            self.libc = ctypes.CDLL(libname, use_errno=True)
        else:
            # musl 等环境 find_library 可能返回 None，直接取当前进程全局符号
            self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_add_watch.restype = ctypes.c_int
        self.libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self.libc.inotify_rm_watch.restype = ctypes.c_int
        flags = os.O_NONBLOCK | getattr(os, 'O_CLOEXEC', 0)
        fd = self.libc.inotify_init1(flags)
        if fd < 0:
            err = ctypes.get_errno()
            raise OSError(err, 'inotify_init1 failed: %s' % os.strerror(err))
        self.fd = fd

    def add(self, path, mask):
        wd = self.libc.inotify_add_watch(self.fd, path.encode('utf-8'), mask)
        if wd < 0:
            return -1, os.strerror(ctypes.get_errno())
        return wd, ''

    def rm(self, wd):
        try:
            return self.libc.inotify_rm_watch(self.fd, wd)
        except Exception:
            return -1

    def read(self):
        events = []
        while True:
            try:
                buf = os.read(self.fd, 65536)
            except (BlockingIOError, InterruptedError):
                break
            except OSError:
                break
            if not buf:
                break
            off = 0
            n = len(buf)
            while off + EVENT_HDR.size <= n:
                wd, mask, _cookie, ln = EVENT_HDR.unpack_from(buf, off)
                raw = buf[off + EVENT_HDR.size: off + EVENT_HDR.size + ln]
                name = raw.split(b'\x00', 1)[0].decode('utf-8', 'replace')
                off += EVENT_HDR.size + ln
                events.append((wd, mask, name))
        return events

    def close(self):
        try:
            if self.fd is not None and self.fd >= 0:
                os.close(self.fd)
        except OSError:
            pass
        self.fd = -1


class Daemon(object):
    def __init__(self):
        core.ensure_env()
        self.guard = core.Guard(source='daemon')
        self.cfg = self.guard.cfg
        self.inot = Inotify()
        self.wd_dir = {}
        self.dir_wd = {}
        self.pending = {}
        self.entries = []
        self.entries_sig = None
        self.cfg_sig = None
        self.running = True
        self.scan_requested = False
        self.last_scan = time.time()
        self.last_reload_check = 0.0
        self.last_hb = 0.0
        self.last_selfcheck = 0.0
        self.selfcheck_state = ''
        self.audit_ok = True
        self.rolling_state = ''
        self._audit_head = 0
        self._hb_thread = None
        self._rv_thread = None
        self._log_thread = None
        self._digest_thread = None
        self.watch_limit_warned = False
        self.log = self._setup_log()
        # ---- v1.3：fanotify 预拦截 + 进程溯源 ----
        self.fan = None
        self.fan_reason = ''
        self.fan_marks = set()
        self.hot_dirs = set()
        self.prov = {}
        self.defend_rules = []
        self.allow_uids = set()
        self.allow_pids = set()
        self.defend_enabled = False
        self.fan_denied = 0
        # ---- v1.3：访问日志轮询 / 告警摘要 ----
        self.access_offsets = {}
        self.access_leftover = {}
        self.last_access = 0.0
        self.last_digest = 0.0
        self.access_state = ''
        self.guard_lock = threading.Lock()
        self.init_defend()
        self.init_fan()

    # ---- v1.3：预拦截策略加载 ---------------------------------------------

    def _parse_id_set(self, text):
        out = set()
        for part in str(text or '').replace(';', ',').split(','):
            part = part.strip()
            if not part:
                continue
            try:
                out.add(int(part))
            except ValueError:
                pass
        return out

    def reload_defend(self):
        self.cfg = self.guard.cfg
        try:
            rows = self.guard.con.execute(
                'select id, pattern, kind, enabled, note, source from defend_rules order by id').fetchall()
        except Exception:
            rows = []
        self.defend_rules = fan.norm_rules(rows) if fan is not None else []
        self.allow_uids = self._parse_id_set(self.cfg.get('defend_allow_uids', '0'))
        self.allow_pids = self._parse_id_set(self.cfg.get('defend_allow_pids', ''))
        self.allow_pids.add(os.getpid())
        self.defend_enabled = bool(self.cfg.get('defend_enabled', True))

    def init_defend(self):
        try:
            self.reload_defend()
        except Exception:
            self.log.exception('reload_defend failed')

    def _set_fan_meta(self, mode, available, reason):
        try:
            con = core.get_db()
            try:
                core.set_meta(con, 'fan_mode', mode)
                core.set_meta(con, 'fan_available', '1' if available else '0')
                core.set_meta(con, 'fan_reason', reason or '')
                core.set_meta(con, 'fan_ts', str(int(time.time())))
            finally:
                con.close()
        except Exception:
            pass

    def init_fan(self):
        """尝试启用 fanotify；不可用时记录原因并回退 inotify（事件无 pid）。"""
        self.fan = None
        self.fan_reason = ''
        if fan is None:
            self.fan_reason = '当前环境无 fanotify 支持（非 Linux）'
        elif not self.cfg.get('fanotify_enabled', True):
            self.fan_reason = '配置已关闭 fanotify（fanotify_enabled=false）'
        else:
            try:
                self.fan = fan.Fanotify()
            except Exception as e:
                self.fan_reason = str(e)
                self.fan = None
        if self.fan is not None:
            self._set_fan_meta('fanotify', True, '')
            self.log.info('fanotify enabled: pre-block + pid provenance')
        else:
            self._set_fan_meta('inotify', False, self.fan_reason)
            self.log.warning('fanotify unavailable, fallback to inotify: %s', self.fan_reason)

    def _fan_add(self, path, mask):
        if self.fan is None:
            return False
        try:
            self.fan.mark(path, mask)
            self.fan_marks.add((path, mask))
            return True
        except Exception as e:
            self.log.warning('fanotify_mark %s failed: %s', path, e)
            return False

    def rebuild_fan_marks(self):
        """按保护目录重挂 fanotify 标记：
        - 目录树：通知事件（带 pid）+ 执行前拦截 FAN_OPEN_EXEC_PERM
        - 高危目录（uploads 等）：额外挂 FAN_OPEN_PERM，命中规则的 open 直接拒绝
        """
        if self.fan is None:
            return 0
        try:
            self.fan.close()
        except Exception:
            pass
        try:
            self.fan = fan.Fanotify()
        except Exception as e:
            self.fan = None
            self.fan_reason = str(e)
            self._set_fan_meta('inotify', False, self.fan_reason)
            return 0
        self.fan_marks = set()
        n = 0
        notify_mask = fan.BASE_NOTIFY_MASK | fan.FAN_ONDIR | fan.FAN_EVENT_ON_CHILD
        exec_perm = fan.FAN_OPEN_EXEC_PERM if self.cfg.get('defend_enabled', True) else 0
        for p, _rec in self.entries:
            if not os.path.exists(p):
                continue
            if self._fan_add(p, notify_mask | exec_perm):
                n += 1
        # 高危目录挂 open 权限事件（目录标记覆盖整棵子树）
        for d in list(self.hot_dirs):
            if os.path.isdir(d):
                if self._fan_add(d, fan.FAN_OPEN_PERM | fan.FAN_ONDIR | fan.FAN_EVENT_ON_CHILD):
                    n += 1
        return n

    def sync_dynamic_marks(self):
        """把隔离区与已判定 Webshell 的文件纳入 open 拦截（单文件标记，幂等）。"""
        if self.fan is None:
            return
        targets = []
        if os.path.isdir(core.QUARANTINE_DIR):
            targets.append(core.QUARANTINE_DIR)
        try:
            for r in self.guard.con.execute('select path from webshells where handled=0').fetchall():
                if r['path'] and os.path.isfile(r['path']):
                    targets.append(r['path'])
        except Exception:
            pass
        mask = fan.FAN_OPEN_PERM | fan.FAN_OPEN_EXEC_PERM
        for t in targets:
            if (t, mask) in self.fan_marks:
                continue
            if self._fan_add(t, mask):
                self.log.info('fanotify dynamic mark: %s', t)

    # ---- 日志 -------------------------------------------------------------

    def _setup_log(self):
        try:
            os.makedirs(core.LOG_DIR, exist_ok=True)
        except OSError:
            pass
        lg = logging.getLogger('tamper_guard.daemon')
        lg.setLevel(logging.INFO)
        lg.propagate = False
        if not lg.handlers:
            handler = RotatingFileHandler(core.DAEMON_LOG, maxBytes=2 * 1024 * 1024, backupCount=3, encoding='utf-8')
            handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
            lg.addHandler(handler)
        return lg

    # ---- 监听范围 ---------------------------------------------------------

    def load_entries(self):
        rows = self.guard.con.execute('select path, recursive from dirs where enabled=1 order by id').fetchall()
        sig = tuple((r['path'], int(r['recursive'])) for r in rows)
        self.entries = [(p.rstrip('/') or '/', rec) for p, rec in sig]
        return sig

    def in_scope(self, path):
        path = path.replace('\\', '/')
        for p, _rec in self.entries:
            pp = p.replace('\\', '/')
            if path == pp or pp == '/':
                return True
            if path.startswith(pp.rstrip('/') + '/'):
                return True
        return False

    def should_watch(self, d):
        if not os.path.isdir(d) or os.path.islink(d):
            return False
        for bad in SYSTEM_SKIP:
            if d == bad or d.startswith(bad + '/'):
                return False
        # 用 'd/x' 判断目录本身是否命中白名单（*/runtime/* 之类）
        if core.path_excluded(d, self.guard.ws_patterns):
            return False
        if core.path_excluded(d + '/x', self.guard.ws_patterns):
            return False
        return True

    def add_single_watch(self, d):
        if d in self.dir_wd or not self.should_watch(d):
            return 0
        wd, err = self.inot.add(d, WATCH_MASK)
        if wd < 0:
            self.log.warning('inotify_add_watch %s failed: %s', d, err)
            return 0
        self.wd_dir[wd] = d
        self.dir_wd[d] = wd
        return 1

    HOT_DIR_NAMES = ('uploads', 'upload', 'attachment', 'attachments', 'data', 'backup', 'backups')

    def add_watch_tree(self, root):
        added = 0
        if not os.path.isdir(root):
            return 0
        max_watch = int(self.cfg.get('max_watch_dirs', 20000))
        for dirpath, dirnames, _filenames in os.walk(root):
            pruned = []
            for d in dirnames:
                full = os.path.join(dirpath, d)
                if os.path.islink(full):
                    continue
                if not self.should_watch(full):
                    continue
                pruned.append(d)
                if d.lower() in self.HOT_DIR_NAMES:
                    self.hot_dirs.add(full)
            dirnames[:] = pruned
            if os.path.basename(dirpath).lower() in self.HOT_DIR_NAMES:
                self.hot_dirs.add(dirpath)
            if dirpath in self.dir_wd:
                continue
            if len(self.dir_wd) >= max_watch:
                if not self.watch_limit_warned:
                    self.watch_limit_warned = True
                    self.log.warning('watch limit %d reached, rest dirs not monitored', max_watch)
                break
            added += self.add_single_watch(dirpath)
        return added

    def remove_watch_tree(self, root):
        root_n = root.replace('\\', '/').rstrip('/')
        prefix = root_n + '/'
        for d in list(self.dir_wd.keys()):
            dn = d.replace('\\', '/').rstrip('/')
            if dn == root_n or dn.startswith(prefix):
                wd = self.dir_wd.pop(d, None)
                if wd is not None:
                    self.wd_dir.pop(wd, None)
                    self.inot.rm(wd)
        for p in list(self.pending.keys()):
            pn = p.replace('\\', '/')
            if pn.rstrip('/') == root_n or pn.startswith(prefix):
                self.pending.pop(p, None)

    def rebuild_watches(self):
        try:
            self.inot.close()
        except Exception:
            pass
        self.inot = Inotify()
        self.wd_dir = {}
        self.dir_wd = {}
        self.pending = {}
        self.watch_limit_warned = False
        count = 0
        for p, _rec in self.entries:
            if os.path.isdir(p):
                count += self.add_watch_tree(p)
            elif os.path.isfile(p):
                base = os.path.dirname(p)
                if base:
                    count += self.add_single_watch(base)
        self.log.info('watches rebuilt: %d entries -> %d dirs, %d hot dirs', len(self.entries), count, len(self.hot_dirs))
        if self.fan is not None:
            fm = self.rebuild_fan_marks()
            self.log.info('fanotify marks rebuilt: %d', fm)
            self.sync_dynamic_marks()
        return count

    # ---- 事件处理 ---------------------------------------------------------

    def handle_events(self, events):
        now = time.time()
        for wd, mask, name in events:
            if mask & IN_Q_OVERFLOW:
                self.log.warning('inotify queue overflow -> schedule full scan')
                self.scan_requested = True
                continue
            if mask & IN_IGNORED:
                d = self.wd_dir.pop(wd, None)
                if d:
                    self.dir_wd.pop(d, None)
                continue
            d = self.wd_dir.get(wd)
            if not d:
                continue
            if mask & IN_DELETE_SELF:
                self.wd_dir.pop(wd, None)
                self.dir_wd.pop(d, None)
                continue
            full = os.path.join(d, name) if name else d
            if mask & IN_ISDIR:
                if mask & (IN_CREATE | IN_MOVED_TO):
                    added = self.add_watch_tree(full)
                    if added:
                        n = self.enqueue_tree(full, now)
                        self.log.info('new dir watched: %s (dirs=%d files=%d)', full, added, n)
                elif mask & (IN_DELETE | IN_MOVED_FROM):
                    self.remove_watch_tree(full)
                    self._schedule(full, now)
                continue
            if not name:
                continue
            if not self.in_scope(full):
                continue
            self._schedule(full, now)

    def _schedule(self, path, now=None):
        if now is None:
            now = time.time()
        due = now + float(self.cfg.get('debounce', 0.5))
        if len(self.pending) > 200000:
            self.pending.clear()
            self.scan_requested = True
            return
        self.pending[path] = due

    def enqueue_tree(self, root, now=None):
        if now is None:
            now = time.time()
        cnt = 0
        due = now + float(self.cfg.get('debounce', 0.5))
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))
                           and not core.path_excluded(os.path.join(dirpath, d) + '/x', self.guard.ws_patterns)]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                if not self.in_scope(full):
                    continue
                if len(self.pending) > 200000:
                    self.scan_requested = True
                    return cnt
                self.pending[full] = due
                cnt += 1
        return cnt

    def _prov_for(self, pid):
        """读取进程溯源信息（pid/uid/exe/cmd/父进程链），失败返回空 dict。"""
        if not pid or fan is None:
            return {}
        try:
            info = fan.pid_info(pid)
            if int(info.get('uid', -1)) < 0:
                return {}
            info['chain'] = fan.process_chain(pid, depth=3)
            return info
        except Exception:
            return {}

    def _under_quarantine(self, path):
        q = core.QUARANTINE_DIR.rstrip('/')
        return path == q or path.startswith(q + '/')

    def _decide_perm(self, ev):
        """权限事件决策：命中规则返回 DENY（进程拿不到文件句柄），否则 ALLOW。"""
        kind = 'exec' if (ev.mask & fan.FAN_OPEN_EXEC_PERM) else 'open'
        path = ev.path
        allow = True
        rule = None
        prov = {}
        reason = ''
        if self.defend_enabled and path and (self.in_scope(path) or self._under_quarantine(path)):
            prov = self._prov_for(ev.pid)
            try:
                ok, rule, reason = fan.policy_allows(path, kind, self.defend_rules, self.allow_pids,
                                                     self.allow_uids, prov, ev.pid)
            except Exception:
                ok, rule, reason = True, None, 'policy_error'
            if not ok:
                allow = False
        try:
            self.fan.respond(ev, allow)
        except Exception:
            pass
        if not allow:
            self.fan_denied += 1
            action = 'denied_exec' if kind == 'exec' else 'denied_open'
            pat = (rule or {}).get('pattern') or ''
            detail = '预拦截（%s）命中规则 %s：%s' % (kind, pat, reason or '')
            try:
                self.guard.alert(path, action, 'high', detail, prov)
            except Exception:
                self.log.exception('deny alert failed')
            self.log.warning('DENY %s %s rule=%s uid=%s pid=%s', kind, path, pat,
                             prov.get('uid'), prov.get('pid'))

    def handle_fan_events(self, events, overflow=None):
        if overflow:
            self.log.warning('fanotify queue overflow -> schedule full scan')
            self.scan_requested = True
        for ev in events:
            try:
                if ev.is_perm:
                    self._decide_perm(ev)
                    continue
                if not ev.path:
                    continue
                if ev.pid and ev.pid != os.getpid():
                    prov = self._prov_for(ev.pid)
                    if prov:
                        if len(self.prov) > 50000:
                            self.prov.clear()
                        self.prov[ev.path] = prov
                if ev.mask & (fan.FAN_CREATE | fan.FAN_DELETE | fan.FAN_MOVED_FROM | fan.FAN_MOVED_TO):
                    if not (ev.mask & fan.FAN_ONDIR) and self.in_scope(ev.path):
                        self._schedule(ev.path)
            except Exception:
                self.log.exception('fan event handle failed')

    def flush_pending(self):
        if not self.pending:
            return
        now = time.time()
        due = [p for p, t in self.pending.items() if t <= now]
        for p in due:
            self.pending.pop(p, None)
            if not self.in_scope(p):
                continue
            prov = self.prov.pop(p, None)
            try:
                self.guard.verify_path(p, prov=prov)
            except Exception:
                self.log.exception('verify_path %s failed', p)

    # ---- 热加载 / 定时扫描 --------------------------------------------------

    def _config_sig(self):
        try:
            mt = os.stat(core.CONFIG_PATH).st_mtime_ns
        except OSError:
            mt = 0
        return mt, tuple(self.guard.patterns)

    def check_reload(self):
        try:
            rows = self.guard.con.execute('select path, recursive from dirs where enabled=1 order by id').fetchall()
            sig = tuple((r['path'], int(r['recursive'])) for r in rows)
            entries_changed = sig != self.entries_sig
            # 配置文件 mtime 或白名单表签变化都需要重载
            try:
                mt = os.stat(core.CONFIG_PATH).st_mtime_ns
            except OSError:
                mt = 0
            pats = tuple(r['pattern'] for r in self.guard.con.execute('select pattern from excludes').fetchall())
            cfg_changed = (self.cfg_sig is None or mt != self.cfg_sig[0] or pats != self.cfg_sig[1])
            if not entries_changed and not cfg_changed:
                return
            self.guard.reload()
            self.cfg = self.guard.cfg
            self.cfg_sig = self._config_sig()
            self.reload_defend()
            if entries_changed:
                self.entries_sig = sig
                self.entries = [(p.rstrip('/') or '/', rec) for p, rec in sig]
                self.rebuild_watches()
                self.scan_requested = True
                self.log.info('protected dirs changed -> watches rebuilt, scan scheduled')
            if cfg_changed:
                self.log.info('config changed: mode=%s scan_interval=%s notify=%s',
                              self.cfg.get('mode'), self.cfg.get('scan_interval'), self.cfg.get('notify_enabled'))
        except Exception:
            self.log.exception('check_reload failed')

    def run_scheduled_scan(self, reason):
        self.last_scan = time.time()
        self.log.info('full scan start (%s)', reason)
        try:
            res = self.guard.scan()
            self.log.info('full scan done: %s', res)
        except Exception:
            self.log.exception('full scan failed')

    # ---- v1.3：请求侧 Webshell 检测（访问日志轮询） -------------------------

    def _access_logs(self):
        conf = str(self.cfg.get('access_log_paths') or '').strip()
        if not conf:
            return []
        paths = []
        for p in conf.replace('\n', ',').replace(';', ',').split(','):
            p = p.strip()
            if p and os.path.isfile(p):
                paths.append(p)
        return paths

    def _access_scan_once(self, lg):
        """读取各访问日志的新增内容并逐行打分；返回本轮命中数。"""
        threshold = int(self.cfg.get('access_log_threshold', 6) or 6)
        hits = 0
        for path in self._access_logs():
            try:
                st = os.stat(path)
            except OSError:
                continue
            ino, off = self.access_offsets.get(path, (0, 0))
            if st.st_ino != ino or st.st_size < off:
                off = 0  # 日志轮转或截断，从头开始
            if st.st_size == off:
                continue
            try:
                with open(path, 'rb') as f:
                    f.seek(off)
                    chunk = f.read(512 * 1024)
            except OSError:
                continue
            off += len(chunk)
            self.access_offsets[path] = (st.st_ino, off)
            text = self.access_leftover.pop(path, '') + chunk.decode('utf-8', 'ignore')
            lines = text.split('\n')
            self.access_leftover[path] = lines.pop() if lines and not text.endswith('\n') else ''
            for line in lines:
                if not line:
                    continue
                rec = core.analyze_access_line(line)
                if not rec or int(rec.get('score') or 0) < threshold:
                    continue
                try:
                    if lg.record_access_hit(rec):
                        hits += 1
                except Exception:
                    self.log.exception('record_access_hit failed')
        return hits

    def _log_loop(self):
        """访问日志轮询线程：独立 SQLite 连接与 Guard，避免与主循环互相阻塞。"""
        lg = None
        while self.running:
            try:
                if self.cfg.get('access_log_enabled') and str(self.cfg.get('access_log_paths') or '').strip():
                    if lg is None:
                        lg = core.Guard(source='accesslog')
                    n = self._access_scan_once(lg)
                    self.access_state = 'ok:%d' % n if n else 'ok'
                else:
                    self.access_state = 'off'
            except Exception:
                self.access_state = 'error'
                self.log.exception('access log scan failed')
                try:
                    if lg is not None:
                        lg.close()
                except Exception:
                    pass
                lg = None
            try:
                interval = max(1, int(self.cfg.get('access_log_interval', 5) or 5))
            except Exception:
                interval = 5
            deadline = time.time() + interval
            while self.running and time.time() < deadline:
                time.sleep(min(0.2, max(0.01, deadline - time.time())))
        if lg is not None:
            try:
                lg.close()
            except Exception:
                pass

    def _digest_loop(self):
        """告警聚合摘要线程：按 agg_digest_interval 把合并后的事件汇总推送一次。"""
        while self.running:
            try:
                if self.cfg.get('notify_enabled') and int(self.cfg.get('agg_digest_interval', 300) or 0) > 0:
                    ok, msg = core.push_alert_digest(self.cfg)
                    if not ok:
                        self.log.warning('alert digest push failed: %s', msg)
            except Exception:
                self.log.exception('alert digest failed')
            try:
                interval = max(10, int(self.cfg.get('agg_digest_interval', 300) or 300))
            except Exception:
                interval = 300
            deadline = time.time() + interval
            while self.running and time.time() < deadline:
                time.sleep(min(0.2, max(0.01, deadline - time.time())))

    # ---- 自保护：心跳 / 自检 -------------------------------------------------

    def write_hb(self, force=False):
        now = time.time()
        if not force and now - self.last_hb < 2.0:
            return
        self.last_hb = now
        core.write_heartbeat({
            'state': 'running',
            'mode': self.cfg.get('mode'),
            'watches': len(self.dir_wd),
            'pending': len(self.pending),
            'entries': len(self.entries),
            'last_scan': int(self.last_scan),
            'selfcheck': self.selfcheck_state,
            'audit_ok': self.audit_ok,
            'rolling': self.rolling_state,
            'audit_head': self._audit_head,
            'fan': 'fanotify' if self.fan is not None else 'inotify',
            'fan_reason': self.fan_reason if self.fan is None else '',
            'defend': bool(self.defend_enabled and self.defend_rules),
            'denied': self.fan_denied,
            'access': self.access_state,
        })

    def _hb_loop(self):
        """独立心跳线程：全量扫描阻塞主循环时仍持续续期，避免看门狗误判失联。"""
        while self.running:
            try:
                self.write_hb(force=True)
            except Exception:
                pass
            time.sleep(2.0)

    def _rv_loop(self):
        """独立线程执行滚动全量校验：默认每 3 秒重算最多 5 万行，避免阻塞 inotify 主循环。

        使用自己的 SQLite 连接（WAL 下与主线程并发读写安全）；校验失败时用独立 Guard 告警。
        """
        con = None
        while self.running:
            try:
                window = max(1, int(self.cfg.get('audit_rolling_rows', 50000) or 50000))
                key = core.read_key()
                if not key:
                    self.rolling_state = 'fail'
                    self._rv_alert('HMAC 密钥缺失，滚动校验无法执行')
                else:
                    if con is None:
                        con = core.get_db()
                    rv = core.audit_rolling_verify(con, key=key, window=window, cfg=self.cfg)
                    self.rolling_state = 'ok' if rv.get('ok') else 'fail'
                    if not rv.get('ok'):
                        self._rv_alert(rv.get('reason') or '滚动校验失败')
                        self.log.warning('audit rolling verify failed: %s', rv.get('reason'))
                self.write_hb(force=True)
            except Exception:
                self.rolling_state = 'error'
                self.log.exception('audit rolling verify error')
                try:
                    if con is not None:
                        con.close()
                except Exception:
                    pass
                con = None
            # 分段睡眠，保证收到停止信号后 0.2 秒内退出
            try:
                deadline = time.time() + max(1, int(self.cfg.get('audit_rolling_interval', 3) or 3))
            except Exception:
                deadline = time.time() + 3
            while self.running and time.time() < deadline:
                time.sleep(min(0.2, max(0.01, deadline - time.time())))
        if con is not None:
            try:
                con.close()
            except Exception:
                pass

    def _rv_alert(self, msg):
        """滚动校验线程告警：不复用主线程连接，另起短生命周期 Guard。"""
        try:
            core.Guard(source='daemon').alert(core.DB_PATH, 'audit_tamper', 'high', msg)
        except Exception:
            self.log.exception('rolling verify alert failed')

    def run_selfcheck(self, force=False):
        now = time.time()
        if not force and now - self.last_selfcheck < 60.0:
            return
        self.last_selfcheck = now
        try:
            sc = core.self_check()
            self.selfcheck_state = sc.get('state', '')
            if sc.get('state') == 'tampered':
                changed = sc.get('changed') or []
                missing = sc.get('missing') or []
                for p in changed:
                    self.guard.alert(p, 'self_tamper', 'high', '插件自身文件被修改（与封存清单不符）')
                for p in missing:
                    self.guard.alert(p, 'self_tamper', 'high', '插件自身文件缺失（封存清单中存在）')
                if not changed and not missing:
                    self.guard.alert(core.MANIFEST_PATH, 'self_tamper', 'high', sc.get('reason') or '自检清单被篡改')
                self.log.warning('selfcheck failed: %s', sc.get('reason'))
            elif sc.get('state') == 'key_missing':
                self.guard.alert(core.KEY_PATH, 'self_tamper', 'high', 'HMAC 密钥缺失，审计链与自检清单无法校验')
            # 规则文件完整性（被改成非法/被替换时告警）；动态标记同步（隔离区与已判定 Webshell）
            try:
                rs = core.rules_status(self.guard.con)
                if rs.get('sig_ok') is False:
                    self.guard.alert(core.WS_RULES_FILE, 'rules_tamper', 'high', rs.get('sig_msg') or '规则文件签名不符')
                if rs.get('error'):
                    self.log.warning('rules load: %s', rs.get('error'))
            except Exception:
                pass
            try:
                self.sync_dynamic_marks()
            except Exception:
                pass
            ok, msg = core.audit_tail_ok(self.guard.con)
            self.audit_ok = ok
            if not ok:
                self.guard.alert(core.DB_PATH, 'audit_tamper', 'high', msg)
                self.log.warning('audit tail check failed: %s', msg)
            # 滚动全量校验在独立线程 _rv_loop 中按 audit_rolling_interval 高频执行，不阻塞主循环
            # 锚点外送：把最新锚点推到远端采集端（抵御本机证据被整体清除）
            if str(self.cfg.get('anchor_sink') or '').strip():
                try:
                    pok, pmsg = core.anchor_push(cfg=self.cfg)
                    if not pok:
                        self.log.warning('anchor push failed: %s', pmsg)
                except Exception:
                    self.log.exception('anchor push error')
            # 自动归档：在线审计记录超过阈值时打包最早的记录并压缩锚点
            try:
                if int(self.cfg.get('audit_archive_rows', 100000) or 0) > 0:
                    ar = core.audit_archive(cfg=self.cfg, con=self.guard.con)
                    if ar.get('archived'):
                        self.log.info('audit archived: %s', ar)
                    elif ar.get('ok') is False:
                        self.log.warning('audit archive failed: %s', ar.get('reason'))
            except Exception:
                self.log.exception('audit archive error')
            try:
                h = self.guard.con.execute("select v from meta where k='audit_head_id'").fetchone()
                if h is not None and h['v']:
                    self._audit_head = int(h['v'])
            except Exception:
                pass
        except Exception:
            self.log.exception('selfcheck failed')
        self.write_hb(force=True)

    # ---- 主循环 -----------------------------------------------------------

    def _on_signal(self, signum, _frame):
        self.running = False

    def run(self):
        try:
            os.makedirs(core.RUN_DIR, exist_ok=True)
            with open(core.PID_PATH, 'w') as f:
                f.write(str(os.getpid()))
        except Exception as e:
            self.log.error('write pid file failed: %s', e)
        signal.signal(signal.SIGTERM, self._on_signal)
        signal.signal(signal.SIGINT, self._on_signal)
        if hasattr(os, 'geteuid') and os.geteuid() != 0:
            self.log.warning('not running as root: restore / chattr may fail')
        try:
            self.entries_sig = self.load_entries()
            self.cfg_sig = self._config_sig()
            self.rebuild_watches()
            self.last_scan = time.time()
            self.log.info('daemon started pid=%d entries=%d dirs=%d mode=%s',
                          os.getpid(), len(self.entries), len(self.dir_wd), self.cfg.get('mode'))
            core.audit_append(self.guard.con, 'daemon_started', core.PID_PATH,
                              'pid=%d entries=%d dirs=%d mode=%s' % (os.getpid(), len(self.entries),
                                                                      len(self.dir_wd), self.cfg.get('mode')),
                              'daemon')
            self.run_selfcheck(force=True)
            self.write_hb(force=True)
            if self.fan is not None:
                try:
                    self.rebuild_fan_marks()
                    self.sync_dynamic_marks()
                except Exception:
                    self.log.exception('fan marks init failed')
            self._hb_thread = threading.Thread(target=self._hb_loop, name='tg-heartbeat', daemon=True)
            self._hb_thread.start()
            self._rv_thread = threading.Thread(target=self._rv_loop, name='tg-rolling', daemon=True)
            self._rv_thread.start()
            self._log_thread = threading.Thread(target=self._log_loop, name='tg-accesslog', daemon=True)
            self._log_thread.start()
            self._digest_thread = threading.Thread(target=self._digest_loop, name='tg-digest', daemon=True)
            self._digest_thread.start()
            self.log.info('defend: enabled=%s rules=%d fan=%s', self.defend_enabled, len(self.defend_rules),
                          'fanotify' if self.fan is not None else 'inotify(%s)' % self.fan_reason)
            while self.running:
                rfds = [self.inot.fd]
                if self.fan is not None:
                    rfds.append(self.fan.fd)
                try:
                    r, _w, _x = select.select(rfds, [], [], 0.2)
                except (OSError, ValueError):
                    r = []
                    time.sleep(0.2)
                if self.inot.fd in r:
                    try:
                        events = self.inot.read()
                    except Exception:
                        events = []
                    self.handle_events(events)
                if self.fan is not None and self.fan.fd in r:
                    try:
                        fevents, fover = self.fan.read()
                    except Exception:
                        fevents, fover = [], False
                    self.handle_fan_events(fevents, fover)
                self.flush_pending()
                self.write_hb()
                self.run_selfcheck()
                now = time.time()
                if now - self.last_reload_check >= 2.0:
                    self.last_reload_check = now
                    self.check_reload()
                if self.scan_requested:
                    self.scan_requested = False
                    self.run_scheduled_scan('config-change')
                interval = int(self.cfg.get('scan_interval', 1800))
                if interval > 0 and time.time() - self.last_scan >= interval:
                    self.run_scheduled_scan('interval')
        except Exception:
            self.log.exception('daemon fatal error')
            raise
        finally:
            self.cleanup()

    def cleanup(self):
        self.running = False
        self.log.info('daemon stopping pid=%d denied_total=%d', os.getpid(), self.fan_denied)
        if self._rv_thread is not None:
            try:
                self._rv_thread.join(timeout=3.0)
            except Exception:
                pass
        for th in (self._log_thread, self._digest_thread):
            if th is not None:
                try:
                    th.join(timeout=1.5)
                except Exception:
                    pass
        if self._hb_thread is not None:
            try:
                self._hb_thread.join(timeout=1.0)
            except Exception:
                pass
        try:
            if self.fan is not None:
                self.fan.close()
                self.fan = None
        except Exception:
            pass
        try:
            core.audit_append(self.guard.con, 'daemon_stopped', core.PID_PATH, 'pid=%d' % os.getpid(), 'daemon')
        except Exception:
            pass
        try:
            if os.path.exists(core.HEARTBEAT_PATH):
                os.unlink(core.HEARTBEAT_PATH)
        except Exception:
            pass
        try:
            if os.path.exists(core.PID_PATH):
                with open(core.PID_PATH, 'r') as f:
                    pid_txt = (f.read() or '').strip()
                if pid_txt == str(os.getpid()):
                    os.unlink(core.PID_PATH)
        except Exception:
            pass
        try:
            self.inot.close()
        except Exception:
            pass
        try:
            self.guard.close()
        except Exception:
            pass


def main():
    try:
        d = Daemon()
    except Exception as e:
        sys.stderr.write('tamper_guard daemon init failed: %s\n' % e)
        return 1
    d.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
