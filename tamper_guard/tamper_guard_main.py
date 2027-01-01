#!/usr/bin/python
# coding: utf-8
"""
宝塔面板插件后端：服务器防篡改（tamper_guard）
==============================================
面板通过 POST /plugin?action=a&s=<方法名>&name=tamper_guard 调用本类方法，
args 为面板封装的参数对象（支持 in / [] / 属性访问，兼容 dict）。
所有方法返回 dict（自动序列化为 JSON），约定 {'status': bool, 'msg': str, ...}。
重任务（扫描 / 基线 / 查杀）通过子进程异步执行，结果写入 tasks 表供前端轮询。
"""
import os
import sys
import json
import time
import sqlite3
import subprocess
import traceback

_PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
if _PLUGIN_DIR not in sys.path:
    sys.path.insert(0, _PLUGIN_DIR)

# 兼容宝塔面板环境（独立运行时 public 不可用，核心逻辑不依赖它）
try:
    if os.path.isdir('/www/server/panel/class') and '/www/server/panel/class' not in sys.path:
        sys.path.append('/www/server/panel/class')
    import public  # noqa: F401
except Exception:
    public = None

import tg_core as core

CTL = os.path.join(_PLUGIN_DIR, 'tg_ctl.py')
PANEL_DB = '/www/server/panel/data/default.db'


# ---------------------------------------------------------------------------
# 参数与响应辅助
# ---------------------------------------------------------------------------

def _arg(args, key, default=None):
    try:
        if key in args:
            v = args[key]
            return default if v is None else v
    except Exception:
        pass
    try:
        v = args.get(key, default)
        return default if v is None else v
    except Exception:
        pass
    v = getattr(args, key, default)
    return default if v is None else v


def _int(v, default=0):
    try:
        return int(str(v).strip())
    except Exception:
        return default


def _bool(v, default=False):
    if v is None:
        return default
    if isinstance(v, bool):
        return v
    s = str(v).strip().lower()
    if s in ('1', 'true', 'yes', 'on', 'y'):
        return True
    if s in ('0', 'false', 'no', 'off', 'n', '', 'none'):
        return False
    return default


def _ok(msg='ok', **data):
    d = {'status': True, 'msg': msg}
    d.update(data)
    return d


def _fail(msg):
    return {'status': False, 'msg': str(msg)}


def _valid_path(p):
    """Linux 绝对路径（/ 开头）；兼容 Windows 盘符路径仅用于本地开发测试。"""
    p = str(p or '').strip()
    if p.startswith('/'):
        return True
    return len(p) > 2 and p[1] == ':' and p[2] in ('\\', '/')


def _python_bin():
    for p in (sys.executable, '/www/server/panel/pyenv/bin/python3', '/www/server/panel/pyenv/bin/python',
              '/usr/bin/python3', '/usr/bin/python'):
        if p and os.path.exists(p):
            return p
    return 'python3'


def _page_args(args, default_rows=15, max_rows=100):
    p = max(1, _int(_arg(args, 'p', 1), 1))
    rows = _int(_arg(args, 'rows', default_rows), default_rows)
    rows = min(max_rows, max(1, rows))
    return p, rows


# ---------------------------------------------------------------------------
# 插件主类
# ---------------------------------------------------------------------------

class tamper_guard_main:

    def __init__(self):
        try:
            core.ensure_env()
        except Exception:
            pass

    # ---- 概览 -------------------------------------------------------------

    def index(self, args):
        return self.overview(args)

    def overview(self, args):
        try:
            return _ok('', **core.overview())
        except Exception as e:
            return _fail(e)

    def get_sysinfo(self, args):
        try:
            return _ok('', sys=core.system_info(), daemon=core.daemon_status(),
                       daemon_res=core.daemon_resource(), deps=core.deps_status())
        except Exception as e:
            return _fail(e)

    def get_deps(self, args):
        try:
            return _ok('', deps=core.deps_status())
        except Exception as e:
            return _fail(e)

    # ---- 告警 -------------------------------------------------------------

    def get_alerts(self, args):
        try:
            p, rows = _page_args(args)
            flt = str(_arg(args, 'filter', 'all'))
            con = core.get_db()
            try:
                where = ' where handled=0' if flt == 'unhandled' else ''
                total = con.execute('select count(*) c from alerts' + where).fetchone()['c']
                data = [dict(r) for r in con.execute(
                    'select * from alerts' + where + ' order by id desc limit ? offset ?',
                    (rows, (p - 1) * rows)).fetchall()]
            finally:
                con.close()
            return _ok('', data=data, total=total, page=p, rows=rows, pages=(total + rows - 1) // rows)
        except Exception as e:
            return _fail(e)

    def handle_alert(self, args):
        try:
            aid = _int(_arg(args, 'id', 0))
            if aid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select path, action from alerts where id=?', (aid,)).fetchone()
                con.execute('update alerts set handled=1, handled_at=? where id=?', (int(time.time()), aid))
                con.commit()
                core.audit_append(con, 'alert_handled', row['path'] if row else '', '忽略告警 id=%d action=%s' % (
                    aid, row['action'] if row else ''), 'panel')
            finally:
                con.close()
            return _ok('已忽略该告警')
        except Exception as e:
            return _fail(e)

    def handle_all_alerts(self, args):
        try:
            con = core.get_db()
            try:
                cur = con.execute('update alerts set handled=1, handled_at=? where handled=0', (int(time.time()),))
                con.commit()
                n = cur.rowcount
                core.audit_append(con, 'alert_handled_all', '', '批量标记已处理 %d 条' % n, 'panel')
            finally:
                con.close()
            return _ok('已标记 %d 条告警为已处理' % n, count=n)
        except Exception as e:
            return _fail(e)

    def restore_file(self, args):
        try:
            path = str(_arg(args, 'path', '')).strip()
            if not _valid_path(path):
                return _fail('路径非法')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.restore_path(path)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def accept_file(self, args):
        try:
            path = str(_arg(args, 'path', '')).strip()
            if not _valid_path(path):
                return _fail('路径非法')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.accept(path)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    # ---- 保护目录 ---------------------------------------------------------

    def get_dirs(self, args):
        try:
            con = core.get_db()
            try:
                rows = con.execute('select * from dirs order by id').fetchall()
            finally:
                con.close()
            data = [{
                'id': r['id'], 'path': r['path'], 'enabled': r['enabled'],
                'exists': os.path.exists(r['path']),
                'is_dir': os.path.isdir(r['path']),
                'added_at': r['added_at'],
            } for r in rows]
            return _ok('', data=data, total=len(data))
        except Exception as e:
            return _fail(e)

    def add_dir(self, args):
        try:
            raw = str(_arg(args, 'path', '')).strip()
            if not raw.startswith('/'):
                return _fail('请输入绝对路径，例如 /www/wwwroot/example.com')
            path = os.path.normpath(raw)
            if path == '/':
                return _fail('不允许将根目录 / 设为保护目录')
            con = core.get_db()
            try:
                exists = con.execute('select 1 from dirs where path=?', (path,)).fetchone()
                if exists:
                    con.execute('update dirs set enabled=1 where path=?', (path,))
                    con.commit()
                    return _ok('该目录已在保护列表中，已重新启用')
                # 去掉被父目录覆盖的冗余项由扫描阶段去重，这里只做精确去重
                con.execute('insert into dirs(path, recursive, enabled, added_at) values(?, 1, 1, ?)', (path, int(time.time())))
                con.commit()
                core.audit_append(con, 'dir_add', path, '', 'panel')
            finally:
                con.close()
            if not os.path.exists(path):
                return _ok('已添加保护目录（路径当前不存在，出现后自动生效）')
            return _ok('已添加保护目录，正在后台更新基线', baseline_needed=1)
        except Exception as e:
            return _fail(e)

    def del_dir(self, args):
        try:
            did = _int(_arg(args, 'id', 0))
            if did <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select path from dirs where id=?', (did,)).fetchone()
                con.execute('delete from dirs where id=?', (did,))
                con.commit()
                core.audit_append(con, 'dir_del', row['path'] if row else '', 'id=%d' % did, 'panel')
            finally:
                con.close()
            return _ok('已删除保护目录（已建立的文件基线仍保留，可执行「更新基线」清理）')
        except Exception as e:
            return _fail(e)

    def toggle_dir(self, args):
        try:
            did = _int(_arg(args, 'id', 0))
            enabled = 1 if _bool(_arg(args, 'enabled', 0)) else 0
            if did <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select path from dirs where id=?', (did,)).fetchone()
                con.execute('update dirs set enabled=? where id=?', (enabled, did))
                con.commit()
                core.audit_append(con, 'dir_toggle', row['path'] if row else '', 'enabled=%d' % enabled, 'panel')
            finally:
                con.close()
            return _ok('已%s' % ('启用' if enabled else '停用'))
        except Exception as e:
            return _fail(e)

    def import_sites(self, args):
        try:
            paths = set()
            # 1) 直接读取面板站点库（只读），不依赖面板运行环境
            try:
                if os.path.exists(PANEL_DB):
                    uri = 'file:%s?mode=ro' % PANEL_DB
                    c = sqlite3.connect(uri, uri=True, timeout=5)
                    try:
                        for r in c.execute("select path from sites where path is not null and path != ''").fetchall():
                            p = (r[0] or '').strip().rstrip('/')
                            if p and os.path.isdir(p):
                                paths.add(os.path.normpath(p))
                    finally:
                        c.close()
            except Exception:
                pass
            # 2) 面板 public.M('sites') 兜底
            if not paths and public is not None:
                try:
                    for r in public.M('sites').field('path').select():
                        p = (((r.get('path') if isinstance(r, dict) else '') or '')).strip().rstrip('/')
                        if p and os.path.isdir(p):
                            paths.add(os.path.normpath(p))
                except Exception:
                    pass
            # 3) /www/wwwroot 下的全部站点目录兜底
            root = '/www/wwwroot'
            if os.path.isdir(root) and not paths:
                try:
                    for name in os.listdir(root):
                        p = os.path.join(root, name)
                        if os.path.isdir(p) and not os.path.islink(p):
                            paths.add(os.path.normpath(p))
                except OSError:
                    pass
            added = 0
            skipped = 0
            con = core.get_db()
            try:
                for p in sorted(paths):
                    try:
                        con.execute('insert into dirs(path, recursive, enabled, added_at) values(?, 1, 1, ?)',
                                    (p, int(time.time())))
                        added += 1
                    except sqlite3.IntegrityError:
                        skipped += 1
                con.commit()
                if added:
                    core.audit_append(con, 'dir_import', '', '新增 %d 跳过 %d' % (added, skipped), 'panel')
            finally:
                con.close()
            return _ok('已导入 %d 个站点目录，跳过已存在 %d 个' % (added, skipped), added=added, skipped=skipped)
        except Exception as e:
            return _fail(e)

    # ---- 白名单 -----------------------------------------------------------

    def get_excludes(self, args):
        try:
            con = core.get_db()
            try:
                rows = con.execute('select * from excludes order by id').fetchall()
            finally:
                con.close()
            data = [{'id': r['id'], 'pattern': r['pattern'], 'note': r['note'], 'added_at': r['added_at']} for r in rows]
            return _ok('', data=data, total=len(data))
        except Exception as e:
            return _fail(e)

    def add_exclude(self, args):
        try:
            pattern = str(_arg(args, 'pattern', '')).strip()
            if not pattern:
                return _fail('白名单规则不能为空')
            if len(pattern) > 500:
                return _fail('规则过长')
            con = core.get_db()
            try:
                con.execute('insert or ignore into excludes(pattern, note, added_at) values(?, ?, ?)',
                            (pattern, 'manual', int(time.time())))
                con.commit()
                core.audit_append(con, 'exclude_add', '', pattern, 'panel')
            finally:
                con.close()
            return _ok('已添加白名单规则：%s' % pattern)
        except Exception as e:
            return _fail(e)

    def del_exclude(self, args):
        try:
            eid = _int(_arg(args, 'id', 0))
            if eid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select pattern from excludes where id=?', (eid,)).fetchone()
                con.execute('delete from excludes where id=?', (eid,))
                con.commit()
                core.audit_append(con, 'exclude_del', '', row['pattern'] if row else 'id=%d' % eid, 'panel')
            finally:
                con.close()
            return _ok('已删除白名单规则')
        except Exception as e:
            return _fail(e)

    # ---- 基线 -------------------------------------------------------------

    def get_baseline(self, args):
        try:
            p, rows = _page_args(args, default_rows=15)
            kw = str(_arg(args, 'kw', '')).strip()
            con = core.get_db()
            try:
                if kw:
                    where = ' where path like ?'
                    params = ('%' + kw + '%',)
                else:
                    where = ''
                    params = ()
                total = con.execute('select count(*) c from baseline' + where, params).fetchone()['c']
                data = [dict(r) for r in con.execute(
                    'select path, sha256, size, mode, mtime_ns, uid, gid, updated_at from baseline' + where +
                    ' order by path limit ? offset ?', params + (rows, (p - 1) * rows)).fetchall()]
            finally:
                con.close()
            meta = core.overview()['baseline']
            return _ok('', data=data, total=total, page=p, rows=rows,
                       pages=(total + rows - 1) // rows, meta=meta)
        except Exception as e:
            return _fail(e)

    # ---- 异步任务 ---------------------------------------------------------

    def _spawn(self, name, cmd_args):
        core.ensure_env()
        con = core.get_db()
        try:
            cur = con.execute("insert into tasks(name, status, started_at, result) values(?, 'queued', ?, '')",
                              (name, int(time.time())))
            tid = cur.lastrowid
            con.commit()
        finally:
            con.close()
        cmd = [_python_bin(), CTL] + list(cmd_args) + ['--task-id', str(tid)]
        env = dict(os.environ)
        env['TG_DATA_DIR'] = core.DATA_DIR
        env['PYTHONUNBUFFERED'] = '1'
        logf = None
        try:
            os.makedirs(core.LOG_DIR, exist_ok=True)
            logf = open(core.TASK_LOG, 'ab')
            subprocess.Popen(cmd, stdout=logf, stderr=logf, stdin=subprocess.DEVNULL,
                             start_new_session=True, close_fds=True, cwd=_PLUGIN_DIR, env=env)
        except Exception as e:
            try:
                con = core.get_db()
                con.execute("update tasks set status='error', finished_at=?, result=? where id=?",
                            (int(time.time()), '启动任务进程失败: %s' % e, tid))
                con.commit()
                con.close()
            except Exception:
                pass
            return None, str(e)
        finally:
            if logf is not None:
                try:
                    logf.close()
                except Exception:
                    pass
        return tid, ''

    def scan_now(self, args):
        try:
            tid, err = self._spawn('完整性扫描', ['scan'])
            if not tid:
                return _fail('启动扫描失败: %s' % err)
            return _ok('扫描任务已启动', task_id=tid)
        except Exception as e:
            return _fail(e)

    def rebuild_baseline(self, args):
        try:
            tid, err = self._spawn('重建基线', ['baseline', '--rebuild'])
            if not tid:
                return _fail('启动任务失败: %s' % err)
            return _ok('重建基线任务已启动：将清空现有基线并以当前文件为准', task_id=tid)
        except Exception as e:
            return _fail(e)

    def update_baseline(self, args):
        try:
            tid, err = self._spawn('更新基线', ['baseline'])
            if not tid:
                return _fail('启动任务失败: %s' % err)
            return _ok('更新基线任务已启动', task_id=tid)
        except Exception as e:
            return _fail(e)

    def webshell_scan(self, args):
        try:
            tid, err = self._spawn('Webshell 扫描', ['webshell'])
            if not tid:
                return _fail('启动查杀失败: %s' % err)
            return _ok('Webshell 扫描任务已启动', task_id=tid)
        except Exception as e:
            return _fail(e)

    def get_task(self, args):
        try:
            con = core.get_db()
            try:
                tid = _arg(args, 'task_id', None)
                if tid is not None and _int(tid, 0) > 0:
                    row = con.execute('select * from tasks where id=?', (_int(tid),)).fetchone()
                else:
                    row = con.execute('select * from tasks order by id desc limit 1').fetchone()
            finally:
                con.close()
            if row is None:
                return _ok('', task=None)
            task = dict(row)
            try:
                task['result_data'] = json.loads(task['result']) if task['result'] else None
            except Exception:
                task['result_data'] = None
            return _ok('', task=task)
        except Exception as e:
            return _fail(e)

    def get_tasks(self, args):
        try:
            con = core.get_db()
            try:
                rows = con.execute('select * from tasks order by id desc limit 15').fetchall()
            finally:
                con.close()
            data = []
            for r in rows:
                d = dict(r)
                try:
                    d['result_data'] = json.loads(d['result']) if d['result'] else None
                except Exception:
                    d['result_data'] = None
                data.append(d)
            return _ok('', data=data)
        except Exception as e:
            return _fail(e)

    # ---- Webshell / 隔离区 ------------------------------------------------

    def get_webshells(self, args):
        try:
            p, rows = _page_args(args)
            flt = str(_arg(args, 'filter', 'all'))
            con = core.get_db()
            try:
                where = ' where handled=0' if flt == 'unhandled' else ''
                total = con.execute('select count(*) c from webshells' + where).fetchone()['c']
                data = [dict(r) for r in con.execute(
                    'select * from webshells' + where + ' order by id desc limit ? offset ?',
                    (rows, (p - 1) * rows)).fetchall()]
            finally:
                con.close()
            return _ok('', data=data, total=total, page=p, rows=rows, pages=(total + rows - 1) // rows)
        except Exception as e:
            return _fail(e)

    def _webshell_row(self, wid):
        con = core.get_db()
        try:
            row = con.execute('select * from webshells where id=?', (wid,)).fetchone()
            return dict(row) if row is not None else None
        finally:
            con.close()

    def quarantine_webshell(self, args):
        try:
            wid = _int(_arg(args, 'id', 0))
            row = self._webshell_row(wid) if wid > 0 else None
            if not row:
                return _fail('记录不存在')
            path = row['path']
            if not os.path.exists(path):
                con = core.get_db()
                try:
                    con.execute('update webshells set handled=1 where id=?', (wid,))
                    con.commit()
                finally:
                    con.close()
                return _fail('文件已不存在，已标记为已处理')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.quarantine(path, 'webshell score=%d rules=%s' % (row['score'], row['rules']))
                if ok:
                    con = g.con
                    con.execute('update webshells set handled=1, quarantined=1 where id=?', (wid,))
                    con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (int(time.time()), path))
                    con.commit()
                    g.alert(path, 'quarantined', 'medium', '手动隔离 Webshell score=%d' % row['score'])
            finally:
                g.close()
            return _ok('已隔离到隔离区，可在「隔离区」恢复') if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def ignore_webshell(self, args):
        try:
            wid = _int(_arg(args, 'id', 0))
            if wid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select path from webshells where id=?', (wid,)).fetchone()
                con.execute('update webshells set handled=1 where id=?', (wid,))
                con.commit()
                core.audit_append(con, 'webshell_ignore', row['path'] if row else '', 'id=%d' % wid, 'panel')
            finally:
                con.close()
            return _ok('已忽略')
        except Exception as e:
            return _fail(e)

    def remove_webshell(self, args):
        try:
            wid = _int(_arg(args, 'id', 0))
            row = self._webshell_row(wid) if wid > 0 else None
            if not row:
                return _fail('记录不存在')
            path = row['path']
            if os.path.lexists(path):
                ok, msg = core.delete_file(path)
                if not ok:
                    return _fail('删除失败: %s' % msg)
            con = core.get_db()
            try:
                con.execute('update webshells set handled=1 where id=?', (wid,))
                con.execute('update alerts set handled=1, handled_at=? where path=? and handled=0', (int(time.time()), path))
                con.commit()
                core.audit_append(con, 'webshell_remove', path, '彻底删除文件 id=%d' % wid, 'panel')
            finally:
                con.close()
            return _ok('已彻底删除文件（不可恢复；如已建立基线，下次扫描可能触发删除告警）')
        except Exception as e:
            return _fail(e)

    def get_quarantine(self, args):
        try:
            con = core.get_db()
            try:
                rows = con.execute('select * from quarantine order by id desc limit 200').fetchall()
            finally:
                con.close()
            return _ok('', data=[dict(r) for r in rows], total=len(rows))
        except Exception as e:
            return _fail(e)

    def restore_quarantine(self, args):
        try:
            qid = _int(_arg(args, 'id', 0))
            if qid <= 0:
                return _fail('参数错误')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.restore_quarantine(qid)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def delete_quarantine(self, args):
        try:
            qid = _int(_arg(args, 'id', 0))
            if qid <= 0:
                return _fail('参数错误')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.delete_quarantine(qid)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    # ---- 文件锁 -----------------------------------------------------------

    def get_locks(self, args):
        try:
            con = core.get_db()
            try:
                rows = con.execute('select * from locks order by locked_at desc').fetchall()
            finally:
                con.close()
            data = [{'path': r['path'], 'locked_at': r['locked_at'],
                     'exists': os.path.exists(r['path']),
                     'immutable': core.is_immutable(r['path']) if os.path.exists(r['path']) else False}
                    for r in rows]
            return _ok('', data=data, total=len(data))
        except Exception as e:
            return _fail(e)

    def lock_file(self, args):
        try:
            path = str(_arg(args, 'path', '')).strip()
            if not _valid_path(path):
                return _fail('请输入绝对路径')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.lock_path(path)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def unlock_file(self, args):
        try:
            path = str(_arg(args, 'path', '')).strip()
            if not _valid_path(path):
                return _fail('请输入绝对路径')
            g = core.Guard(source='manual')
            try:
                ok, msg = g.unlock_path(path)
            finally:
                g.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    # ---- v1.3：预拦截 / 规则 / 学习 / 请求侧检测 ---------------------------

    def get_defend(self, args):
        try:
            con = core.get_db()
            try:
                rules = core.defend_rules_list(con)
                cfg = core.load_config()
                fan = {'mode': core.get_meta(con, 'fan_mode', 'inotify'),
                       'available': core.get_meta(con, 'fan_available', '0') == '1',
                       'reason': core.get_meta(con, 'fan_reason', ''),
                       'ts': int(core.get_meta(con, 'fan_ts', '0') or 0)}
                hb = core.heartbeat_read()
                denied = 0
                if hb.get('present') and isinstance(hb.get('data'), dict):
                    denied = int(hb['data'].get('denied') or 0)
            finally:
                con.close()
            return _ok('', rules=rules, fan=fan, denied=denied,
                       enabled=bool(cfg.get('defend_enabled', True)),
                       allow_uids=cfg.get('defend_allow_uids', ''),
                       allow_pids=cfg.get('defend_allow_pids', ''))
        except Exception as e:
            return _fail(e)

    def add_defend(self, args):
        try:
            pattern = str(_arg(args, 'pattern', '')).strip()
            kind = str(_arg(args, 'kind', 'open')).strip().lower()
            note = str(_arg(args, 'note', '')).strip()[:200]
            if len(pattern) > 500:
                return _fail('规则模式不超过 500 字符')
            con = core.get_db()
            try:
                ok, msg = core.defend_rule_add(con, pattern, kind, note, 'panel')
            finally:
                con.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def del_defend(self, args):
        try:
            rid = _int(_arg(args, 'id', 0))
            if rid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                ok, msg = core.defend_rule_del(con, rid, 'panel')
            finally:
                con.close()
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    def toggle_defend(self, args):
        try:
            rid = _int(_arg(args, 'id', 0))
            if rid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select id, pattern, kind, enabled from defend_rules where id=?', (rid,)).fetchone()
                if row is None:
                    return _fail('规则不存在')
                newv = 0 if row['enabled'] else 1
                con.execute('update defend_rules set enabled=? where id=?', (newv, rid))
                con.commit()
                core.audit_append(con, 'defend_rule_toggle', row['pattern'],
                                  'kind=%s enabled=%d' % (row['kind'], newv), 'panel')
            finally:
                con.close()
            return _ok('规则已%s' % ('启用' if newv else '停用'))
        except Exception as e:
            return _fail(e)

    def get_rules(self, args):
        try:
            st = core.rules_status()
            rules = []
            try:
                if os.path.isfile(core.WS_RULES_FILE):
                    with open(core.WS_RULES_FILE, 'r', encoding='utf-8') as f:
                        data = json.load(f)
                    if isinstance(data, dict) and isinstance(data.get('rules'), list):
                        for r in data['rules']:
                            rules.append({'name': str(r.get('name') or ''), 'pattern': str(r.get('pattern') or ''),
                                          'weight': int(r.get('weight') or 0), 'flags': str(r.get('flags') or 'is')})
            except Exception:
                pass
            if not rules:
                rules = [{'name': n, 'pattern': p, 'weight': w, 'flags': 'is'} for (n, p, w) in core.builtin_ws_defs()]
            return _ok('', status=st, rules=rules)
        except Exception as e:
            return _fail(e)

    def save_rules(self, args):
        try:
            raw = _arg(args, 'rules', '')
            if isinstance(raw, str):
                try:
                    raw = json.loads(raw)
                except Exception:
                    return _fail('规则 JSON 解析失败')
            if not isinstance(raw, list) or not raw:
                return _fail('规则列表不能为空')
            if len(raw) > 2000:
                return _fail('规则数量超过上限 2000')
            note = str(_arg(args, 'note', '')).strip()[:200]
            version = str(_arg(args, 'version', '')).strip()[:40] or None
            try:
                st = core.rules_save(raw, version=version, note=note, source='panel')
            except Exception as e:
                return _fail('规则校验失败：%s' % e)
            return _ok('规则已保存并签名（共 %d 条），实时防护 2 秒内生效' % st.get('count', 0), status=st)
        except Exception as e:
            return _fail(e)

    def reset_rules(self, args):
        try:
            st = core.rules_reset_default('panel')
            return _ok('已重置为内置默认规则（%d 条）' % st.get('count', 0), status=st)
        except Exception as e:
            return _fail(e)

    # ---- YARA 规则引擎（可选增强） -----------------------------------------

    def get_yara(self, args):
        try:
            st = core.yara_status()
            return _ok('', status=st, text=core.yara_rules_text())
        except Exception as e:
            return _fail(e)

    def save_yara(self, args):
        try:
            text = _arg(args, 'rules', None)
            if text is None:
                text = _arg(args, 'text', '')
            if not isinstance(text, str):
                return _fail('YARA 规则内容必须是文本')
            note = str(_arg(args, 'note', '')).strip()[:200]
            try:
                st = core.yara_rules_save(text, note=note, source='panel')
            except Exception as e:
                return _fail('YARA 规则校验失败：%s' % e)
            return _ok('YARA 规则已保存并签名（共 %d 条），实时防护 2 秒内生效' % st.get('count', 0), status=st)
        except Exception as e:
            return _fail(e)

    def reset_yara(self, args):
        try:
            st = core.yara_rules_reset('panel')
            return _ok('已重置为内置默认 YARA 规则（%d 条）' % st.get('count', 0), status=st)
        except Exception as e:
            return _fail(e)

    def get_learn(self, args):
        try:
            con = core.get_db()
            try:
                st = core.learn_status(con)
                cands = core.learn_candidates(con, limit=200)
                wins = [dict(r) for r in con.execute(
                    'select id, pattern, note, created_at, expires_at, hits from allow_windows order by id desc limit 200').fetchall()]
            finally:
                con.close()
            return _ok('', learn=st, candidates=cands, windows=wins)
        except Exception as e:
            return _fail(e)

    def start_learn(self, args):
        try:
            days = _int(_arg(args, 'days', 7), 7)
            days = max(1, min(60, days))
            con = core.get_db()
            try:
                core.learn_start(con, days=days, source='panel')
                st = core.learn_status(con)
            finally:
                con.close()
            return _ok('学习模式已开启 %d 天：期间文件变更只记录不告警，用于生成白名单候选' % days, learn=st)
        except Exception as e:
            return _fail(e)

    def stop_learn(self, args):
        try:
            con = core.get_db()
            try:
                core.learn_stop(con, source='panel')
            finally:
                con.close()
            return _ok('学习模式已停止')
        except Exception as e:
            return _fail(e)

    def apply_learn(self, args):
        try:
            raw = _arg(args, 'patterns', '')
            if isinstance(raw, str):
                raw = [x.strip() for x in raw.split(',') if x.strip()] if raw.strip() else []
            patterns = [str(x).strip() for x in (raw or []) if str(x).strip()]
            if _bool(_arg(args, 'all', False)):
                con = core.get_db()
                try:
                    patterns = [c['pattern'] for c in core.learn_candidates(con, limit=500)]
                finally:
                    con.close()
            if not patterns:
                return _fail('未选择候选规则')
            mode = str(_arg(args, 'mode', 'window')).strip().lower()
            if mode not in ('window', 'exclude'):
                return _fail('mode 必须是 window 或 exclude')
            ttl = _int(_arg(args, 'ttl_days', 7), 7)
            if mode == 'window':
                ttl = max(1, min(365, ttl))
            con = core.get_db()
            try:
                res = core.learn_apply(con, patterns=patterns, ttl_days=ttl, mode=mode,
                                       note=str(_arg(args, 'note', 'learn'))[:200], source='panel')
            finally:
                con.close()
            if mode == 'window':
                return _ok('已加入 %d 条临时放行窗口（%d 天后自动失效）' % (res.get('added', 0), ttl), result=res)
            return _ok('已加入 %d 条永久白名单' % res.get('added', 0), result=res)
        except Exception as e:
            return _fail(e)

    def del_window(self, args):
        try:
            wid = _int(_arg(args, 'id', 0))
            if wid <= 0:
                return _fail('参数错误')
            con = core.get_db()
            try:
                row = con.execute('select pattern from allow_windows where id=?', (wid,)).fetchone()
                if row is None:
                    return _fail('放行窗口不存在')
                con.execute('delete from allow_windows where id=?', (wid,))
                con.commit()
                core.audit_append(con, 'allow_window_del', row['pattern'], 'panel 删除放行窗口', 'panel')
            finally:
                con.close()
            return _ok('已删除放行窗口')
        except Exception as e:
            return _fail(e)

    def get_access(self, args):
        try:
            p, rows = _page_args(args)
            cfg = core.load_config()
            con = core.get_db()
            try:
                total = con.execute('select count(*) c from access_hits').fetchone()['c']
                data = [dict(r) for r in con.execute(
                    'select * from access_hits order by id desc limit ? offset ?', (rows, (p - 1) * rows)).fetchall()]
            finally:
                con.close()
            logs = core.detect_access_logs(cfg.get('access_log_paths') or '')
            return _ok('', data=data, total=total, page=p, rows=rows, pages=(total + rows - 1) // rows,
                       logs=logs, enabled=bool(cfg.get('access_log_enabled')),
                       paths=cfg.get('access_log_paths', ''), threshold=cfg.get('access_log_threshold', 6),
                       interval=cfg.get('access_log_interval', 5),
                       auto_quarantine=bool(cfg.get('access_log_auto_quarantine')))
        except Exception as e:
            return _fail(e)

    def detect_access_logs(self, args):
        try:
            logs = core.detect_access_logs(str(_arg(args, 'paths', '')) or None)
            return _ok('探测到 %d 个访问日志' % len(logs), logs=logs)
        except Exception as e:
            return _fail(e)

    # ---- 配置 -------------------------------------------------------------

    def get_config(self, args):
        try:
            cfg = core.load_config()
            return _ok('', config=cfg, daemon=core.daemon_status(), data_dir=core.DATA_DIR,
                       log_file=core.DAEMON_LOG)
        except Exception as e:
            return _fail(e)

    def save_config(self, args):
        try:
            cfg = core.load_config()
            new = dict(cfg)
            if _arg(args, 'mode', None) is not None:
                mode = str(_arg(args, 'mode', cfg['mode'])).strip()
                if mode not in ('monitor', 'restore'):
                    return _fail('防护模式非法')
                new['mode'] = mode
            if _arg(args, 'scan_interval', None) is not None:
                v = _int(_arg(args, 'scan_interval', cfg['scan_interval']), cfg['scan_interval'])
                if v != 0 and (v < 30 or v > 86400):
                    return _fail('定时扫描间隔允许 0（关闭）或 30 ~ 86400 秒')
                new['scan_interval'] = v
            int_rules = {
                'hash_max_size': (1024 * 1024, 512 * 1024 * 1024),
                'vault_max_size': (64 * 1024, 100 * 1024 * 1024),
                'webshell_threshold': (1, 40),
                'min_alert_interval': (0, 86400),
                'max_watch_dirs': (100, 500000),
                'audit_rolling_rows': (100, 1000000),
                'audit_rolling_interval': (1, 3600),
                'audit_archive_batch': (100, 1000000),
                'anchor_sink_interval': (10, 3600),
                'access_log_interval': (1, 300),
                'access_log_threshold': (1, 40),
                'agg_window': (0, 86400),
                'agg_digest_interval': (10, 86400),
            }
            for key, (lo, hi) in int_rules.items():
                if _arg(args, key, None) is not None:
                    v = _int(_arg(args, key, cfg[key]), cfg[key])
                    if v < lo or v > hi:
                        return _fail('参数 %s 超出允许范围（%d ~ %d）' % (key, lo, hi))
                    new[key] = v
            if _arg(args, 'debounce', None) is not None:
                try:
                    v = float(str(_arg(args, 'debounce', cfg['debounce'])).strip())
                except Exception:
                    return _fail('事件去抖时间格式错误')
                if v < 0.1 or v > 10:
                    return _fail('事件去抖时间范围为 0.1 ~ 10 秒')
                new['debounce'] = round(v, 2)
            for key in ('auto_remove_new', 'auto_lock_on_tamper', 'webshell_auto_quarantine', 'notify_enabled',
                        'watchdog_auto_restart', 'fanotify_enabled', 'defend_enabled',
                        'access_log_enabled', 'access_log_auto_quarantine',
                        'yara_enabled', 'fast_hash_enabled'):
                if _arg(args, key, None) is not None:
                    new[key] = _bool(_arg(args, key, False))
            for key in ('defend_allow_uids', 'defend_allow_pids'):
                if _arg(args, key, None) is not None:
                    txt = str(_arg(args, key, '')).strip().replace(';', ',')
                    bad = [x for x in (p.strip() for p in txt.split(',')) if x and not x.isdigit()]
                    if bad:
                        return _fail('%s 只能填逗号分隔的整数 ID' % key)
                    new[key] = txt
            if _arg(args, 'access_log_paths', None) is not None:
                txt = str(_arg(args, 'access_log_paths', '')).strip()
                if len(txt) > 4000:
                    return _fail('访问日志路径配置过长')
                for line in txt.replace(';', ',').replace('\n', ',').split(','):
                    lp = line.strip()
                    if lp and not lp.startswith('/'):
                        return _fail('访问日志路径必须是绝对路径：%s' % lp)
                new['access_log_paths'] = txt
            if _arg(args, 'heartbeat_stale', None) is not None:
                v = _int(_arg(args, 'heartbeat_stale', cfg.get('heartbeat_stale', 90)), 90)
                if v < 15 or v > 3600:
                    return _fail('心跳超时阈值允许 15 ~ 3600 秒')
                new['heartbeat_stale'] = v
            if _arg(args, 'anchor_path', None) is not None:
                ap = str(_arg(args, 'anchor_path', '')).strip()
                if ap and (not ap.startswith('/') or len(ap) > 500):
                    return _fail('外部锚点路径必须是绝对路径且不超过 500 字符')
                new['anchor_path'] = ap
            if _arg(args, 'anchor_sink', None) is not None:
                asink = str(_arg(args, 'anchor_sink', '')).strip()
                if asink and not (asink.startswith('http://') or asink.startswith('https://')):
                    return _fail('锚点外送地址必须以 http:// 或 https:// 开头')
                if len(asink) > 1000:
                    return _fail('锚点外送地址过长')
                new['anchor_sink'] = asink
            if _arg(args, 'audit_archive_rows', None) is not None:
                v = _int(_arg(args, 'audit_archive_rows', cfg.get('audit_archive_rows', 100000)),
                         cfg.get('audit_archive_rows', 100000))
                if v != 0 and (v < 1000 or v > 100000000):
                    return _fail('审计归档阈值允许 0（关闭）或 1000 ~ 100000000 行')
                new['audit_archive_rows'] = v
            if _arg(args, 'notify_type', None) is not None:
                nt = str(_arg(args, 'notify_type', 'generic')).strip().lower()
                if nt not in ('generic', 'wecom', 'dingtalk', 'feishu'):
                    return _fail('通知类型非法')
                new['notify_type'] = nt
            if _arg(args, 'notify_url', None) is not None:
                url = str(_arg(args, 'notify_url', '')).strip()
                if url and not (url.startswith('http://') or url.startswith('https://')):
                    return _fail('通知地址必须以 http:// 或 https:// 开头')
                if len(url) > 1000:
                    return _fail('通知地址过长')
                new['notify_url'] = url
            if new.get('notify_enabled') and not (new.get('notify_url') or '').strip():
                return _fail('启用通知时必须填写通知地址')
            changed = sorted(k for k in new if new.get(k) != cfg.get(k))
            core.save_config(new)
            try:
                con = core.get_db()
                try:
                    core.audit_append(con, 'config_change', core.CONFIG_PATH,
                                      '变更项: %s' % (','.join(changed) if changed else '无'), 'panel')
                finally:
                    con.close()
            except Exception:
                pass
            return _ok('设置已保存，实时防护将在 2 秒内自动加载新配置', config=new)
        except Exception as e:
            return _fail(e)

    def test_notify(self, args):
        try:
            cfg = core.load_config()
            text = '[防篡改] 这是一条来自 tamper_guard 的测试通知\n主机: %s\n时间: %s' % (
                __import__('socket').gethostname(), time.strftime('%Y-%m-%d %H:%M:%S'))
            ok, msg = core.send_webhook(cfg, text, {'event': 'test'})
            return _ok(msg) if ok else _fail(msg)
        except Exception as e:
            return _fail(e)

    # ---- 守护进程与日志 ----------------------------------------------------

    def daemon_control(self, args):
        try:
            op = str(_arg(args, 'op', 'status')).strip().lower()
            if op not in ('start', 'stop', 'restart', 'status'):
                return _fail('操作非法')
            if op == 'status':
                st = core.daemon_status()
                return _ok('运行中' if st['running'] else '已停止', daemon=st)
            # 手动停止时落停止标记，避免看门狗把人为停机当成故障自动拉起
            core.set_stop_flag(op == 'stop')
            ok, msg = core.service_ctl(op)
            time.sleep(1.0)
            st = core.daemon_status()
            try:
                con = core.get_db()
                try:
                    core.audit_append(con, 'daemon_' + op, '', '结果: %s %s' % ('成功' if ok else '失败', str(msg)[:160]), 'panel')
                finally:
                    con.close()
            except Exception:
                pass
            if op == 'stop':
                return _ok('已停止实时防护（看门狗不会自动拉起，点击「启动实时防护」恢复）', daemon=st)
            if st['running']:
                return _ok('实时防护已启动', daemon=st)
            return _fail('服务操作返回异常，请查看守护日志确认：%s' % (msg or '未知错误'))
        except Exception as e:
            return _fail(e)

    # ---- 自保护 / 安全审计 -----------------------------------------------

    def get_security(self, args):
        try:
            st = core.security_status()
            return _ok('', **st)
        except Exception as e:
            return _fail(e)

    def get_audit(self, args):
        try:
            p, rows = _page_args(args)
            kw = str(_arg(args, 'kw', '')).strip()
            con = core.get_db()
            try:
                if kw:
                    like = '%' + kw + '%'
                    where = ' where event like ? or path like ? or detail like ? or source like ?'
                    params = (like, like, like, like)
                else:
                    where = ''
                    params = ()
                total = con.execute('select count(*) c from audit_log' + where, params).fetchone()['c']
                data = [dict(r) for r in con.execute(
                    'select id, ts, event, path, detail, source, mac from audit_log' + where +
                    ' order by id desc limit ? offset ?', params + (rows, (p - 1) * rows)).fetchall()]
            finally:
                con.close()
            return _ok('', data=data, total=total, page=p, rows=rows, pages=(total + rows - 1) // rows)
        except Exception as e:
            return _fail(e)

    def verify_audit(self, args):
        try:
            res = core.verify_audit(full=True)
            if res.get('ok'):
                con = core.get_db()
                try:
                    core.audit_append(con, 'audit_verify', '', 'ok total=%d head=%d' % (
                        res.get('total', 0), res.get('head_id', 0)), 'panel')
                finally:
                    con.close()
                return _ok('审计链校验通过（共 %d 条，链头 #%d）' % (res.get('total', 0), res.get('head_id', 0)), result=res)
            return {'status': False, 'msg': '审计链校验失败：%s' % (res.get('reason') or '未知'), 'result': res}
        except Exception as e:
            return _fail(e)

    def self_seal(self, args):
        try:
            ok, info = core.self_seal()
            if isinstance(info, dict):
                con = core.get_db()
                try:
                    core.audit_append(con, 'self_seal', core.MANIFEST_PATH,
                                      'files=%d missing=%s' % (info.get('files', 0), ','.join(info.get('missing') or [])), 'panel')
                finally:
                    con.close()
                msg = '已封存自检清单：%d 个文件（缺失 %d 个）' % (info.get('files', 0), len(info.get('missing') or []))
                return _ok(msg, info=info)
            return _fail(info)
        except Exception as e:
            return _fail(e)

    def export_anchor(self, args):
        try:
            line = core.anchor_line_text()
            st = core.read_anchor()
            return _ok('', line=line, anchor_path=core.ANCHOR_PATH,
                       verify={'ok': st.get('ok'), 'reason': st.get('reason', ''), 'id': st.get('id', 0)},
                       hint='把该行连同时间保存到异地（另一台主机 / 对象存储 / 邮件），审计被重写时可用来比对链头')
        except Exception as e:
            return _fail(e)

    def archive_audit(self, args):
        try:
            con = core.get_db()
            try:
                res = core.audit_archive(force=bool(_arg(args, 'force', 0)), con=con)
            finally:
                con.close()
            if not res.get('ok'):
                return {'status': False, 'msg': '审计归档失败：%s' % (res.get('reason') or '未知'), 'result': res}
            if res.get('skipped'):
                return _ok('未达到归档阈值，无需归档（%s）' % (res.get('reason') or ''), result=res)
            return _ok('已归档 %d 条审计记录（#%d ~ #%d），原文件已从在线表移除并压缩锚点' % (
                res.get('archived', 0), res.get('first_id', 0), res.get('last_id', 0)), result=res)
        except Exception as e:
            return _fail(e)

    def get_logs(self, args):
        try:
            lines = min(500, max(10, _int(_arg(args, 'lines', 120), 120)))
            if not os.path.exists(core.DAEMON_LOG):
                return _ok('', data='（暂无守护进程日志）')
            with open(core.DAEMON_LOG, 'rb') as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 131072))
                raw = f.read()
            text = raw.decode('utf-8', 'ignore')
            tail = '\n'.join(text.splitlines()[-lines:])
            return _ok('', data=tail)
        except Exception as e:
            return _fail(e)
