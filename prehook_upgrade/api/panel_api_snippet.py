# -*- coding: utf-8 -*-
"""
防篡改面板接口片段（前置拦截模式）
================================
直接粘贴/接入现有项目的最简方式（不改写 tamper_guard_main.py 任何现有方法）：

  1. 将本文件放到插件目录，并在 tamper_guard_main.py 顶部 import 之后加：
         import prehook_panel_api
     同时确保 prehook_kit 目录存在（把 prehook_upgrade 的 db/ policy/ backend/ ebpf/ 整体复制为插件目录下 prehook_kit/）。
     若 prehook_panel_api.py 放在插件根目录，需指定其内部 PREHOOK_KIT_DIR（默认自动探测插件目录/prehook_kit）。

  2. 把原类声明：
         class tamper_guard_main:
     改一行继承即可：
         class tamper_guard_main(prehook_panel_api.PrehookApiMixin):
     宝塔原有路由 /plugin?action=a&s=<方法名>&name=tamper_guard 会自动映射到 Mixin 里的所有方法，
     返回 {'status': True, 'msg': ..., ...}，与现有前端 tg.api() 完全兼容。

数据安全约定：
  - 所有 SQL 参数化绑定，分页大小白名单限制，路径规范化校验；
  - 全局配置写入原 config.json 的 prehook_cfg 键（自动获得原 HMAC 签名保护）；
  - 面板只负责写 DB/配置/策略文件和重启标记（meta 表），不持有常驻 BPF 子进程。
"""
import os
import io
import csv
import json
import time
import math
import sqlite3

_CORE_OVERRIDE = None   # 测试/独立集成时注入 tg_core 兼容对象
_MIGRATED_CONNS = set()
_SVC_SINGLETON = None

_HERE = os.path.dirname(os.path.abspath(__file__))


def _find_kit_dir():
    cand1 = os.path.join(_HERE, 'prehook_kit')
    if os.path.isdir(cand1):
        return cand1
    if os.path.isfile(os.path.join(_HERE, 'backend', 'prehook_service.py')):
        return _HERE   # 在交付包内直接运行时：api 的上一级目录即包根
    return cand1


_KIT_DIR = _find_kit_dir()


def _ensure_imports():
    import sys
    for sub in ('policy', 'backend', 'db'):
        p = os.path.join(_KIT_DIR, sub)
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)


# 模块加载即注入 prehook_kit 子目录搜索路径，保证后续方法内的延迟 import 均可命中
_ensure_imports()


def _core():
    if _CORE_OVERRIDE is not None:
        return _CORE_OVERRIDE
    import tg_core
    return tg_core


def _svc():
    """面板请求侧轻量服务对象（只用于策略文件写入/模拟测试/状态查询，不启动常驻子进程）。"""
    global _SVC_SINGLETON
    _ensure_imports()
    if _SVC_SINGLETON is None or _SVC_SINGLETON._core_ref is not _core():
        from prehook_service import PrehookService
        import judge
        c = _core()
        s = PrehookService(
            db_factory=c.get_db,
            cfg_loader=lambda: judge.merge_cfg(c.load_config().get('prehook_cfg')),
            notify_func=getattr(c, 'notify_alert', None),
            alert_agg_func=getattr(c, 'alert_agg_bump', None),
            plugin_dir=_KIT_DIR if os.path.isdir(os.path.join(_KIT_DIR, 'ebpf')) else None,
            data_dir=getattr(c, 'DATA_DIR', None),
            core_cfg_loader=c.load_config,
        )
        s._core_ref = c
        _SVC_SINGLETON = s
    return _SVC_SINGLETON


def _ok(msg='ok', **data):
    d = {'status': True, 'msg': msg}
    d.update(data)
    return d


def _fail(msg):
    return {'status': False, 'msg': str(msg)}


def _arg(args, key, default=None):
    if args is None:
        return default
    if isinstance(args, dict):
        return args.get(key, default)
    try:
        if key in args:
            return args[key]
    except Exception:
        pass
    try:
        v = args.get(key)
        return default if v is None else v
    except Exception:
        pass
    return getattr(args, key, default)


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
    return str(v).strip().lower() in ('1', 'true', 'yes', 'on')


def _ensure_tables():
    global _MIGRATED_CONNS
    _ensure_imports()
    import migrate
    import judge
    c = _core()
    con = c.get_db()
    try:
        key = id(con)
        if key not in _MIGRATED_CONNS:
            migrate.migrate_db(con)
            _MIGRATED_CONNS.add(key)
            # 默认配置兜底写入 config.json（只在缺失时写）
            cfg = c.load_config()
            if not isinstance(cfg.get('prehook_cfg'), dict):
                cfg['prehook_cfg'] = judge.default_prehook_cfg()
                c.save_config(cfg)
    finally:
        con.close()


def _get_gcfg():
    import judge
    _ensure_tables()
    cfg = _core().load_config()
    return judge.merge_cfg(cfg.get('prehook_cfg'))


def _set_gcfg(gcfg):
    c = _core()
    cfg = c.load_config()
    cfg['prehook_cfg'] = gcfg
    c.save_config(cfg)


def _request_restart(mark_disabled_clear=True):
    """写入重启/重试标记，由后台守护进程的 PrehookSupervisor 在 ≤2 秒内消费执行。"""
    import prehook_service as ps
    c = _core()
    con = c.get_db()
    try:
        if mark_disabled_clear:
            ps.set_meta(con, ps.META_DISABLED, '0')
            ps.set_meta(con, ps.META_FALLBACK, '')
        ps.set_meta(con, 'prehook_restart_request', str(time.time()))
    finally:
        con.close()


# 旧模式恢复日志对应的 action 标签
RESTORE_ACTION_LABELS = {'modified': '文件被修改', 'deleted': '文件被删除', 'restored': '已事后恢复'}


class PrehookApiMixin(object):
    """混入 tamper_guard_main 的方法集合；方法名即宝塔插件接口 s 参数。"""

    # ---------------- 状态 / 环境探测 / 全局配置 ----------------

    def get_prehook_status(self, args):
        try:
            import prehook_service as ps
            _ensure_tables()
            st = _svc().status()
            con = _core().get_db()
            try:
                now = int(time.time())
                today0 = now - (now + 8 * 3600) % 86400   # 东八区当日零点（原环境为中国时区）
                st['today_blocks'] = con.execute(
                    "SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny' AND ts>=?", (today0,)).fetchone()[0]
                st['total_blocks'] = con.execute(
                    "SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny'").fetchone()[0]
                st['today_restores'] = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=?",
                    (today0,)).fetchone()[0]
                st['active_windows'] = con.execute(
                    "SELECT COUNT(*) FROM allow_windows WHERE channel='prehook' AND (expires_at=0 OR expires_at>?)",
                    (now,)).fetchone()[0]
                # 守护进程心跳新鲜度（判断后台守护进程是否在线执行前置策略）
                st['daemon_running'] = bool(_core().daemon_status().get('running')) if hasattr(_core(), 'daemon_status') else None
            finally:
                con.close()
            return _ok('', **st)
        except Exception as e:
            return _fail(e)

    def check_prehook_env(self, args):
        try:
            import prehook_service as ps
            _ensure_tables()
            deep = _bool(_arg(args, 'deep', True), True)
            env = ps.detect_env(_get_gcfg(), deep=deep, timeout=4.0)
            con = _core().get_db()
            try:
                ps.set_meta(con, 'prehook_env_json', json.dumps(env, ensure_ascii=False))
            finally:
                con.close()
            return _ok('环境兼容性检测完成', env=env)
        except Exception as e:
            return _fail(e)

    def get_prehook_config(self, args):
        try:
            return _ok('', config=_get_gcfg(), actions=judge_actions_meta())
        except Exception as e:
            return _fail(e)

    def save_prehook_config(self, args):
        try:
            import judge
            old = _get_gcfg()
            cfg = dict(old)
            if _arg(args, 'enabled', None) is not None:
                cfg['enabled'] = _bool(_arg(args, 'enabled'))
            backend = _arg(args, 'backend', None)
            if backend is not None:
                backend = str(backend).strip().lower()
                if backend not in ('auto', 'ebpf', 'apparmor'):
                    return _fail('backend 只能是 auto / ebpf / apparmor')
                cfg['backend'] = backend
            actions_in = _arg(args, 'actions', None)
            if isinstance(actions_in, str) and actions_in.strip():
                try:
                    actions_in = json.loads(actions_in)
                except Exception:
                    return _fail('actions 不是合法 JSON')
            if isinstance(actions_in, dict):
                merged = dict(cfg['actions'])
                for k in judge.ACTION_KEYS:
                    if k in actions_in:
                        merged[k] = _bool(actions_in[k], True)
                cfg['actions'] = merged
            if _arg(args, 'ext_filter', None) is not None:
                exts = judge.parse_exts(str(_arg(args, 'ext_filter', '')))
                # 校验后缀长度，防异常输入
                for e in exts:
                    if len(e) > 32:
                        return _fail('后缀过长: %s' % e)
                cfg['ext_filter'] = ','.join(exts)
            for bkey in ('include_site_dirs', 'sync_alerts', 'webhook_enabled', 'audit_allow'):
                v = _arg(args, bkey, None)
                if v is not None:
                    cfg[bkey] = _bool(v, True)
            _set_gcfg(cfg)
            _request_restart(mark_disabled_clear=True)
            return _ok('全局拦截配置已保存，后台服务将在 2 秒内同步', config=cfg)
        except Exception as e:
            return _fail(e)

    # ---------------- 保护目录规则 ----------------

    def get_prehook_dirs(self, args):
        try:
            _ensure_tables()
            con = _core().get_db()
            try:
                rows = []
                explicit_paths = set()
                for r in con.execute('SELECT * FROM prehook_dir_rules ORDER BY enabled DESC, priority ASC, id ASC').fetchall():
                    d = _row_to_dict(r)
                    if d['use_global'] == 0 and d['actions']:
                        try:
                            d['actions_map'] = json.loads(d['actions'])
                        except Exception:
                            d['actions_map'] = {}
                    else:
                        d['actions_map'] = None
                    d['is_site'] = 1 if con.execute('SELECT 1 FROM dirs WHERE path=?', (d['path'],)).fetchone() else 0
                    explicit_paths.add(d['path'])
                    rows.append(d)
                # 现有 dirs 表中尚未在 prehook_dir_rules 单独配置的目录，作为「跟随全局」的目录也展示出来
                site_rows = []
                try:
                    for r in con.execute('SELECT path, enabled FROM dirs WHERE enabled=1').fetchall():
                        p = r[0] if isinstance(r, tuple) else r['path']
                        if p not in explicit_paths and _get_gcfg().get('include_site_dirs', True):
                            site_rows.append({'id': 0, 'path': p, 'source': 'site', 'enabled': 1,
                                              'use_global': 1, 'actions': '', 'actions_map': None,
                                              'ext_filter': '', 'priority': 100, 'note': '来自保护目录列表（未单独覆盖）',
                                              'virtual': True, 'is_site': 1})
                except Exception:
                    pass
                g = _get_gcfg()
            finally:
                con.close()
            return _ok('', rows=rows, site_rows=site_rows, global_actions=g['actions'], global_ext=g.get('ext_filter', ''))
        except Exception as e:
            return _fail(e)

    def save_prehook_dir(self, args):
        try:
            import judge
            _ensure_tables()
            p = str(_arg(args, 'path', '') or '').strip().replace('\\', '/')
            if not p.startswith('/'):
                return _fail('保护目录必须是绝对路径（/ 开头）')
            p = judge.norm_path(p).rstrip('/') or '/'
            if p == '/' and _bool(_arg(args, 'force_root', False)):
                pass
            use_global = 1 if _bool(_arg(args, 'use_global', False)) else 0
            actions = _arg(args, 'actions', None)
            if isinstance(actions, dict):
                bad = [k for k in actions.keys() if k not in judge.ACTION_KEYS]
                if bad:
                    return _fail('包含未知动作类型: %s' % ','.join(bad))
                actions_j = json.dumps({k: _bool(actions.get(k, True), True) for k in judge.ACTION_KEYS}, ensure_ascii=False)
            elif isinstance(actions, str) and actions.strip():
                try:
                    j = json.loads(actions)
                except Exception:
                    return _fail('actions JSON 格式错误')
                bad = [k for k in j.keys() if k not in judge.ACTION_KEYS]
                if bad:
                    return _fail('包含未知动作类型: %s' % ','.join(bad))
                actions_j = json.dumps({k: _bool(j.get(k, True), True) for k in judge.ACTION_KEYS}, ensure_ascii=False)
            else:
                actions_j = json.dumps(judge.default_actions(), ensure_ascii=False)
            ext_filter = ','.join(judge.parse_exts(str(_arg(args, 'ext_filter', '') or '')))
            note = str(_arg(args, 'note', '') or '')[:200]
            enabled = 1 if _bool(_arg(args, 'enabled', True), True) else 0
            priority = _int(_arg(args, 'priority', 100), 100)
            now = int(time.time())
            con = _core().get_db()
            try:
                rid = _int(_arg(args, 'id', 0), 0)
                if rid:
                    con.execute(
                        'UPDATE prehook_dir_rules SET path=?, enabled=?, use_global=?, actions=?, ext_filter=?, '
                        'priority=?, note=?, updated_at=? WHERE id=?',
                        (p, enabled, use_global, actions_j, ext_filter, priority, note, now, rid))
                else:
                    # 若该 path 已存在则更新（兼容无 ON CONFLICT 语法的 SQLite 3.7.x 老系统）
                    exist = con.execute('SELECT id FROM prehook_dir_rules WHERE path=?', (p,)).fetchone()
                    if exist:
                        eid = exist[0] if isinstance(exist, tuple) else exist['id']
                        con.execute(
                            'UPDATE prehook_dir_rules SET enabled=?, use_global=?, actions=?, ext_filter=?, '
                            'priority=?, note=?, updated_at=? WHERE id=?',
                            (enabled, use_global, actions_j, ext_filter, priority, note, now, eid))
                    else:
                        con.execute(
                            'INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, '
                            'priority, note, added_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)',
                            (p, str(_arg(args, 'source', 'custom'))[:16], enabled, use_global, actions_j,
                             ext_filter, priority, note, now, now))
                con.commit()
            except sqlite3.IntegrityError as e:
                return _fail('目录已存在或约束冲突: %s' % e)
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('保护目录配置已保存')
        except Exception as e:
            return _fail(e)

    def del_prehook_dir(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            p = str(_arg(args, 'path', '') or '').strip()
            con = _core().get_db()
            try:
                if rid:
                    con.execute('DELETE FROM prehook_dir_rules WHERE id=?', (rid,))
                elif p:
                    con.execute('DELETE FROM prehook_dir_rules WHERE path=?', (p,))
                else:
                    return _fail('缺少 id 或 path')
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已删除独立规则（恢复为全局配置，若仍在全局保护范围内）')
        except Exception as e:
            return _fail(e)

    # ---------------- 白名单管理（进程 / 用户 / 组 / 排除目录 / 单文件） ----------------

    def get_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            kind = str(_arg(args, 'kind', '') or '').strip()
            con = _core().get_db()
            try:
                if kind:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM prehook_whitelist WHERE kind=? ORDER BY id DESC', (kind,)).fetchall()]
                else:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM prehook_whitelist ORDER BY kind, id DESC').fetchall()]
            finally:
                con.close()
            return _ok('', rows=rows)
        except Exception as e:
            return _fail(e)

    def add_prehook_whitelist(self, args):
        try:
            import judge
            _ensure_tables()
            kind = str(_arg(args, 'kind', '') or '').strip()
            if kind not in judge.WL_KINDS:
                return _fail('白名单类型必须是: %s' % ', '.join(judge.WL_KINDS))
            pattern = str(_arg(args, 'pattern', '') or '').strip()
            if not pattern or len(pattern) > 512 or '\n' in pattern:
                return _fail('白名单匹配值不能为空、不能含换行且不超过 512 字符')
            vt = str(_arg(args, 'value_type', 'auto') or 'auto').strip()
            if vt not in ('auto', 'name', 'path', 'uid', 'gid'):
                return _fail('value_type 非法')
            note = str(_arg(args, 'note', '') or '')[:200]
            con = _core().get_db()
            try:
                con.execute(
                    'INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled, note, created_at) '
                    'VALUES(?,?,?,1,?,?)', (kind, pattern, vt, note, int(time.time())))
                con.commit()
            except sqlite3.IntegrityError:
                return _fail('该白名单条目已存在')
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已添加白名单')
        except Exception as e:
            return _fail(e)

    def del_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            if rid <= 0:
                return _fail('缺少有效 id')
            con = _core().get_db()
            try:
                con.execute('DELETE FROM prehook_whitelist WHERE id=?', (rid,))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已删除白名单')
        except Exception as e:
            return _fail(e)

    def toggle_prehook_whitelist(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            enabled = 1 if _bool(_arg(args, 'enabled', True), True) else 0
            con = _core().get_db()
            try:
                con.execute('UPDATE prehook_whitelist SET enabled=? WHERE id=?', (enabled, rid))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            return _ok('已更新白名单状态')
        except Exception as e:
            return _fail(e)

    def get_system_identities(self, args):
        """返回本机用户与组列表，供用户/组白名单下拉选择（非 Linux 返回空列表）。"""
        try:
            _ensure_imports()
            import prehook_service as ps
            users, groups = [], []
            if ps.pwd:
                for u in ps.pwd.getpwall():
                    users.append({'uid': u.pw_uid, 'name': u.pw_name})
            if ps.grp:
                for g in ps.grp.getgrall():
                    groups.append({'gid': g.gr_gid, 'name': g.gr_name})
            users.sort(key=lambda x: x['uid'])
            groups.sort(key=lambda x: x['gid'])
            return _ok('', users=users[:2000], groups=groups[:2000])
        except Exception as e:
            return _fail(e)

    # ---------------- 临时放行任务（复用 allow_windows） ----------------

    def get_prehook_pass_tasks(self, args):
        try:
            _ensure_tables()
            now = int(time.time())
            con = _core().get_db()
            try:
                try:
                    rows = [_row_to_dict(r) for r in con.execute(
                        "SELECT * FROM allow_windows WHERE channel='prehook' ORDER BY created_at DESC LIMIT 500").fetchall()]
                except Exception:
                    rows = [_row_to_dict(r) for r in con.execute(
                        'SELECT * FROM allow_windows ORDER BY created_at DESC LIMIT 500').fetchall()]
            finally:
                con.close()
            for r in rows:
                exp = int(r.get('expires_at') or 0)
                r['remaining'] = 0 if exp and exp <= now else (exp - now if exp else -1)
                r['state'] = 'permanent' if exp == 0 else ('running' if exp > now else 'expired')
                r['duration'] = max(0, exp - int(r.get('created_at') or exp)) if exp else 0
            return _ok('', rows=rows)
        except Exception as e:
            return _fail(e)

    def add_prehook_pass_task(self, args):
        try:
            import judge
            _ensure_tables()
            pattern = str(_arg(args, 'pattern', '') or '').strip().replace('\\', '/')
            if not pattern or '\n' in pattern or len(pattern) > 512:
                return _fail('放行路径不能为空或含非法字符')
            duration = _int(_arg(args, 'duration', 1800), 1800)   # 秒
            note = str(_arg(args, 'note', '') or '').strip()[:200]
            if duration != 0 and (duration < 60 or duration > 7 * 86400):
                return _fail('放行时长需在 60 秒 ~ 7 天之间（填 0 表示永久放行，慎用）')
            if pattern.rstrip('/') in ('', '/') and duration == 0:
                return _fail('安全限制：不允许对根目录 / 创建永久放行任务')
            now = int(time.time())
            exp = 0 if duration == 0 else now + duration
            con = _core().get_db()
            try:
                # 同一 pattern 若已有进行中任务则顺延更新时间；若已有历史过期记录则更新该条
                old = con.execute(
                    "SELECT id FROM allow_windows WHERE pattern=? AND (channel='prehook') ORDER BY id DESC LIMIT 1",
                    (pattern,)).fetchone() if _has_col(con, 'allow_windows', 'channel') else None
                if old:
                    oid = old[0] if isinstance(old, tuple) else old['id']
                    con.execute('UPDATE allow_windows SET note=?, created_at=?, expires_at=? WHERE id=?',
                                (note, now, exp, oid))
                else:
                    con.execute(
                        'INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits, channel) '
                        'VALUES(?,?,?,?,0,?)' if _has_col(con, 'allow_windows', 'channel') else
                        'INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits) VALUES(?,?,?,?,0)',
                        (pattern, note, now, exp, 'prehook') if _has_col(con, 'allow_windows', 'channel') else (pattern, note, now, exp))
                con.commit()
            finally:
                con.close()
            _request_restart(mark_disabled_clear=False)
            # 立即主动把策略文件刷写一遍，让 loader 在亚秒内拿到新 ALLOW 条目（无需等满 2 秒）
            try:
                _svc()._write_policy(extra_pids=[os.getpid()])
            except Exception:
                pass
            return _ok('临时放行任务已创建，到期将自动失效', expires_at=exp)
        except Exception as e:
            return _fail(e)

    def del_prehook_pass_task(self, args):
        try:
            _ensure_tables()
            rid = _int(_arg(args, 'id', 0), 0)
            con = _core().get_db()
            try:
                con.execute('DELETE FROM allow_windows WHERE id=?', (rid,))
                con.commit()
            finally:
                con.close()
            try:
                _svc()._write_policy(extra_pids=[os.getpid()])
            except Exception:
                pass
            _request_restart(mark_disabled_clear=False)
            return _ok('已结束/删除该放行任务（立即恢复拦截）')
        except Exception as e:
            return _fail(e)

    # ---------------- 日志查询 / 统计 / 导出 ----------------

    def get_prehook_logs(self, args):
        try:
            _ensure_tables()
            res = _query_logs(args, paginate=True)
            return _ok('', **res)
        except Exception as e:
            return _fail(e)

    def export_prehook_logs(self, args):
        """导出 CSV 字符串（前端用 Blob 触发下载；带 UTF-8 BOM，Excel 打开不乱码）。"""
        try:
            _ensure_tables()
            res = _query_logs(args, paginate=False, limit=50000)
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(['日志类型', '时间', '拦截后端', '动作', '处置结果', '路径', '源路径',
                        'PID', 'UID', 'GID', '进程名', '命中目录', '详情'])
            for r in res['rows']:
                ltype_cn = '前置拦截日志' if r['log_type'] == 'prehook' else '旧模式恢复日志'
                ts_s = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))
                act_cn = r.get('action_label') or r.get('action')
                w.writerow([ltype_cn, ts_s, r.get('backend', ''), act_cn, r.get('verdict', ''),
                            r.get('path', ''), r.get('src_path', ''), r.get('pid', 0), r.get('uid', 0),
                            r.get('gid', 0), r.get('comm', ''), r.get('dir_path', ''), r.get('detail', '')])
            fname = 'tamper_logs_%s.csv' % time.strftime('%Y%m%d_%H%M%S')
            return _ok('', csv='﻿' + buf.getvalue(), filename=fname, count=len(res['rows']))
        except Exception as e:
            return _fail(e)

    def get_prehook_stats(self, args):
        """统计看板：拦截总量、今日拦截、旧模式恢复量、近 N 天双曲线趋势、9 类动作占比。"""
        try:
            _ensure_tables()
            import judge
            days = _int(_arg(args, 'days', 7), 7)
            days = days if days in (1, 7, 14, 30) else 7
            now = int(time.time())
            today0 = now - (now + 8 * 3600) % 86400
            start0 = today0 - (days - 1) * 86400
            con = _core().get_db()
            try:
                total_blocks = con.execute("SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny'").fetchone()[0]
                today_blocks = con.execute("SELECT COUNT(*) FROM prehook_logs WHERE verdict='deny' AND ts>=?",
                                           (today0,)).fetchone()[0]
                total_restores = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook'").fetchone()[0]
                today_restores = con.execute(
                    "SELECT COUNT(*) FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=?",
                    (today0,)).fetchone()[0]
                pre_rows = con.execute(
                    "SELECT strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') d, COUNT(*) c "
                    "FROM prehook_logs WHERE verdict='deny' AND ts>=? GROUP BY d", (start0,)).fetchall()
                res_rows = con.execute(
                    "SELECT strftime('%Y-%m-%d', ts, 'unixepoch', 'localtime') d, COUNT(*) c "
                    "FROM alerts WHERE action='restored' AND source!='prehook' AND ts>=? GROUP BY d", (start0,)).fetchall()
                act_rows = con.execute(
                    "SELECT action, COUNT(*) FROM prehook_logs WHERE verdict='deny' GROUP BY action").fetchall()
            finally:
                con.close()
            pre_map = dict((_cell(r, 0), _cell(r, 1)) for r in pre_rows)
            res_map = dict((_cell(r, 0), _cell(r, 1)) for r in res_rows)
            labels, pre_series, res_series = [], [], []
            import datetime
            base_d = datetime.date.fromtimestamp(start0)
            for i in range(days):
                dt = base_d + datetime.timedelta(days=i)
                full = dt.strftime('%Y-%m-%d')
                labels.append(dt.strftime('%m-%d'))
                pre_series.append(int(pre_map.get(full, 0)))
                res_series.append(int(res_map.get(full, 0)))
            amap = dict((r[0], r[1]) if isinstance(r, tuple) else (r[0], r[1]) for r in act_rows)
            by_action = []
            for k, label in judge.ACTIONS:
                by_action.append({'action': k, 'label': label, 'count': int(amap.get(k, 0))})
            return _ok('', total_blocks=int(total_blocks), today_blocks=int(today_blocks),
                       total_restores=int(total_restores), today_restores=int(today_restores),
                       days=days, labels=labels, pre_series=pre_series, res_series=res_series,
                       by_action=by_action)
        except Exception as e:
            return _fail(e)

    # ---------------- 模拟攻击测试 & 手动恢复前置服务 ----------------

    def simulate_prehook_attack(self, args):
        try:
            _ensure_tables()
            import judge
            action = str(_arg(args, 'action', 'modify_file') or 'modify_file')
            if action not in judge.ACTION_MASK:
                return _fail('action 必须是 9 类拦截动作之一')
            mode = str(_arg(args, 'mode', 'auto') or 'auto')
            res = _svc().simulate_attack(
                path=str(_arg(args, 'path', '') or ''),
                action=action, comm=str(_arg(args, 'comm', 'attack_sim') or 'attack_sim'),
                exe=str(_arg(args, 'exe', '/tmp/attack_sim.sh') or '/tmp/attack_sim.sh'),
                uid=_int(_arg(args, 'uid', 1000), 1000), gid=_int(_arg(args, 'gid', 1000), 1000),
                mode=mode)
            return _ok('', result=res)
        except Exception as e:
            return _fail(e)

    def retry_prehook_service(self, args):
        try:
            _ensure_tables()
            _request_restart(mark_disabled_clear=True)
            # 清除回退锁存后，若当前就在守护进程内则立即启动；否则由守护进程 ≤2 秒内消费重启标记
            return _ok('已下发重试指令，后台守护进程将重新检测环境并启动前置拦截（约 2 秒生效）')
        except Exception as e:
            return _fail(e)


def judge_actions_meta():
    _ensure_imports()
    import judge
    return [{'key': k, 'label': label} for k, label in judge.ACTIONS]


def _has_col(con, table, col):
    try:
        rows = con.execute('PRAGMA table_info(%s)' % table).fetchall()
        names = [r[1] if isinstance(r, tuple) else r['name'] for r in rows]
        return col in names
    except Exception:
        return False


def _row_to_dict(r):
    if isinstance(r, tuple):
        return dict((i, v) for i, v in enumerate(r))
    return dict((k, r[k]) for k in r.keys())


def _cell(r, i, name=None):
    return r[i]


def _row_to_named(r, keys):
    if isinstance(r, tuple):
        return dict(zip(keys, r))
    return dict((k, r[k]) for k in keys)


def _prehook_where(args):
    """prehook_logs 表专用筛选（字段：action/verdict/path/reason/comm/pid/uid/ts）。"""
    where = []
    params = []
    action = str(_arg(args, 'action', '') or '').strip()
    verdict = str(_arg(args, 'verdict', '') or '').strip()
    kw = str(_arg(args, 'kw', '') or '').strip()
    pid = _int(_arg(args, 'pid', 0), 0)
    uid_s = _arg(args, 'uid', None)
    start_ts = _int(_arg(args, 'start_ts', 0), 0)
    end_ts = _int(_arg(args, 'end_ts', 0), 0)
    if action:
        where.append('action=?')
        params.append(action)
    if verdict:
        where.append('verdict=?')
        params.append(verdict)
    if kw:
        like = '%' + kw + '%'
        where.append('(path LIKE ? OR reason LIKE ? OR comm LIKE ?)')
        params.extend([like, like, like])
    if pid:
        where.append('pid=?')
        params.append(pid)
    if uid_s not in (None, ''):
        where.append('uid=?')
        params.append(_int(uid_s, 0))
    if start_ts > 0:
        where.append('ts>=?')
        params.append(start_ts)
    if end_ts > 0:
        where.append('ts<=?')
        params.append(end_ts)
    return where, params


def _restore_where(args):
    """旧模式恢复日志：原 alerts 表（排除 source='prehook' 摘要行，避免与前置拦截重复）。"""
    where = ["source!='prehook'", "action IN ('modified','deleted','restored')"]
    params = []
    action = str(_arg(args, 'action', '') or '').strip()
    kw = str(_arg(args, 'kw', '') or '').strip()
    start_ts = _int(_arg(args, 'start_ts', 0), 0)
    end_ts = _int(_arg(args, 'end_ts', 0), 0)
    if action:
        where.append('action=?')
        params.append(action)
    if kw:
        like = '%' + kw + '%'
        where.append('(path LIKE ? OR detail LIKE ?)')
        params.extend([like, like])
    if start_ts > 0:
        where.append('ts>=?')
        params.append(start_ts)
    if end_ts > 0:
        where.append('ts<=?')
        params.append(end_ts)
    return where, params


def _fetch_prehook(con, args, max_n=None, offset=0):
    w, params = _prehook_where(args)
    keys = ['id', 'ts', 'backend', 'action', 'verdict', 'path', 'src_path', 'pid', 'ppid',
            'uid', 'gid', 'comm', 'exe', 'rule_id', 'dir_path', 'reason']
    where_sql = (' WHERE ' + ' AND '.join(w)) if w else ''
    total = con.execute('SELECT COUNT(*) FROM prehook_logs' + where_sql, params).fetchone()[0]
    sql = ('SELECT ' + ', '.join(keys) + ' FROM prehook_logs' + where_sql +
           ' ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?')
    data = con.execute(sql, params + [max_n if max_n else 20, offset]).fetchall()
    import judge
    out = []
    for r in data:
        d = _row_to_named(r, keys)
        d['log_type'] = 'prehook'
        d['detail'] = d['reason']
        d['action_label'] = judge.ACTION_LABELS.get(d['action'], d['action'])
        out.append(d)
    return out, int(total)


def _fetch_restore(con, args, max_n=None, offset=0):
    w, params = _restore_where(args)
    keys = ['id', 'ts', 'path', 'action', 'detail', 'source', 'handled']
    where_sql = ' WHERE ' + ' AND '.join(w)
    total = con.execute('SELECT COUNT(*) FROM alerts' + where_sql, params).fetchone()[0]
    sql = ('SELECT ' + ', '.join(keys) + ' FROM alerts' + where_sql +
           ' ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?')
    data = con.execute(sql, params + [max_n if max_n else 20, offset]).fetchall()
    out = []
    for r in data:
        d = _row_to_named(r, keys)
        d.update({'log_type': 'restore', 'backend': 'legacy', 'verdict': d['action'],
                  'src_path': '', 'pid': 0, 'uid': 0, 'gid': 0, 'comm': '',
                  'dir_path': '', 'reason': d['detail'],
                  'action_label': RESTORE_ACTION_LABELS.get(d['action'], d['action'])})
        out.append(d)
    return out, int(total)


def _query_logs(args, paginate=True, limit=None):
    con = _core().get_db()
    try:
        ltype = str(_arg(args, 'log_type', '') or _arg(args, 'type', '') or 'prehook').strip()
        p = max(1, _int(_arg(args, 'p', 1), 1))
        rows_n = _int(_arg(args, 'rows', 20), 20)
        if rows_n not in (10, 20, 30, 50, 100, 200):
            rows_n = 20

        if ltype == 'prehook':
            if paginate:
                rows, total = _fetch_prehook(con, args, max_n=rows_n, offset=(p - 1) * rows_n)
                pages = max(1, int(math.ceil(float(total) / rows_n)))
                return {'rows': rows, 'total': total, 'page': p, 'pages': pages}
            rows, _ = _fetch_prehook(con, args, max_n=limit or 50000, offset=0)
            return {'rows': rows, 'total': len(rows)}

        if ltype == 'restore':
            if paginate:
                rows, total = _fetch_restore(con, args, max_n=rows_n, offset=(p - 1) * rows_n)
                pages = max(1, int(math.ceil(float(total) / rows_n)))
                return {'rows': rows, 'total': total, 'page': p, 'pages': pages}
            rows, _ = _fetch_restore(con, args, max_n=limit or 50000, offset=0)
            return {'rows': rows, 'total': len(rows)}

        # all：两边各取前 (offset + 页大小) 条（有上限保护），归并排序后切片，总数用 COUNT(*) 精确相加
        cap = (p * rows_n) if paginate else (limit or 50000)
        cap = min(cap, 50000)
        r1, t1 = _fetch_prehook(con, args, max_n=cap, offset=0)
        r2, t2 = _fetch_restore(con, args, max_n=cap, offset=0)
        merged = r1 + r2
        merged.sort(key=lambda x: (x['ts'], x['id']), reverse=True)
        total = t1 + t2
        if paginate:
            offset = (p - 1) * rows_n
            pages = max(1, int(math.ceil(float(total) / rows_n)))
            return {'rows': merged[offset:offset + rows_n], 'total': total, 'page': p, 'pages': pages}
        return {'rows': merged[:limit] if limit else merged, 'total': total}
    finally:
        con.close()
