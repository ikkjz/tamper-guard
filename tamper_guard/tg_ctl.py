#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
tamper_guard 命令行入口
=======================
供安装脚本、面板后台（异步任务）、systemd/init 脚本与人工排障使用：
  tg_ctl.py init
  tg_ctl.py baseline [--rebuild]
  tg_ctl.py scan
  tg_ctl.py webshell [--quarantine]
  tg_ctl.py restore <path>
  tg_ctl.py accept <path>
  tg_ctl.py lock <path> | unlock <path>
  tg_ctl.py dir-add <path> | dir-del <path>
  tg_ctl.py exclude-add <pattern> | exclude-del <pattern>
  tg_ctl.py test-notify
  tg_ctl.py status
  tg_ctl.py audit [--limit N]
  tg_ctl.py verify [--quick]       # 全量校验 HMAC 审计链（含归档段）+ 锚点 + 配置签名
  tg_ctl.py archive [--force]      # 把最早的审计记录归档为带签名的 jsonl.gz 段
  tg_ctl.py self-seal              # 封存插件自身文件哈希清单
  tg_ctl.py anchor [--push]        # 输出最新锚点行 / 推送到远端 anchor_sink
  tg_ctl.py key-move <path>        # 把 HMAC 密钥迁到数据目录之外
  tg_ctl.py key-path               # 查看密钥路径与指纹
  tg_ctl.py watchdog [--auto-restart]
  tg_ctl.py daemon
  tg_ctl.py yara [status|test|update|reset|reload]   # YARA webshell 规则（可选增强）
  tg_ctl.py deps               # 可选依赖引擎状态（yara/blake3/xxhash/psutil/orjson）
  tg_ctl.py sysinfo            # 主机资源与守护进程占用
  tg_ctl.py update [check|update|list-patches|patch|rollback|privacy]  # 面板更新指令（透传 update_cli.py）
重任务支持 --task-id <id>：由面板创建 tasks 行后传入，执行过程与结果回写该行。
"""
import os
import sys
import json
import time
import argparse
import traceback

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import tg_core as core

try:
    import fcntl
except ImportError:  # Windows 下仅用于语法/单测
    fcntl = None


class TaskLock(object):
    def __init__(self):
        self.f = None

    def acquire(self):
        if fcntl is None:
            return True
        try:
            os.makedirs(core.RUN_DIR, exist_ok=True)
            self.f = open(core.TASK_LOCK, 'w')
            fcntl.flock(self.f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except Exception:
            if self.f is not None:
                try:
                    self.f.close()
                except Exception:
                    pass
                self.f = None
            return False

    def release(self):
        if self.f is not None:
            try:
                if fcntl is not None:
                    fcntl.flock(self.f.fileno(), fcntl.LOCK_UN)
                self.f.close()
            except Exception:
                pass
            self.f = None


def _log_error(text):
    try:
        os.makedirs(core.LOG_DIR, exist_ok=True)
        with open(core.TASK_LOG, 'a', encoding='utf-8') as f:
            f.write('[%s]\n%s\n' % (time.strftime('%Y-%m-%d %H:%M:%S'), text))
    except Exception:
        pass


def run_task(name, task_id, fn):
    """执行一个重任务，并把状态写入 tasks 表。返回进程退出码。"""
    con = core.get_db()
    now = int(time.time())
    if task_id:
        # 把此前异常残留的 queued/running 任务标记为中断
        con.execute("update tasks set status='error', finished_at=?, result=? where status in ('queued','running') and id != ?",
                    (now, '任务被新的任务中断', task_id))
        con.execute('update tasks set name=?, status=?, started_at=? where id=?', (name, 'running', now, task_id))
    else:
        con.execute("update tasks set status='error', finished_at=?, result=? where status in ('queued','running')", (now, '任务被中断'))
        cur = con.execute('insert into tasks(name, status, started_at) values(?, ?, ?)', (name, 'running', now))
        task_id = cur.lastrowid
    con.commit()
    lock = TaskLock()
    if not lock.acquire():
        con.execute('update tasks set status=?, finished_at=?, result=? where id=?',
                    ('error', int(time.time()), '已有其它任务正在执行，请稍后再试', task_id))
        con.commit()
        con.close()
        print('已有其它任务正在执行')
        return 1
    try:
        res = fn()
        con.execute('update tasks set status=?, finished_at=?, result=? where id=?',
                    ('done', int(time.time()), json.dumps(res, ensure_ascii=False), task_id))
        con.commit()
        try:
            core.audit_append(con, 'task', '', '%s: %s' % (name, json.dumps(res, ensure_ascii=False)[:300]), 'task')
        except Exception:
            pass
        print(json.dumps(res, ensure_ascii=False))
        return 0
    except Exception as e:
        tb = traceback.format_exc()
        _log_error(tb)
        try:
            con.execute('update tasks set status=?, finished_at=?, result=? where id=?',
                        ('error', int(time.time()), str(e), task_id))
            con.commit()
            core.audit_append(con, 'task_error', '', '%s: %s' % (name, str(e)[:300]), 'task')
        except Exception:
            pass
        print('ERROR: %s' % e)
        return 1
    finally:
        lock.release()
        try:
            con.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 子命令实现
# ---------------------------------------------------------------------------

def cmd_init(args):
    core.ensure_env()
    cfg = core.load_config()
    print(json.dumps({'ok': True, 'data_dir': core.DATA_DIR, 'db': core.DB_PATH, 'config': core.CONFIG_PATH,
                      'mode': cfg['mode'], 'version': core.VERSION}, ensure_ascii=False))
    return 0


def cmd_baseline(args):
    rebuild = bool(args.rebuild)

    def work():
        g = core.Guard(source='manual')
        try:
            return g.build_baseline(rebuild=rebuild)
        finally:
            g.close()

    return run_task('重建基线' if rebuild else '更新基线', args.task_id, work)


def cmd_scan(args):
    def work():
        g = core.Guard(source='scan')
        try:
            return g.scan()
        finally:
            g.close()

    return run_task('完整性扫描', args.task_id, work)


def cmd_webshell(args):
    def work():
        g = core.Guard(source='scan')
        try:
            if args.quarantine:
                g.cfg['webshell_auto_quarantine'] = True
            return g.scan_webshells()
        finally:
            g.close()

    return run_task('Webshell 扫描', args.task_id, work)


def cmd_restore(args):
    def work():
        g = core.Guard(source='manual')
        try:
            ok, msg = g.restore_path(args.path)
            if not ok:
                raise RuntimeError(msg)
            return {'path': args.path, 'msg': msg}
        finally:
            g.close()

    return run_task('恢复文件', args.task_id, work)


def cmd_accept(args):
    g = core.Guard(source='manual')
    try:
        ok, msg = g.accept(args.path)
        print(json.dumps({'status': ok, 'msg': msg}, ensure_ascii=False))
        return 0 if ok else 1
    finally:
        g.close()


def cmd_lock(args):
    g = core.Guard(source='manual')
    try:
        ok, msg = g.lock_path(args.path)
        print(json.dumps({'status': ok, 'msg': msg}, ensure_ascii=False))
        return 0 if ok else 1
    finally:
        g.close()


def cmd_unlock(args):
    g = core.Guard(source='manual')
    try:
        ok, msg = g.unlock_path(args.path)
        print(json.dumps({'status': ok, 'msg': msg}, ensure_ascii=False))
        return 0 if ok else 1
    finally:
        g.close()


def cmd_dir_add(args):
    core.ensure_env()
    raw = str(args.path or '').strip()
    if not raw.startswith('/'):
        print(json.dumps({'status': False, 'msg': '必须为绝对路径'}, ensure_ascii=False))
        return 1
    path = os.path.normpath(raw)
    con = core.get_db()
    try:
        con.execute('insert or ignore into dirs(path, recursive, enabled, added_at) values(?, 1, 1, ?)', (path, int(time.time())))
        con.commit()
    finally:
        con.close()
    print(json.dumps({'status': True, 'msg': '已添加保护目录: %s' % path}, ensure_ascii=False))
    return 0


def cmd_dir_del(args):
    core.ensure_env()
    con = core.get_db()
    try:
        con.execute('delete from dirs where path=?', (os.path.normpath(args.path),))
        con.commit()
    finally:
        con.close()
    print(json.dumps({'status': True, 'msg': '已删除保护目录'}, ensure_ascii=False))
    return 0


def cmd_exclude_add(args):
    core.ensure_env()
    con = core.get_db()
    try:
        con.execute('insert or ignore into excludes(pattern, note, added_at) values(?, ?, ?)', (args.pattern, 'manual', int(time.time())))
        con.commit()
    finally:
        con.close()
    print(json.dumps({'status': True, 'msg': '已添加白名单: %s' % args.pattern}, ensure_ascii=False))
    return 0


def cmd_exclude_del(args):
    core.ensure_env()
    con = core.get_db()
    try:
        con.execute('delete from excludes where pattern=?', (args.pattern,))
        con.commit()
    finally:
        con.close()
    print(json.dumps({'status': True, 'msg': '已删除白名单'}, ensure_ascii=False))
    return 0


def cmd_test_notify(args):
    core.ensure_env()
    cfg = core.load_config()
    text = '[防篡改] 这是一条来自 tamper_guard 的测试通知\n主机: %s\n时间: %s' % (
        __import__('socket').gethostname(), time.strftime('%Y-%m-%d %H:%M:%S'))
    ok, msg = core.send_webhook(cfg, text, {'event': 'test'})
    print(json.dumps({'status': ok, 'msg': msg}, ensure_ascii=False))
    return 0 if ok else 1


def cmd_status(args):
    print(json.dumps(core.overview(), ensure_ascii=False, indent=2))
    return 0


def cmd_audit(args):
    core.ensure_env()
    limit = max(1, min(5000, int(getattr(args, 'limit', 50) or 50)))
    con = core.get_db()
    try:
        total = con.execute('select count(*) c from audit_log').fetchone()['c']
        rows = [dict(r) for r in con.execute(
            'select id, ts, event, path, detail, source, prev, mac from audit_log order by id desc limit ?',
            (limit,)).fetchall()]
    finally:
        con.close()
    print(json.dumps({'status': True, 'total': total, 'data': rows}, ensure_ascii=False, indent=2))
    return 0


def cmd_verify(args):
    core.ensure_env()
    if getattr(args, 'quick', False):
        # --quick：只做尾校验 + 单窗口滚动校验，不重算全表（供高频巡检使用）
        rv = core.audit_rolling_verify()
        tok, tmsg = core.audit_tail_ok()
        ok_all = bool(tok and rv.get('ok'))
        res = {'ok': ok_all, 'reason': '' if ok_all else (tmsg or rv.get('reason') or '校验未通过'),
               'total': 0, 'head_id': 0, 'head_mac': '', 'rolling': rv}
        con = core.get_db()
        try:
            last = con.execute('select id, mac from audit_log order by id desc limit 1').fetchone()
            if last is not None:
                res['head_id'], res['head_mac'] = last['id'], last['mac'] or ''
            res['online'] = con.execute('select count(*) c from audit_log').fetchone()['c']
            res['segments'] = con.execute('select count(*) c from audit_segments').fetchone()['c']
        finally:
            con.close()
        if not res['ok'] and not res.get('reason'):
            res['reason'] = '尾校验未通过'
        print(json.dumps({'status': bool(res['ok']), 'mode': 'quick', 'result': res}, ensure_ascii=False))
        return 0 if res.get('ok') else 1
    res = core.verify_audit(full=True)
    # 校验失败时不追加审计记录，避免覆盖截断/重写现场
    if res.get('ok'):
        con = core.get_db()
        try:
            core.audit_append(con, 'audit_verify', '', 'ok total=%d head=%d' % (res.get('total', 0), res.get('head_id', 0)), 'cli')
        finally:
            con.close()
    out = {'status': bool(res.get('ok'))}
    out.update(res)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if res.get('ok') else 1


def cmd_archive(args):
    core.ensure_env()
    con = core.get_db()
    try:
        res = core.audit_archive(force=bool(getattr(args, 'force', False)),
                                 max_rows=getattr(args, 'rows', None),
                                 batch=getattr(args, 'batch', None), con=con)
    finally:
        con.close()
    out = {'status': bool(res.get('ok'))}
    out.update(res)
    if not getattr(args, 'quiet', False):
        print(json.dumps(out, ensure_ascii=False))
    return 0 if res.get('ok') else 1


def cmd_key_move(args):
    core.ensure_env()
    ok, info = core.move_key(getattr(args, 'path', ''))
    if ok:
        con = core.get_db()
        try:
            core.audit_append(con, 'key_move', info.get('new', ''),
                              'old=%s new=%s keyfp=%s' % (info.get('old', ''), info.get('new', ''), info.get('keyfp', '')),
                              'cli')
        finally:
            con.close()
        out = {'status': True}
        out.update(info)
    else:
        out = {'status': False, 'msg': info}
    print(json.dumps(out, ensure_ascii=False))
    return 0 if ok else 1


def cmd_key_path(args):
    print(json.dumps({'status': True, 'key_path': core.key_path(), 'external': core.key_external(),
                      'fingerprint': core.key_fingerprint()}, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------------------
# v1.3：规则外置 / 预拦截 / 学习模式 / 请求侧检测 / 告警聚合
# ---------------------------------------------------------------------------

def cmd_rules(args):
    core.ensure_env()
    op = getattr(args, 'op', 'status')
    if op == 'update':
        try:
            with open(args.file, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except Exception as e:
            print(json.dumps({'status': False, 'msg': '读取规则文件失败: %s' % e}, ensure_ascii=False))
            return 1
        defs = data.get('rules') if isinstance(data, dict) else data
        if not isinstance(defs, list) or not defs:
            print(json.dumps({'status': False, 'msg': '规则文件格式非法：需要 {"rules":[...]} 或数组'}, ensure_ascii=False))
            return 1
        try:
            st = core.rules_save(defs, version=getattr(args, 'version', None), note=getattr(args, 'note', '') or '',
                                 source='cli')
        except Exception as e:
            print(json.dumps({'status': False, 'msg': '规则校验失败: %s' % e}, ensure_ascii=False))
            return 1
        out = {'status': True, 'msg': '规则已更新并签名，实时防护 2 秒内生效'}
        out.update(st)
        print(json.dumps(out, ensure_ascii=False))
        return 0
    if op == 'reset':
        st = core.rules_reset_default('cli')
        out = {'status': True, 'msg': '已重置为内置规则'}
        out.update(st)
        print(json.dumps(out, ensure_ascii=False))
        return 0
    if op == 'reload':
        core.load_ws_rules(force=True)
    st = core.rules_status()
    out = {'status': True}
    out.update(st)
    print(json.dumps(out, ensure_ascii=False, indent=2 if op == 'status' else None))
    return 0


def cmd_defend(args):
    core.ensure_env()
    op = getattr(args, 'op', 'list')
    con = core.get_db()
    try:
        if op == 'add':
            ok, msg = core.defend_rule_add(con, args.pattern, getattr(args, 'kind', 'open') or 'open',
                                           getattr(args, 'note', '') or '', 'cli')
        elif op == 'del':
            ok, msg = core.defend_rule_del(con, getattr(args, 'id', 0), 'cli')
        elif op == 'toggle':
            row = con.execute('select id, pattern, kind, enabled from defend_rules where id=?',
                              (int(getattr(args, 'id', 0) or 0),)).fetchone()
            if row is None:
                ok, msg = False, '规则不存在'
            else:
                newv = 0 if row['enabled'] else 1
                con.execute('update defend_rules set enabled=? where id=?', (newv, row['id']))
                con.commit()
                core.audit_append(con, 'defend_rule_toggle', row['pattern'], 'enabled=%d' % newv, 'cli')
                ok, msg = True, '规则已%s' % ('启用' if newv else '停用')
        else:
            ok, msg = True, ''
            print(json.dumps({'status': True, 'rules': core.defend_rules_list(con)}, ensure_ascii=False, indent=2))
            return 0
    finally:
        con.close()
    print(json.dumps({'status': ok, 'msg': msg}, ensure_ascii=False))
    return 0 if ok else 1


def cmd_learn(args):
    core.ensure_env()
    op = getattr(args, 'op', 'status')
    con = core.get_db()
    try:
        if op == 'start':
            out = core.learn_start(con, days=int(getattr(args, 'days', 7) or 7), source='cli')
            out['status'] = True
            out['msg'] = '学习模式已开启 %d 天：期间变更只记录不告警，结束后可生成白名单候选' % out['days']
        elif op == 'stop':
            out = core.learn_stop(con, source='cli')
            out['status'] = True
            out['msg'] = '学习模式已停止'
        elif op == 'candidates':
            data = core.learn_candidates(con, limit=int(getattr(args, 'limit', 200) or 200))
            out = {'status': True, 'total': len(data), 'data': data}
        elif op == 'apply':
            pats = list(getattr(args, 'patterns', None) or [])
            if not pats and getattr(args, 'all', False):
                pats = [c['pattern'] for c in core.learn_candidates(con, limit=500)]
            if not pats:
                print(json.dumps({'status': False, 'msg': '未指定 pattern，且候选为空（可加 --all 应用全部候选）'},
                                 ensure_ascii=False))
                return 1
            out = core.learn_apply(con, patterns=pats, ttl_days=int(getattr(args, 'ttl_days', 0) or 0),
                                   mode=getattr(args, 'mode', 'window') or 'window',
                                   note=getattr(args, 'note', '') or 'learn', source='cli')
            out['status'] = True
            out['msg'] = '已应用 %d 条（模式 %s）' % (out.get('added', 0), out.get('mode'))
        else:
            out = core.learn_status(con)
            out['status'] = True
        out['windows'] = [dict(r) for r in con.execute(
            'select id, pattern, note, expires_at, hits from allow_windows order by id desc limit 200').fetchall()]
    finally:
        con.close()
    print(json.dumps(out, ensure_ascii=False, indent=2 if op == 'status' else None))
    return 0


def cmd_accesslog(args):
    core.ensure_env()
    op = getattr(args, 'op', 'detect')
    if op == 'detect':
        logs = core.detect_access_logs(getattr(args, 'paths', '') or '')
        print(json.dumps({'status': True, 'logs': logs}, ensure_ascii=False, indent=2))
        return 0
    # scan：离线扫描给定日志文件最近 N 行，输出请求侧命中
    cfg = core.load_config()
    paths = core.detect_access_logs(getattr(args, 'paths', '') or cfg.get('access_log_paths') or '')
    limit_lines = int(getattr(args, 'lines', 20000) or 20000)
    threshold = int(getattr(args, 'threshold', 0) or cfg.get('access_log_threshold', 6) or 6)
    guard = None
    if getattr(args, 'apply', False):
        guard = core.Guard(source='accesslog')
    hits = []
    try:
        for p in paths:
            try:
                with open(p, 'rb') as f:
                    f.seek(0, os.SEEK_END)
                    size = f.tell()
                    f.seek(max(0, size - 8 * 1024 * 1024))
                    lines = f.read().decode('utf-8', 'ignore').splitlines()[-limit_lines:]
            except OSError:
                continue
            for line in lines:
                rec = core.analyze_access_line(line)
                if rec and rec['score'] >= threshold:
                    hits.append({'file': p, 'ip': rec['ip'], 'method': rec['method'], 'path': rec['path'],
                                 'score': rec['score'], 'hits': rec['hits']})
                    if guard is not None:
                        guard.record_access_hit(rec)
    finally:
        if guard is not None:
            guard.close()
    print(json.dumps({'status': True, 'scanned': len(paths), 'hits': len(hits), 'data': hits[:500]},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_digest(args):
    core.ensure_env()
    core.push_alert_digest()
    out = {'status': True, 'msg': '已推送聚合摘要'}
    print(json.dumps(out, ensure_ascii=False))
    return 0


def cmd_fan(args):
    core.ensure_env()
    out = {'status': True, 'kernel': getattr(os, 'uname', lambda: ('', '', '', '', ''))()[2]}
    try:
        import tg_fan
        out['module'] = True
        try:
            f = tg_fan.Fanotify()
            f.close()
            out['available'] = True
            out['reason'] = ''
        except Exception as e:
            out['available'] = False
            out['reason'] = str(e)
        out['doc'] = tg_fan.doc()
    except Exception as e:
        out['module'] = False
        out['available'] = False
        out['reason'] = str(e)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_deps(args):
    core.ensure_env()
    print(json.dumps(core.deps_status(), ensure_ascii=False, indent=2))
    return 0


def cmd_sysinfo(args):
    core.ensure_env()
    out = {'status': True, 'sys': core.system_info(), 'daemon': core.daemon_status(),
           'daemon_res': core.daemon_resource()}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_yara(args):
    core.ensure_env()
    op = getattr(args, 'op', 'status')
    if op == 'test':
        path = getattr(args, 'file', '') or ''
        try:
            with open(path, 'r', encoding='utf-8') as f:
                text = f.read()
            core.tg_opt.yara_compile_source(text)
        except Exception as e:
            print(json.dumps({'status': False, 'msg': 'YARA 规则校验失败: %s' % e}, ensure_ascii=False))
            return 1
        names = core._yara_rule_names(text)
        print(json.dumps({'status': True, 'count': len(names), 'names': names}, ensure_ascii=False, indent=2))
        return 0
    if op == 'update':
        path = getattr(args, 'file', '') or ''
        try:
            with open(path, 'r', encoding='utf-8') as f:
                text = f.read()
        except Exception as e:
            print(json.dumps({'status': False, 'msg': '读取 YARA 规则文件失败: %s' % e}, ensure_ascii=False))
            return 1
        try:
            st = core.yara_rules_save(text, note=getattr(args, 'note', '') or '', source='cli')
        except Exception as e:
            print(json.dumps({'status': False, 'msg': 'YARA 规则校验失败: %s' % e}, ensure_ascii=False))
            return 1
        out = {'status': True, 'msg': 'YARA 规则已更新并签名，实时防护 2 秒内生效'}
        out.update(st)
        print(json.dumps(out, ensure_ascii=False))
        return 0
    if op == 'reset':
        try:
            st = core.yara_rules_reset('cli')
        except Exception as e:
            print(json.dumps({'status': False, 'msg': 'YARA 规则重置失败: %s' % e}, ensure_ascii=False))
            return 1
        out = {'status': True, 'msg': '已重置为内置默认 YARA 规则'}
        out.update(st)
        print(json.dumps(out, ensure_ascii=False))
        return 0
    if op == 'reload':
        core.load_yara_rules(force=True)
    out = {'status': True}
    out.update(core.yara_status())
    print(json.dumps(out, ensure_ascii=False, indent=2 if op == 'status' else None))
    return 0


def cmd_self_seal(args):
    core.ensure_env()
    ok, info = core.self_seal()
    if isinstance(info, dict):
        con = core.get_db()
        try:
            core.audit_append(con, 'self_seal', core.MANIFEST_PATH,
                              'files=%d missing=%s' % (info.get('files', 0), ','.join(info.get('missing') or [])), 'cli')
        finally:
            con.close()
        out = {'status': ok}
        out.update(info)
    else:
        out = {'status': ok, 'msg': info}
    print(json.dumps(out, ensure_ascii=False))
    return 0 if ok else 1


def cmd_anchor(args):
    core.ensure_env()
    line = core.anchor_line_text()
    out = {'status': bool(line), 'anchor_path': core.ANCHOR_PATH, 'line': line}
    if getattr(args, 'push', False):
        ok, msg = core.anchor_push(force=True)
        out['pushed'] = ok
        out['push_msg'] = msg
    print(json.dumps(out, ensure_ascii=False))
    return 0 if line else 1


def cmd_watchdog(args):
    """看门狗：检查守护进程存活/心跳、密钥、配置签名、审计链、自检清单；可自动拉起进程。"""
    core.ensure_env()
    now = int(time.time())
    issues = []
    restarted = False
    cfg = core.load_config()
    stale = int(cfg.get('heartbeat_stale', 90) or 90)
    ds = core.daemon_status()
    hb = core.heartbeat_read()
    ks = core.key_status()
    con = core.get_db()
    try:
        def _try_restart(action):
            nonlocal restarted
            # 原子节流：多个看门狗（cron 与 systemd timer）并发时只有一个能抢到拉起资格
            con.execute("insert or ignore into meta(k, v) values('watchdog_restart_at', '0')")
            con.commit()
            cur = con.execute(
                "update meta set v=? where k='watchdog_restart_at' and cast(coalesce(v,'0') as integer) <= ?",
                (str(now), now - 120))
            con.commit()
            if cur.rowcount == 0:
                return False, '节流中（120 秒内已尝试过拉起）'
            ok, msg = core.service_ctl(action)
            restarted = restarted or ok
            return ok, msg

        if not ds['running']:
            if core.stop_flag_on():
                issues.append({'code': 'daemon_disabled', 'level': 'low',
                               'msg': '守护进程已手动停止（daemon.disabled 标记），不自动拉起'})
            else:
                msg = '守护进程未运行'
                if args.auto_restart and cfg.get('watchdog_auto_restart', True):
                    ok, rmsg = _try_restart('start')
                    if ok:
                        time.sleep(1.0)
                        ds = core.daemon_status()
                        if ds['running']:
                            msg += '，看门狗已自动拉起（pid=%s）' % ds.get('pid')
                        else:
                            msg += '，看门狗拉起后仍未存活：%s' % (str(rmsg)[:160])
                    else:
                        msg += '，自动拉起未执行或失败：%s' % (str(rmsg)[:160])
                issues.append({'code': 'daemon_down', 'level': 'high', 'msg': msg})
        elif not hb['present']:
            issues.append({'code': 'heartbeat_missing', 'level': 'high', 'msg': '守护进程运行中但缺少心跳文件'})
        elif ks.get('ok') and hb['present'] and hb['valid'] is False:
            issues.append({'code': 'heartbeat_forged', 'level': 'high', 'msg': '心跳文件 HMAC 校验失败（疑似伪造或密钥不一致）'})
        elif hb['age'] is not None and hb['age'] > stale:
            msg = '守护进程心跳超时 %d 秒（阈值 %d 秒）' % (hb['age'], stale)
            if args.auto_restart and cfg.get('watchdog_auto_restart', True):
                ok, rmsg = _try_restart('restart')
                msg += '，已尝试重启' if ok else ('，重启未执行或失败：%s' % str(rmsg)[:160])
            issues.append({'code': 'heartbeat_stale', 'level': 'high', 'msg': msg})

        cs = core.config_sig_state()
        if not cs.get('ok') and cs.get('state') != 'legacy':
            issues.append({'code': 'config', 'level': 'high', 'msg': '配置校验失败：%s' % cs.get('msg', '')})
        # 审计链：O(1) 尾校验 + 滚动逐行重算（避免每分钟全表 HMAC 拖垮大库）
        tok, tmsg = core.audit_tail_ok(con)
        if not tok:
            issues.append({'code': 'audit', 'level': 'high', 'msg': '审计链尾校验失败：%s' % tmsg})
        else:
            rv = core.audit_rolling_verify(
                con=con, window=int(cfg.get('audit_rolling_rows', 50000) or 50000), cfg=cfg)
            if not rv.get('ok'):
                issues.append({'code': 'audit', 'level': 'high',
                               'msg': '审计链滚动校验失败：%s' % rv.get('reason', '')})
        # 审计归档：超过阈值时由看门狗兜底执行（守护进程正常时已由守护进程完成）
        try:
            core.audit_archive(cfg=cfg, con=con)
        except Exception:
            pass
        # 锚点外送
        if str(cfg.get('anchor_sink') or '').strip():
            try:
                pok, pmsg = core.anchor_push(cfg=cfg)
                if not pok:
                    issues.append({'code': 'sink', 'level': 'medium', 'msg': pmsg})
            except Exception:
                pass
        sc = core.self_check()
        if sc.get('state') == 'tampered':
            detail = '插件自检失败：%s %s' % (sc.get('reason', ''),
                                        ','.join((sc.get('changed') or []) + (sc.get('missing') or []))[:300])
            issues.append({'code': 'selfcheck', 'level': 'high', 'msg': detail})
        elif sc.get('state') == 'unsealed':
            issues.append({'code': 'selfcheck', 'level': 'low', 'msg': sc.get('reason', '')})
        if not ks.get('ok'):
            issues.append({'code': 'key', 'level': 'high', 'msg': ks.get('msg', '')})

        alert_map = {
            'daemon_down': (core.PID_PATH, 'daemon_down'),
            'heartbeat_missing': (core.HEARTBEAT_PATH, 'heartbeat_lost'),
            'heartbeat_stale': (core.HEARTBEAT_PATH, 'heartbeat_lost'),
            'heartbeat_forged': (core.HEARTBEAT_PATH, 'heartbeat_forged'),
            'audit': (core.DB_PATH, 'audit_tamper'),
            'selfcheck': (core.MANIFEST_PATH, 'self_tamper'),
            'key': (core.KEY_PATH, 'key_lost'),
        }
        high = [i for i in issues if i['level'] == 'high' and i['code'] != 'config']
        if high:
            g = core.Guard(source='watchdog')
            try:
                for it in high:
                    tgt, act = alert_map.get(it['code'], (core.CONFIG_PATH, 'config_tamper'))
                    g.alert(tgt, act, 'high', it['msg'])
            finally:
                g.close()

        if not issues:
            status = 'ok'
        elif any(i['level'] == 'high' for i in issues):
            status = 'issue'
        else:
            status = 'warn'
        detail = '; '.join(i['msg'] for i in issues)[:1000]
        core.set_meta(con, 'watchdog_ts', str(now))
        core.set_meta(con, 'watchdog_status', status)
        core.set_meta(con, 'watchdog_detail', detail)
    finally:
        con.close()
    out = {'status': status, 'ts': now, 'restarted': restarted, 'issues': issues}
    if not getattr(args, 'quiet', False):
        print(json.dumps(out, ensure_ascii=False))
    return 0 if status != 'issue' else 1


def cmd_daemon(args):
    import tamper_daemon
    return tamper_daemon.main()


def cmd_update(cli_args=None):
    """面板更新指令：透传参数给同目录 update_cli.py（与面板在线中心共用引擎）。"""
    cli = os.path.join(_HERE, 'update_cli.py')
    if not os.path.isfile(cli):
        sys.stderr.write('未找到 update_cli.py，请先执行在线中心集成：\n'
                         '  curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh '
                         '| sudo bash -s -- --online-only\n')
        return 1
    extra = list(cli_args or [])
    if extra and extra[0] in ('--check', '--list-patches', '--rollback', '--privacy'):
        extra[0] = extra[0].lstrip('-')
    if _HERE not in sys.path:
        sys.path.insert(0, _HERE)
    try:
        import update_cli
    except Exception as e:
        sys.stderr.write('加载 update_cli.py 失败：%s\n' % e)
        return 1
    return update_cli.main(extra)


def build_parser():
    p = argparse.ArgumentParser(prog='tg_ctl.py', description='tamper_guard control tool')
    sub = p.add_subparsers(dest='cmd')

    def add(name, fn, **kwargs):
        sp = sub.add_parser(name, **kwargs)
        sp.set_defaults(func=fn)
        return sp

    add('init', cmd_init, help='init data dir, db and default config')
    sp = add('baseline', cmd_baseline, help='build/update baseline')
    sp.add_argument('--rebuild', action='store_true', help='drop baseline and rebuild from scratch')
    sp.add_argument('--quiet', action='store_true', help='accepted for install script compatibility')
    sp.add_argument('--task-id', type=int, default=None)
    sp = add('scan', cmd_scan, help='full integrity scan')
    sp.add_argument('--task-id', type=int, default=None)
    sp = add('webshell', cmd_webshell, help='webshell heuristic scan')
    sp.add_argument('--quarantine', action='store_true', help='quarantine found files')
    sp.add_argument('--task-id', type=int, default=None)
    sp = add('restore', cmd_restore, help='restore file from vault')
    sp.add_argument('path')
    sp.add_argument('--task-id', type=int, default=None)
    sp = add('accept', cmd_accept, help='accept current file as new baseline')
    sp.add_argument('path')
    sp = add('lock', cmd_lock, help='chattr +i a file')
    sp.add_argument('path')
    sp = add('unlock', cmd_unlock, help='chattr -i a file')
    sp.add_argument('path')
    sp = add('dir-add', cmd_dir_add, help='add protected directory')
    sp.add_argument('path')
    sp = add('dir-del', cmd_dir_del, help='remove protected directory')
    sp.add_argument('path')
    sp = add('exclude-add', cmd_exclude_add, help='add exclude pattern')
    sp.add_argument('pattern')
    sp = add('exclude-del', cmd_exclude_del, help='remove exclude pattern')
    sp.add_argument('pattern')
    add('test-notify', cmd_test_notify, help='send test webhook')
    add('status', cmd_status, help='print overview json')
    sp = add('audit', cmd_audit, help='list latest signed audit records')
    sp.add_argument('--limit', type=int, default=50)
    sp = add('verify', cmd_verify, help='verify HMAC audit chain, anchor, config signature')
    sp.add_argument('--quick', action='store_true', help='tail check + one rolling window only')
    add('self-seal', cmd_self_seal, help='seal plugin files hashes for self-check')
    sp = add('anchor', cmd_anchor, help='print latest audit anchor line for offsite storage')
    sp.add_argument('--push', action='store_true', help='push latest anchor to anchor_sink immediately')
    sp = add('archive', cmd_archive, help='archive oldest audit records into signed .jsonl.gz segments')
    sp.add_argument('--force', action='store_true', help='archive even below threshold')
    sp.add_argument('--rows', type=int, default=None, help='override audit_archive_rows threshold')
    sp.add_argument('--batch', type=int, default=None, help='max rows to archive this time')
    sp.add_argument('--quiet', action='store_true', help='no stdout output')
    sp = add('key-move', cmd_key_move, help='move HMAC key file outside data dir')
    sp.add_argument('path')
    add('key-path', cmd_key_path, help='show current HMAC key path / fingerprint')
    sp = add('watchdog', cmd_watchdog, help='watchdog: check daemon heartbeat / audit / selfcheck, optionally restart')
    sp.add_argument('--auto-restart', action='store_true', help='restart daemon when stopped or heartbeat stale')
    sp.add_argument('--quiet', action='store_true', help='no stdout output')
    # ---- v1.3 ----
    sp = add('rules', cmd_rules, help='webshell rule file: status | update <file> | reset | reload')
    sp.add_argument('op', nargs='?', default='status', choices=['status', 'update', 'reset', 'reload'])
    sp.add_argument('--file', default='', help='rule json file for update')
    sp.add_argument('--version', default=None)
    sp.add_argument('--note', default='')
    sp = add('defend', cmd_defend, help='pre-block rules: list | add <pattern> [--kind open|exec|both] | del <id> | toggle <id>')
    sp.add_argument('op', nargs='?', default='list', choices=['list', 'add', 'del', 'toggle'])
    sp.add_argument('pattern', nargs='?', default='')
    sp.add_argument('--kind', default='open')
    sp.add_argument('--note', default='')
    sp.add_argument('--id', type=int, default=0)
    sp = add('learn', cmd_learn, help='whitelist learning: start [--days N] | stop | status | candidates | apply')
    sp.add_argument('op', nargs='?', default='status', choices=['start', 'stop', 'status', 'candidates', 'apply'])
    sp.add_argument('--days', type=int, default=7)
    sp.add_argument('--limit', type=int, default=200)
    sp.add_argument('--ttl-days', dest='ttl_days', type=int, default=0)
    sp.add_argument('--mode', default='window', choices=['window', 'exclude'])
    sp.add_argument('--patterns', nargs='*', default=None)
    sp.add_argument('--all', action='store_true')
    sp.add_argument('--note', default='')
    sp = add('accesslog', cmd_accesslog, help='request-side webshell detection: detect | scan [--apply]')
    sp.add_argument('op', nargs='?', default='detect', choices=['detect', 'scan'])
    sp.add_argument('--paths', default='')
    sp.add_argument('--lines', type=int, default=20000)
    sp.add_argument('--threshold', type=int, default=0)
    sp.add_argument('--apply', action='store_true')
    add('digest', cmd_digest, help='push aggregated alert digest to webhook now')
    add('fan', cmd_fan, help='report fanotify availability and kernel version')
    # ---- v1.4 ----
    sp = add('yara', cmd_yara, help='YARA webshell rules: status | test [--file] | update --file <f> | reset | reload')
    sp.add_argument('op', nargs='?', default='status', choices=['status', 'test', 'update', 'reset', 'reload'])
    sp.add_argument('--file', default='', help='YARA rule file path')
    sp.add_argument('--note', default='')
    add('deps', cmd_deps, help='report optional dependency engines (yara/blake3/xxhash/psutil/orjson)')
    add('sysinfo', cmd_sysinfo, help='report host resources and daemon process usage')
    add('daemon', cmd_daemon, help='run realtime daemon in foreground')
    # ---- v1.6 面板更新指令 ----
    sp = add('update', cmd_update,
             help='panel update command: check | update | list-patches | patch | rollback | privacy')
    sp.add_argument('cli_args', nargs=argparse.REMAINDER, help='arguments forwarded to update_cli.py')
    return p


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == 'update':
        # update 的全部参数原样透传给 update_cli.py，避免与 argparse 选项冲突
        return cmd_update(raw[1:])
    parser = build_parser()
    args = parser.parse_args(raw)
    if not getattr(args, 'cmd', None):
        parser.print_help()
        return 2
    if args.cmd == 'baseline' and getattr(args, 'quiet', False):
        # 安装脚本调用：抑制输出
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = args.func(args)
        if rc != 0:
            sys.stderr.write(buf.getvalue())
        return rc
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
