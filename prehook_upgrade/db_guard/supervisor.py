# -*- coding: utf-8 -*-
"""
数据库防篡改守护调度器（由常驻 tamper_daemon.py 持有并周期 tick）
================================================================
职责：
1. 管理 MySQL / PostgreSQL 透明 SQL 代理实例的生命周期（增删实例、修改端口或开关代理 → 2 秒内热生效，无需重启面板）；
2. 为代理提供 SQL 判定回调（带 2 秒规则缓存，避免每条 SQL 都读盘验签 config.json）；
3. 接收代理回调：被拦截/审计的 SQL 实时写入 db_guard_logs，拦截事件写入原 alerts（source='db_guard'）并推送 Webhook（60 秒节流防轰炸）；
4. 按策略 interval_sec 定时执行基线巡检与自动恢复（每次最多处理有限条数，避免单轮耗时过长）。
"""
import os
import sys
import time
import json
import threading

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

from sql_filter import merge_sql_rules, judge_sql  # noqa: E402
from db_baseline import migrate_db_guard, BaselineEngine  # noqa: E402
from mysql_proxy import MysqlProxyServer  # noqa: E402
from pg_proxy import PgProxyServer  # noqa: E402


def default_db_guard_cfg():
    return {
        'enabled': True,
        'rules': merge_sql_rules({}),
        'auto_restore_enabled': True,
        'max_policies_per_tick': 20,
    }


def merge_db_guard_cfg(raw):
    cfg = default_db_guard_cfg()
    if isinstance(raw, dict):
        cfg['enabled'] = bool(raw.get('enabled', True))
        cfg['rules'] = merge_sql_rules(raw.get('rules'))
        cfg['auto_restore_enabled'] = bool(raw.get('auto_restore_enabled', True))
        try:
            cfg['max_policies_per_tick'] = max(1, min(100, int(raw.get('max_policies_per_tick', 20))))
        except Exception:
            pass
    return cfg


class DbGuardSupervisor(object):
    def __init__(self, core_mod, logger=None, db_factory=None, connector_factory=None):
        self.core = core_mod
        self.logger = logger or (lambda *a, **k: None)
        self.db_factory = db_factory or core_mod.get_db
        self._proxies = {}        # source_id -> {'srv': obj, 'sig': tuple}
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._last_tick = 0.0
        self._migrated = False
        self._rules_cache = (0.0, None)
        self._alert_throttle = {}
        self.engine = BaselineEngine(
            core_mod, self.db_factory,
            connector_factory=connector_factory,
            notify=getattr(core_mod, 'notify_alert', None),
            logger=self.logger,
        )
        self.stats = {'checks': 0, 'restores': 0, 'sql_blocks': 0, 'proxy_restarts': 0}

    def start(self):
        con = self.db_factory()
        try:
            migrate_db_guard(con)
            self._migrated = True
        finally:
            con.close()
        self.tick(force=True)

    def shutdown(self):
        self._stop.set()
        with self._lock:
            for sid in list(self._proxies.keys()):
                try:
                    self._proxies[sid]['srv'].stop()
                except Exception:
                    pass
            self._proxies.clear()

    def _get_global_cfg(self):
        try:
            return merge_db_guard_cfg(self.core.load_config().get('db_guard_cfg'))
        except Exception:
            return default_db_guard_cfg()

    def _get_rules_for_source(self, source_row):
        now = time.time()
        if self._rules_cache[1] is None or now - self._rules_cache[0] > 2.0:
            cfg = self._get_global_cfg()
            self._rules_cache = (now, cfg['rules'])
        base_rules = self._rules_cache[1]
        raw_custom = source_row.get('custom_rules_json') or ''
        if raw_custom and raw_custom.strip():
            try:
                over = json.loads(raw_custom)
                if isinstance(over, dict):
                    merged = dict(base_rules)
                    merged.update(over)
                    return merge_sql_rules(merged)
            except Exception:
                pass
        return base_rules

    def _proxy_judge_cb(self, source_row):
        def cb(sql, ctx):
            rules = self._get_rules_for_source(source_row)
            if not self._get_global_cfg()['enabled']:
                return {'verdict': 'allow'}
            v = judge_sql(sql, rules, ctx, engine=ctx.get('engine', source_row['engine']))
            # PREPARE 语句通过白名单放行时也记录映射由代理内部处理
            return v
        return cb

    def _proxy_event_cb(self, source_id, db_label, engine_name):
        def cb(evt):
            sql_text = evt.get('sql', '')
            rkey = evt.get('rule_key', '')
            reason = evt.get('reason', '')
            db_user = evt.get('db_user', '')
            cip = evt.get('client_ip', '')
            vtype = evt.get('type', 'sql_block')
            verdict = 'blocked' if evt.get('verdict') == 'block' else 'audit'
            now = int(time.time())
            con = None
            try:
                con = self.db_factory()
                migrate_db_guard(con) if not self._migrated else None
                self.engine._log(
                    con, source_id, 0, engine_name,
                    'sql_block' if verdict == 'blocked' else 'sql_audit',
                    db_name=db_label, table_name='', action='SQL防火墙拦截' if verdict == 'blocked' else 'SQL审计记录',
                    detail=reason, sql_text=sql_text, client_ip=cip, verdict=verdict,
                )
                if verdict == 'blocked':
                    self.stats['sql_blocks'] += 1
                    try:
                        con.execute(
                            "INSERT INTO alerts (ts, path, action, level, detail, source, handled, handled_at) "
                            "VALUES (?,?,?,?,?,?,0,0)",
                            (now, 'db://%s/%s' % (engine_name, db_label), '数据库SQL拦截', 'high',
                             '%s | 账号:%s | SQL:%s' % (reason[:200], db_user, sql_text[:200])[:450], 'db_guard'),
                        )
                    except Exception:
                        pass
                con.commit()
            except Exception:
                pass
            finally:
                if con is not None:
                    try:
                        con.close()
                    except Exception:
                        pass

            # Webhook 推送（同一来源 + 账号 + 规则 60 秒内最多推一次）
            if verdict == 'blocked':
                tkey = (source_id, db_user, rkey)
                last_t = self._alert_throttle.get(tkey, 0)
                if now - last_t >= 60:
                    self._alert_throttle[tkey] = now
                    try:
                        self.core.notify_alert(
                            self.core.load_config(),
                            'db://%s/%s' % (engine_name, db_label),
                            '数据库 SQL 防火墙拦截',
                            '已阻断高危 SQL（原因: %s）。数据库账号: %s，来源: %s。SQL 片段: %s' % (
                                reason[:120], db_user, cip, sql_text[:200]),
                            'high',
                        )
                    except Exception:
                        pass
        return cb

    def _sync_proxies(self, con):
        rows = con.execute('SELECT * FROM db_guard_sources ORDER BY id').fetchall()
        desired = {}
        for r in rows:
            d = dict(r) if not isinstance(r, dict) else r
            if d.get('proxy_enabled') and d.get('proxy_port'):
                desired[d['id']] = d

        now_ts = int(time.time())
        with self._lock:
            # 停止已关闭或配置变化的代理
            for sid in list(self._proxies.keys()):
                item = self._proxies[sid]
                sig = item['sig']
                should_stop = sid not in desired or (not item['srv'].is_running()) or item['dead']
                if not should_stop:
                    cur_sig = self._proxy_sig(desired[sid])
                    if cur_sig != sig:
                        should_stop = True
                if should_stop:
                    try:
                        item['srv'].stop()
                    except Exception:
                        pass
                    self._proxies.pop(sid, None)
                    self.stats['proxy_restarts'] += 1

            # 启动未运行的代理
            for sid, d in desired.items():
                if sid in self._proxies and self._proxies[sid]['srv'].is_running():
                    continue
                listen_host = d.get('proxy_listen_host') or '127.0.0.1'
                # 安全约束：仅允许本机回环监听，防止代理端口暴露公网被滥用
                if listen_host not in ('127.0.0.1', 'localhost', '::1'):
                    con.execute("UPDATE db_guard_sources SET last_status=?, last_check_at=? WHERE id=?",
                                ('代理监听地址被安全策略强制限制为 127.0.0.1（拒绝暴露公网）', now_ts, sid))
                    con.commit()
                    listen_host = '127.0.0.1'
                srv_cls = MysqlProxyServer if d['engine'] == 'mysql' else PgProxyServer
                db_label = d.get('dbname') or ('%s:%s' % (d['host'], d['port']))
                try:
                    srv = srv_cls(
                        listen_host, int(d['proxy_port']), d.get('host', '127.0.0.1'), int(d['port']),
                        self._proxy_judge_cb(d), self._proxy_event_cb(sid, db_label, d['engine']),
                        name='tg-db-proxy-%d' % sid,
                    )
                    srv.start()
                    with self._lock:
                        self._proxies[sid] = {'srv': srv, 'sig': self._proxy_sig(d), 'dead': False}
                    con.execute("UPDATE db_guard_sources SET last_status=?, last_check_at=? WHERE id=?",
                                ('SQL代理运行中 127.0.0.1:%d' % int(d['proxy_port']), now_ts, sid))
                    con.commit()
                except Exception as e:
                    err = 'SQL 代理启动失败（端口 %s 可能被占用）: %s' % (d.get('proxy_port'), str(e)[:120])
                    con.execute("UPDATE db_guard_sources SET last_status=?, last_check_at=? WHERE id=?",
                                (err, now_ts, sid))
                    con.commit()
                    try:
                        self.core.notify_alert(self.core.load_config(), 'db://proxy', '数据库 SQL 代理启动异常', err, 'high')
                    except Exception:
                        pass

    def _proxy_sig(self, d):
        return (d.get('engine'), d.get('host'), int(d.get('port') or 0),
                d.get('proxy_listen_host'), int(d.get('proxy_port') or 0),
                d.get('custom_rules_json') or '')

    def tick(self, force=False):
        if self._stop.is_set():
            return
        now = time.time()
        if not force and now - self._last_tick < 2.0:
            return
        self._last_tick = now
        con = None
        try:
            con = self.db_factory()
            if not self._migrated:
                migrate_db_guard(con)
                self._migrated = True
            self._sync_proxies(con)
            cfg = self._get_global_cfg()
            if not cfg['enabled']:
                return
            # 定时巡检（只跑到期的，按最久未检查优先）
            rows = con.execute(
                'SELECT * FROM db_guard_policies WHERE enabled=1 ORDER BY last_check_at ASC LIMIT ?',
                (cfg['max_policies_per_tick'],),
            ).fetchall()
            for r in rows:
                d = dict(r) if not isinstance(r, dict) else r
                if now - float(d.get('last_check_at') or 0) < float(d.get('interval_sec') or 60):
                    continue
                self.stats['checks'] += 1
                try:
                    res = self.engine.check_policy(con, d, do_restore=cfg['auto_restore_enabled'])
                    if res.get('restored'):
                        self.stats['restores'] += 1
                except Exception as e:
                    now_ts = int(time.time())
                    err_msg = '巡检异常: %s: %s' % (type(e).__name__, str(e)[:200])
                    try:
                        self.engine._log(con, d['source_id'], d['id'], d.get('engine') or '', 'baseline_diff',
                                         d.get('db_name', ''), d.get('table_name', ''), '巡检失败', err_msg, verdict='alerted')
                        con.execute('UPDATE db_guard_policies SET last_check_at=?, last_status=?, last_diff=? WHERE id=?',
                                    (now_ts, '巡检失败', err_msg[:300], d['id']))
                        con.commit()
                    except Exception:
                        pass
        except Exception as e:
            if self.logger:
                try:
                    self.logger('db_guard supervisor tick error: %s' % e)
                except Exception:
                    pass
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
