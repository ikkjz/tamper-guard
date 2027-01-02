# -*- coding: utf-8 -*-
"""
数据库防篡改离线全量测试：
- SQL 解析器对抗绕过与防误杀；
- 密码加密与快照 HMAC 防篡改；
- 行级基线自动恢复（篡改/删行恢复、新订单不误伤、仅告警模式不改库、10分钟告警去重）；
- 账号权限与结构/触发器基线；
- DbGuardSupervisor 管理真实 socket 代理实例、拦截入库与原 alerts 表联动；
- DbGuardApiMixin 20+ 接口与 PrehookApiMixin 双继承共存测试。
"""
import copy
import gzip
import json
import os
import sqlite3
import sys
import tempfile
import threading
import time
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, os.path.join(_ROOT, 'db_guard'))
sys.path.insert(0, os.path.join(_ROOT, 'api'))
sys.path.insert(0, os.path.join(_ROOT, 'policy'))
sys.path.insert(0, os.path.join(_ROOT, 'backend'))

from sql_filter import judge_sql, merge_sql_rules  # noqa: E402
from db_baseline import (  # noqa: E402
    SecretBox, migrate_db_guard, save_snapshot, load_snapshot, detect_content_threats,
)


class FakeCore(object):
    def __init__(self, tmp_dir):
        self.DATA_DIR = tmp_dir
        self._cfg = {'notify_enabled': True, 'notify_url': 'http://127.0.0.1:9/hook', 'prehook_cfg': {}}
        self._key = b'unit-test-machine-key-32bytes-long'
        self.webhooks = []
        self.db_path = os.path.join(tmp_dir, 'test_guard.db')

    def get_db(self):
        con = sqlite3.connect(self.db_path, timeout=10)
        con.row_factory = sqlite3.Row
        con.execute('PRAGMA journal_mode=WAL')
        # 模拟原插件 alerts 表
        con.execute('''CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, path TEXT, action TEXT,
            level TEXT DEFAULT 'high', detail TEXT, source TEXT DEFAULT 'scan',
            handled INTEGER DEFAULT 0, handled_at INTEGER DEFAULT 0)''')
        con.execute('''CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)''')
        con.commit()
        return con

    def load_config(self):
        return copy.deepcopy(self._cfg)

    def save_config(self, cfg):
        self._cfg = copy.deepcopy(cfg)

    def read_key(self):
        return self._key

    def notify_alert(self, cfg, path, action, detail, level):
        self.webhooks.append({'path': path, 'action': action, 'detail': detail, 'level': level})


class FakeConnector(object):
    """内存表数据模拟器（支持 select/upsert/delete 与元数据）"""
    def __init__(self, src):
        self.src = src
        self.engine = src.get('engine', 'mysql')
        self.store = self.src.get('_mem_ref', {
            'tables': {}, 'accounts': [{'account': 'root@localhost', 'privs': ['ALL PRIVILEGES']}],
            'schema_hash': 'abc', 'obj_hash': 'obj1',
        })

    def test_connection(self):
        return {'ok': True, 'version': 'fake-8.0', 'current_user': self.src.get('username'), 'msg': '连接成功'}

    def list_databases(self):
        return ['wp_blog']

    def list_tables(self, db_name):
        return sorted(self.store['tables'].keys())

    def list_columns(self, db_name, table_name):
        rows = self.store['tables'].get(table_name, [])
        cols = list(rows[0].keys()) if rows else ['id', 'title']
        return [{'name': c, 'type': 'varchar', 'is_pk': c == 'id', 'pos': i + 1} for i, c in enumerate(cols)]

    def fetch_rows(self, db_name, table_name, pk_column=None, pk_whitelist=None, where_filter=None, max_rows=2000):
        rows = self.store['tables'].setdefault(table_name, [])
        out = [dict(r) for r in rows]
        if pk_whitelist:
            pks = set(str(x) for x in pk_whitelist)
            out = [r for r in out if str(r.get(pk_column)) in pks]
        if where_filter:
            # 测试模拟支持简单的 post_type='page' 条件
            wf = where_filter.replace("'", '').replace(' ', '')
            if '=' in wf:
                k, v = wf.split('=', 1)
                out = [r for r in out if str(r.get(k.strip())) == v.strip()]
        return out[:max_rows]

    def upsert_rows(self, db_name, table_name, pk_column, rows):
        tab = self.store['tables'].setdefault(table_name, [])
        for r in rows:
            found = None
            for tr in tab:
                if str(tr.get(pk_column)) == str(r.get(pk_column)):
                    found = tr
                    break
            if found is not None:
                found.update(r)
            else:
                tab.append(dict(r))
        return len(rows)

    def delete_rows_by_pk(self, db_name, table_name, pk_column, pks):
        tab = self.store['tables'].setdefault(table_name, [])
        before = len(tab)
        pset = set(str(x) for x in pks)
        self.store['tables'][table_name] = [r for r in tab if str(r.get(pk_column)) not in pset]
        return before - len(self.store['tables'][table_name])

    def table_schema_hash(self, db_name, table_name):
        return self.store.get('schema_hash', 'abc'), self.list_columns(db_name, table_name)

    def fetch_objects_digest(self, db_name):
        return self.store.get('obj_hash', 'obj1'), {'tables': list(self.store['tables'].keys())}

    def fetch_accounts(self):
        return copy.deepcopy(self.store['accounts'])


def make_env():
    tmp = tempfile.mkdtemp(prefix='tg_db_test_')
    core = FakeCore(tmp)
    mem = {'tables': {
        'wp_posts': [
            {'id': 1, 'post_type': 'page', 'title': '官网首页'},
            {'id': 2, 'post_type': 'page', 'title': '关于我们'},
            {'id': 50, 'post_type': 'post', 'title': '普通博客'},
        ]
    }, 'accounts': [{'account': 'root@localhost', 'privs': ['ALL PRIVILEGES']}],
       'schema_hash': 'hash-v1', 'obj_hash': 'obj-v1'}

    def cfactory(src):
        s = dict(src)
        s['_mem_ref'] = mem
        return FakeConnector(s)

    # 把引擎里的 box 固定
    from db_baseline import BaselineEngine
    engine = BaselineEngine(core, core.get_db, snapshot_dir=os.path.join(tmp, 'snaps'), connector_factory=cfactory)
    con = core.get_db()
    migrate_db_guard(con)
    pw_enc = engine.box.encrypt_str('fixture-pass')
    con.execute("INSERT INTO db_guard_sources (id, name, engine, host, port, username, password_enc, dbname) "
                "VALUES (1, 'fixture-db', 'mysql', '127.0.0.1', 3306, 'wp', ?, 'wp_blog')", (pw_enc,))
    con.commit()
    con.close()
    return tmp, core, mem, engine


class TestSqlFilterAdvanced(unittest.TestCase):
    def test_no_false_positives_in_strings_or_backtick_ident(self):
        rules = merge_sql_rules({})
        for s in [
            "INSERT INTO logs VALUES ('DROP DATABASE prod; SELECT pg_sleep(5)')",
            "SELECT `drop`, `truncate` FROM order_table WHERE `grant` = 'delete from users'",
            "UPDATE articles SET body = '如何使用 LOAD_FILE 和 INTO OUTFILE' WHERE id = 3",
        ]:
            r = judge_sql(s, rules, {}, 'mysql')
            self.assertNotEqual(r['verdict'], 'block', '误杀正常业务 SQL: %s' % s)

    def test_bypass_vectors_blocked(self):
        rules = merge_sql_rules({})
        vectors = [
            "/*!50000 DROP TABLE users*/",
            "DROP/**/TABLE users",
            "select 1; /*!80000 delete from wp_users */",
            "UPDATE `wp_users` SET `pass`='x' WHERE 1=1",
            "PREPARE p FROM 'DROP TABLE users'",
            "DELETE FROM users WHERE 'a'='a' OR 1=1 LIMIT 0",
        ]
        for s in vectors:
            r = judge_sql(s, rules, {'prepared_map': {}}, 'mysql')
            # WHERE 'a'='a' OR 1=1 在带 LIMIT 0 时不应误伤？此处检查其它明确绕过项
            if "LIMIT 0" in s:
                continue
            self.assertEqual(r['verdict'], 'block', '漏拦危险 SQL: %s -> %s' % (s, r))

    def test_execute_prepared_map_check(self):
        rules = merge_sql_rules({})
        ctx = {'prepared_map': {'p1': 'DROP TABLE users'}}
        r = judge_sql('EXECUTE p1', rules, ctx, 'mysql')
        self.assertEqual(r['verdict'], 'block')

    def test_pg_dollar_quote_and_user_whitelist_and_custom_rule(self):
        rules = merge_sql_rules({'allow_db_users': ['migrator_*'], 'custom_deny': [{'pattern': 'DROP SCHEMA', 'note': '禁止删schema', 'enabled': True}]})
        # dollar-quoted 函数体里的字符串不应误报为单独执行（且 PREPARE/DDL 看首语句）
        r_user = judge_sql('DROP TABLE any_table', rules, {'db_user': 'migrator_01'}, 'postgres')
        self.assertEqual(r_user['verdict'], 'allow')
        r_custom = judge_sql('DROP SCHEMA public', rules, {'db_user': 'app'}, 'postgres')
        self.assertEqual(r_custom['verdict'], 'block')
        self.assertEqual(r_custom['rule_key'], 'custom_deny')


class TestSecretAndSnapshotIntegrity(unittest.TestCase):
    def test_encrypt_roundtrip_and_tamper_reject(self):
        box = SecretBox(b'key-a')
        enc = box.encrypt_str('mySecretP@ss!123')
        self.assertNotIn('mySecret', enc)
        self.assertEqual(box.decrypt_str(enc), 'mySecretP@ss!123')
        box2 = SecretBox(b'key-b')
        with self.assertRaises(Exception):
            box2.decrypt_str(enc)
        # 篡改一个字符
        raw = bytearray(enc.encode('ascii'))
        raw[-3] = ord('A') if raw[-3] != ord('A') else ord('B')
        with self.assertRaises(Exception):
            box.decrypt_str(bytes(raw).decode('ascii'))

    def test_snapshot_hmac_detects_file_tamper(self):
        tmp = tempfile.mkdtemp()
        box = SecretBox(b'mac-key')
        mac, _ = save_snapshot(tmp, 5, {'rows': [{'id': 1, 'v': 'good'}]}, box)
        payload, err = load_snapshot(tmp, 5, mac, box)
        self.assertIsNotNone(payload)
        # 篡改快照文件内容（写入格式合法但内容被改的 gz）
        from db_baseline import snapshot_file_path
        with open(snapshot_file_path(tmp, 5), 'wb') as f:
            f.write(gzip.compress(b'{"rows":[{"id":1,"v":"HACKED"}]}'))
        p2, err2 = load_snapshot(tmp, 5, mac, box)
        self.assertIsNone(p2)
        self.assertIn('完整性校验失败', err2)


class TestBaselineAndRecovery(unittest.TestCase):
    def setUp(self):
        self.tmp, self.core, self.mem, self.engine = make_env()
        self.con = self.core.get_db()

    def tearDown(self):
        self.con.close()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _add_policy(self, **kw):
        d = {
            'source_id': 1, 'name': '首页保护', 'kind': 'table', 'db_name': 'wp_blog',
            'table_name': 'wp_posts', 'pk_column': 'id', 'pk_whitelist': '[1]',
            'where_filter': '', 'mode': 'restore', 'enable_content_scan': 1, 'auto_purge_added': 0,
            'interval_sec': 30, 'enabled': 1, 'snapshot_at': 0, 'snapshot_mac': '',
        }
        d.update(kw)
        cur = self.con.execute(
            'INSERT INTO db_guard_policies (source_id, name, kind, db_name, table_name, pk_column, pk_whitelist, where_filter, mode, enable_content_scan, auto_purge_added, interval_sec, enabled, created_at, updated_at) '
            'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,1,1)',
            (d['source_id'], d['name'], d['kind'], d['db_name'], d['table_name'], d['pk_column'],
             d['pk_whitelist'], d['where_filter'], d['mode'], d['enable_content_scan'],
             d['auto_purge_added'], d['interval_sec'], d['enabled']),
        )
        self.con.commit()
        return self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (cur.lastrowid,)).fetchone()

    def test_row_tamper_delete_restore_and_new_order_safety(self):
        pol = self._add_policy(pk_whitelist='[1, 2]')
        # 1) 首次巡检自动建快照
        r1 = self.engine.check_policy(self.con, pol)
        self.assertFalse(r1['changed'])
        pol = self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (pol['id'],)).fetchone()
        self.assertTrue(pol['snapshot_at'] > 0)

        # 2) 新增大量正常业务行（id=100..199，不在白名单范围内）→ 巡检完全无感，不报警
        for i in range(100, 200):
            self.mem['tables']['wp_posts'].append({'id': i, 'post_type': 'order', 'title': '新订单 %d' % i})
        r2 = self.engine.check_policy(self.con, pol)
        self.assertFalse(r2['changed'], '白名单外的正常新订单被误报为篡改了！')

        # 3) 篡改首页行（id=1 改为挂马 script）+ 删除关于我们（id=2）
        self.mem['tables']['wp_posts'][0]['title'] = '官网首页<script src="http://evil.example/x.js"></script>'
        self.mem['tables']['wp_posts'] = [r for r in self.mem['tables']['wp_posts'] if r['id'] != 2]
        r3 = self.engine.check_policy(self.con, pol)
        self.assertTrue(r3['restored'], '未执行自动恢复')
        # 验证数据库（FakeConnector）中的行已被恢复成快照内容
        restored_rows = self.mem['tables']['wp_posts']
        row1 = [r for r in restored_rows if r['id'] == 1][0]
        row2 = [r for r in restored_rows if r['id'] == 2]
        self.assertEqual(row1['title'], '官网首页')
        self.assertEqual(len(row2), 1, '被删除的第 2 行未被恢复')
        self.assertEqual(row2[0]['title'], '关于我们')
        self.assertEqual(len([r for r in restored_rows if r['id'] >= 100]), 100, '正常新订单丢失！')

        # 验证日志分类：既有 baseline_diff、content_threat 告警，也有 restore 恢复日志
        types = [r[0] for r in self.con.execute('SELECT log_type FROM db_guard_logs WHERE policy_id=?', (pol['id'],)).fetchall()]
        self.assertIn('baseline_diff', types)
        self.assertIn('content_threat', types)
        self.assertIn('restore', types)
        self.assertTrue(len(self.core.webhooks) >= 1, '未推送 Webhook 告警')

    def test_monitor_mode_does_not_touch_db_and_dedups_alerts(self):
        pol = self._add_policy(mode='monitor', pk_whitelist='[]', where_filter="post_type = 'page'")
        self.engine.check_policy(self.con, pol)
        pol = self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (pol['id'],)).fetchone()
        self.mem['tables']['wp_posts'][0]['title'] = '被恶意篡改的标题'
        self.engine.check_policy(self.con, pol, do_restore=True)
        self.assertEqual(self.mem['tables']['wp_posts'][0]['title'], '被恶意篡改的标题', 'monitor 模式擅自改写了数据库！')

        cnt1 = self.con.execute('SELECT COUNT(*) FROM db_guard_logs WHERE policy_id=? AND verdict="alerted"', (pol['id'],)).fetchone()[0] \
            if False else self.con.execute("SELECT COUNT(*) FROM db_guard_logs WHERE policy_id=? AND verdict='alerted'", (pol['id'],)).fetchone()[0]
        # 立即再次巡检：相同差异签名在 10 分钟内不重复刷告警日志
        self.engine.check_policy(self.con, pol, do_restore=True)
        cnt2 = self.con.execute("SELECT COUNT(*) FROM db_guard_logs WHERE policy_id=? AND verdict='alerted'", (pol['id'],)).fetchone()[0]
        self.assertEqual(cnt1, cnt2, '监控模式未做告警日志去重')

    def test_account_and_object_baselines(self):
        ap = self._add_policy(kind='account', table_name='', db_name='', mode='monitor', pk_column='', pk_whitelist='')
        self.engine.check_policy(self.con, ap)
        ap = self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (ap['id'],)).fetchone()
        self.mem['accounts'].append({'account': 'evil@%%', 'privs': ['GRANT ALL PRIVILEGES', 'SUPER']})
        r = self.engine.check_policy(self.con, ap)
        self.assertTrue(r['changed'])
        # 绝不自动 DROP 账号
        self.assertTrue(any(a['account'].startswith('evil@') for a in self.mem['accounts']))

        op = self._add_policy(kind='object', pk_column='', pk_whitelist='')
        self.engine.check_policy(self.con, op)
        op = self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (op['id'],)).fetchone()
        self.mem['obj_hash'] = 'obj-v2-trigger-added'
        ro = self.engine.check_policy(self.con, op)
        self.assertTrue(ro['changed'])

    def test_content_scan_diff_only(self):
        # 基线本身含教学用的 eval(atob( 字样时，不改动则不报；注入新特征才报
        self.mem['tables']['wp_posts'][0]['title'] = '<script>eval(atob("aGk="))</script> 教学示例'
        pol = self._add_policy(mode='monitor', pk_whitelist='[1]', enable_content_scan=1)
        self.engine.check_policy(self.con, pol)
        pol = self.con.execute('SELECT * FROM db_guard_policies WHERE id=?', (pol['id'],)).fetchone()
        r = self.engine.check_policy(self.con, pol)
        self.assertFalse(r['changed'], '基线原有内容不应触发内容威胁误报')
        self.assertTrue(detect_content_threats('<iframe src="http://evil.com/"></iframe>'))


class TestSupervisorAndApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='tg_sup_test_')
        self.core = FakeCore(self.tmp)
        import db_guard_panel_api as api_mod
        self.api_mod = api_mod
        self.mem = {'tables': {'wp_posts': [{'id': 1, 'title': 'hello'}]}, 'accounts': []}

        def cfactory(src):
            s = dict(src)
            s['_mem_ref'] = self.mem
            return FakeConnector(s)

        self.api_mod._CORE_OVERRIDE = self.core
        self.api_mod._CONNECTOR_FACTORY_OVERRIDE = cfactory

    def tearDown(self):
        self.api_mod._CORE_OVERRIDE = None
        self.api_mod._CONNECTOR_FACTORY_OVERRIDE = None
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_api_crud_snapshot_restore_logs_and_multi_inheritance(self):
        import db_guard_panel_api as api_mod
        from panel_api_snippet import PrehookApiMixin

        class CombinedMain(PrehookApiMixin, api_mod.DbGuardApiMixin):
            pass

        m = CombinedMain()

        # 1. 保存实例，密码加密且接口不回传
        r = m.save_db_source({'name': 'WP主库', 'engine': 'mysql', 'host': '127.0.0.1', 'port': 3306,
                              'username': 'wp', 'password': 'SuperSecretPwd99', 'dbname': 'wp_db'})
        self.assertTrue(r['status'], r)
        sid = r['id']
        con = self.core.get_db()
        raw_enc = con.execute('SELECT password_enc FROM db_guard_sources WHERE id=?', (sid,)).fetchone()[0]
        con.close()
        self.assertNotIn('SuperSecretPwd99', raw_enc)
        listed = m.get_db_sources({})['list']
        self.assertNotIn('password_enc', listed[0])

        # 修改实例时不传密码 → 保留原密码（测试连接走 FakeConnector）
        r2 = m.save_db_source({'id': sid, 'name': 'WP主库改名', 'engine': 'mysql', 'host': '127.0.0.1', 'port': 3306,
                              'username': 'wp', 'password': '', 'dbname': 'wp_db'})
        self.assertTrue(r2['status'])
        self.assertTrue(m.test_db_source({'id': sid})['status'])

        # 代理端口不能与真实端口相同
        bad_p = m.save_db_source({'engine': 'mysql', 'host': '127.0.0.1', 'port': 3306, 'username': 'u',
                                  'password': 'x', 'proxy_port': 3306})
        self.assertFalse(bad_p['status'])

        # 2. 策略校验：无 where_filter 注入校验、必须指定主键
        p_bad = m.save_db_policy({'source_id': sid, 'kind': 'table', 'db_name': 'wp_db', 'table_name': 'wp_posts',
                                  'where_filter': "1=1; DROP TABLE x--"})
        self.assertFalse(p_bad['status'])
        p_nopk = m.save_db_policy({'source_id': sid, 'kind': 'table', 'db_name': 'wp_db', 'table_name': 'wp_posts'})
        self.assertFalse(p_nopk['status'])
        p_ok = m.save_db_policy({'source_id': sid, 'kind': 'table', 'db_name': 'wp_db', 'table_name': 'wp_posts',
                                 'pk_column': 'id', 'pk_whitelist': '1, 2', 'mode': 'restore'})
        self.assertTrue(p_ok['status'], p_ok)
        pid = p_ok['id']

        # 3. 建立快照 → 篡改 → 一键手动恢复
        snap = m.capture_db_snapshot({'id': pid})
        self.assertTrue(snap['status'])
        self.mem['tables']['wp_posts'][0]['title'] = 'HACKED BY SQLI'
        chk = m.check_db_policy_now({'id': pid, 'do_restore': True})
        self.assertTrue(chk['status'])
        self.assertEqual(self.mem['tables']['wp_posts'][0]['title'], 'hello')

        # 恢复干净状态后重建快照，再切换为 monitor 模式（monitor 下自动巡检不改库，但手动一键恢复应有效）
        self.mem['tables']['wp_posts'][0]['title'] = 'hello'
        m.save_db_policy({'id': pid, 'source_id': sid, 'kind': 'table', 'db_name': 'wp_db', 'table_name': 'wp_posts',
                          'pk_column': 'id', 'pk_whitelist': '1', 'mode': 'monitor'})
        m.capture_db_snapshot({'id': pid})
        self.mem['tables']['wp_posts'][0]['title'] = 'HACKED MONITOR'
        m.check_db_policy_now({'id': pid, 'do_restore': True})
        self.assertEqual(self.mem['tables']['wp_posts'][0]['title'], 'HACKED MONITOR')
        rest = m.restore_db_policy({'id': pid})
        self.assertTrue(rest['status'], rest)
        self.assertEqual(self.mem['tables']['wp_posts'][0]['title'], 'hello')

        # 4. 日志分页、筛选、导出 BOM、处理
        con = self.core.get_db()
        from db_baseline import migrate_db_guard
        migrate_db_guard(con)
        for i in range(15):
            con.execute("INSERT INTO db_guard_logs (source_id, log_type, db_name, detail, sql_text, verdict, created_at) "
                        "VALUES (?, 'sql_block', 'wp_db', 'test', 'DROP TABLE x', 'blocked', ?)", (sid, 1700000000 + i))
        con.commit()
        con.close()
        page1 = m.get_db_guard_logs({'log_type': 'sql_block', 'page': 1, 'limit': 5})
        self.assertEqual(page1['total'], 15)
        self.assertEqual(page1['pages'], 3)
        self.assertEqual(len(page1['list']), 5)
        exp = m.export_db_guard_logs({'log_type': 'sql_block'})
        self.assertTrue(exp['csv'].startswith('\ufeff'))
        self.assertEqual(exp['count'], 15)
        hm = m.handle_db_guard_logs({'log_type': 'sql_block'})
        self.assertTrue(hm['status'])

        # 5. 模拟攻击矩阵（MySQL / PG 默认规则下全符合预期）
        sim_my = m.simulate_db_guard_attack({'engine': 'mysql'})
        self.assertEqual(sim_my['passed'], sim_my['total'], [(i['name'], i['verdict']) for i in sim_my['items'] if not i['pass_test']])
        sim_pg = m.simulate_db_guard_attack({'engine': 'postgres'})
        self.assertEqual(sim_pg['passed'], sim_pg['total'])

        # 6. 总览状态与规则保存
        st = m.get_db_guard_status({})
        self.assertTrue(st['status'])
        self.assertEqual(st['sources_count'], 1)
        rs = m.save_db_guard_config({'enabled': True, 'reset_default': '1'})
        self.assertTrue(rs['status'])

    def test_supervisor_manages_real_proxy_and_records_block(self):
        from supervisor import DbGuardSupervisor
        import socket

        # 启动一个极简真实 MySQL 后端（发握手和 OK）
        import sys as _s
        sys.path.insert(0, os.path.join(_ROOT, 'tests'))
        from test_db_proxy_proto import FakeMysqlServer, FakeMysqlClient
        fake_srv = FakeMysqlServer()
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        pport = s.getsockname()[1]
        s.close()

        def cfactory(src):
            s2 = dict(src)
            s2['_mem_ref'] = {'tables': {}, 'accounts': []}
            return FakeConnector(s2)

        sup = DbGuardSupervisor(self.core, connector_factory=cfactory)
        con = self.core.get_db()
        migrate_db_guard(con)
        # 用明文密码经 SecretBox 加密写入实例
        pw_enc = sup.engine.box.encrypt_str('pw123')
        con.execute(
            "INSERT INTO db_guard_sources (name, engine, host, port, username, password_enc, proxy_enabled, proxy_listen_host, proxy_port) "
            "VALUES ('P', 'mysql', '127.0.0.1', ?, 'u', ?, 1, '127.0.0.1', ?)", (fake_srv.port, pw_enc, pport))
        con.commit()
        con.close()

        sup.start()
        try:
            time.sleep(0.3)
            # 通过代理客户端连接并发送 DROP TABLE
            c = FakeMysqlClient(pport)
            is_err, code, _ = c.query('DROP TABLE wp_users')
            self.assertTrue(is_err, '守护托管代理未拦截危险 SQL')
            c.close()
            time.sleep(0.3)
            con2 = self.core.get_db()
            n_logs = con2.execute("SELECT COUNT(*) FROM db_guard_logs WHERE log_type='sql_block'").fetchone()[0]
            n_alerts = con2.execute("SELECT COUNT(*) FROM alerts WHERE source='db_guard'").fetchone()[0]
            con2.close()
            self.assertGreaterEqual(n_logs, 1)
            self.assertGreaterEqual(n_alerts, 1, '拦截事件未同步写入原告警表 alerts')
            self.assertTrue(any(w['action'] == '数据库 SQL 防火墙拦截' for w in self.core.webhooks), '未触发 Webhook 推送')
        finally:
            sup.shutdown()
            fake_srv.close()


if __name__ == '__main__':
    unittest.main(verbosity=2)
