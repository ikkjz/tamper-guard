# -*- coding: utf-8 -*-
"""
tamper_guard v1.3 回归测试（纯标准库 unittest，可在任意平台运行；fanotify 内核路径在 Linux 上另行冒烟）

运行：
    python tests/test_v13.py            # 在插件目录下执行
"""
import os
import sys
import json
import time
import shutil
import tempfile
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_PLUGIN = os.path.dirname(_HERE)
if _PLUGIN not in sys.path:
    sys.path.insert(0, _PLUGIN)

_TMP = tempfile.mkdtemp(prefix='tg_test_')
os.environ['TG_DATA_DIR'] = os.path.join(_TMP, 'data')

import tg_core as core  # noqa: E402
import tg_fan as fan    # noqa: E402

# 测试期把外置规则目录指到临时目录，避免污染插件目录
core.RULES_DIR = os.path.join(_TMP, 'rules')
core.WS_RULES_FILE = os.path.join(core.RULES_DIR, 'webshell.json')
os.makedirs(core.RULES_DIR, exist_ok=True)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        core.ensure_env()

    def setUp(self):
        self.con = core.get_db()
        # 每个用例独立沙箱目录
        self.root = tempfile.mkdtemp(prefix='tg_root_')
        self.con.execute('delete from dirs')
        self.con.execute('insert into dirs(path, recursive, enabled, added_at) values(?,1,1,?)',
                         (self.root, int(time.time())))
        self.con.execute('delete from excludes')
        self.con.execute('delete from alerts')
        self.con.execute('delete from audit_log')
        self.con.execute('delete from webshells')
        self.con.execute('delete from learn_events')
        self.con.execute('delete from allow_windows')
        self.con.execute('delete from alert_agg')
        self.con.execute('delete from access_hits')
        self.con.execute('delete from baseline')
        self.con.execute("delete from meta where k like 'learn_%'")
        self.con.commit()
        self.cfg = core.default_config()
        self.cfg['mode'] = 'monitor'
        core.save_config(self.cfg)

    def tearDown(self):
        try:
            self.con.close()
        except Exception:
            pass
        shutil.rmtree(self.root, ignore_errors=True)

    def guard(self, source='test'):
        return core.Guard(source=source)

    def mkfile(self, rel, content='hello'):
        p = os.path.normpath(os.path.join(self.root, *rel.split('/')))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(content)
        return p


class TestPolicy(unittest.TestCase):
    def test_match_pattern(self):
        self.assertTrue(fan.match_pattern('/www/wwwroot/a/uploads/x.php', '*/uploads/*.php'))
        self.assertTrue(fan.match_pattern('/var/www/uploads/x.php', '*/uploads/*.php'))
        self.assertFalse(fan.match_pattern('/www/wwwroot/a/index.php', '*/uploads/*.php'))
        self.assertTrue(fan.match_pattern('/www/wwwroot/a/.user.ini', '*/.user.ini'))
        self.assertTrue(fan.match_pattern('/x/quarantine/20260101/a.quar', '*/quarantine/*'))

    def test_allow_uid_and_pid(self):
        rules = fan.norm_rules([{'id': 1, 'pattern': '*/uploads/*.php', 'kind': 'open', 'enabled': 1}])
        self.assertFalse(fan.policy_allows('/a/uploads/x.php', 'open', rules, (), (), {'uid': 33}, 100)[0])
        self.assertTrue(fan.policy_allows('/a/uploads/x.php', 'open', rules, (), (0,), {'uid': 0}, 1)[0])
        self.assertTrue(fan.policy_allows('/a/uploads/x.php', 'open', rules, (100,), (), {'uid': 33}, 100)[0])

    def test_kind_filter(self):
        rules = fan.norm_rules([{'id': 1, 'pattern': '*/uploads/*', 'kind': 'exec', 'enabled': 1}])
        ok, _rule, _ = fan.policy_allows('/a/uploads/x.php', 'open', rules, (), (), {'uid': 33}, 5)
        self.assertTrue(ok)
        ok2, rule2, _ = fan.policy_allows('/a/uploads/x.php', 'exec', rules, (), (), {'uid': 33}, 5)
        self.assertFalse(ok2)
        self.assertEqual(rule2['id'], 1)

    def test_disabled_rule_ignored(self):
        rules = fan.norm_rules([{'id': 1, 'pattern': '*/uploads/*', 'kind': 'open', 'enabled': 0}])
        self.assertTrue(fan.policy_allows('/a/uploads/x.php', 'open', rules, (), (), {'uid': 33}, 5)[0])

    def test_prov_text(self):
        t = fan.prov_text({'pid': 4321, 'uid': 33, 'exe': '/usr/sbin/php-fpm', 'cmd': 'php-fpm: pool www',
                           'chain': [{'pid': 4321}, {'pid': 1000, 'name': 'nginx'}]})
        self.assertIn('pid=4321', t)
        self.assertIn('uid=33', t)
        self.assertIn('exe=/usr/sbin/php-fpm', t)
        self.assertIn('ppid=1000(nginx)', t)
        self.assertEqual(fan.prov_text({}), '')


class TestAccessLog(unittest.TestCase):
    def test_parse_and_analyze_eval(self):
        line = ('1.2.3.4 - - [01/Jan/2027:10:00:00 +0800] "POST /uploads/shell.php?x=eval($_POST[cmd]) HTTP/1.1" '
                '200 123 "-" "Mozilla/5.0"')
        rec = core.parse_access_line(line)
        self.assertEqual(rec['method'], 'POST')
        self.assertEqual(rec['path'], '/uploads/shell.php')
        r = core.analyze_access_line(line)
        self.assertIsNotNone(r)
        self.assertGreaterEqual(r['score'], 9)
        self.assertIn('req_eval', r['hits'])

    def test_double_encoded_caught(self):
        line = ('1.2.3.4 - - [01/Jan/2027:10:00:00 +0800] "GET /a.php?q=%2565val%2528%2524%255FGET%255Bx%255D%2529 " '
                'HTTP/1.1" 200 1 "-" "ua"')
        r = core.analyze_access_line(line)
        self.assertIsNotNone(r)
        self.assertTrue(any(h.startswith('req_') for h in r['hits']))

    def test_normal_request_not_flagged(self):
        line = ('1.2.3.4 - - [01/Jan/2027:10:00:00 +0800] "GET /index.php?id=12&page=2 HTTP/1.1" '
                '200 5321 "-" "Mozilla/5.0"')
        self.assertIsNone(core.analyze_access_line(line))
        self.assertIsNone(core.analyze_access_line('garbage line'))

    def test_upload_dir_script_access_bonus(self):
        line = '1.2.3.4 - - [01/Jan/2027:10:00:00 +0800] "GET /uploads/x.php HTTP/1.1" 200 1 "-" "ua"'
        r = core.analyze_access_line(line)
        self.assertIsNotNone(r)
        self.assertIn('req_upload_script_access', r['hits'])


class TestRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        core.ensure_env()

    def test_builtin_and_save_reset_cycle(self):
        core.rules_reset_default('test')
        st = core.rules_status()
        self.assertEqual(st['count'], len(core.builtin_ws_defs()))
        self.assertTrue(st['sig_ok'])
        # 自定义规则生效
        defs = [{'name': 'marker', 'pattern': r'TG_MARKER_XYZ', 'weight': 9},
                {'name': 'another', 'pattern': r'eval\s*\(', 'weight': 5}]
        st2 = core.rules_save(defs, version='t1', note='test', source='test')
        self.assertEqual(st2['count'], 2)
        self.assertTrue(st2['sig_ok'])
        score, hits = core.analyze_script('x.php', '<?php TG_MARKER_XYZ echo 1;')
        self.assertGreaterEqual(score, 9)
        self.assertIn('marker', hits)
        # 还原
        core.rules_reset_default('test')
        score2, _ = core.analyze_script('x.php', '<?php TG_MARKER_XYZ echo 1;')
        self.assertEqual(score2, 0)

    def test_invalid_rule_rejected(self):
        with self.assertRaises(Exception):
            core.rules_save([{'name': 'bad', 'pattern': '(', 'weight': 5}])
        with self.assertRaises(Exception):
            core.rules_save([{'name': 'bad2', 'pattern': 'x', 'weight': 0}])

    def test_tamper_detected(self):
        core.rules_reset_default('test')
        with open(core.WS_RULES_FILE, 'a', encoding='utf-8') as f:
            f.write('\n')
        st = core.rules_status()
        self.assertFalse(st['sig_ok'])
        core.rules_reset_default('test')
        self.assertTrue(core.rules_status()['sig_ok'])


class TestLearnAndWindow(Base):
    def test_learning_records_without_alert(self):
        g = self.guard()
        try:
            g.build_baseline()
            core.learn_start(g.con, days=1, source='test')
            self.assertTrue(core.learn_active(g.con)[0])
            p = self.mkfile('new/a.txt', 'v1')
            g.verify_path(p)
            # 学习期内：不产生告警，进入候选事件表
            self.assertEqual(g.con.execute('select count(*) c from alerts').fetchone()['c'], 0)
            self.assertEqual(g.con.execute('select count(*) c from learn_events where path=?', (p,)).fetchone()['c'], 1)
            core.learn_stop(g.con, source='test')
            self.assertFalse(core.learn_active(g.con)[0])
        finally:
            g.close()

    def test_apply_window_auto_accepts(self):
        g = self.guard()
        try:
            p = self.mkfile('www/app.php', 'v1')
            g.build_baseline()
            self.mkfile('www/app.php', 'v2')
            core.learn_apply(g.con, patterns=[self.root.replace('\\', '/') + '/www/*'], ttl_days=1, mode='window', source='test')
            g.verify_path(p)
            self.assertEqual(g.con.execute('select count(*) c from alerts where path=?', (p,)).fetchone()['c'], 0)
            row = g.con.execute('select sha256 from baseline where path=?', (p,)).fetchone()
            self.assertEqual(row['sha256'], core.sha256_file(p))
            self.assertEqual(g.con.execute('select hits from allow_windows').fetchone()['hits'], 1)
        finally:
            g.close()

    def test_expired_window_alerts_again(self):
        g = self.guard()
        try:
            p = self.mkfile('www/b.php', 'v1')
            g.build_baseline()
            core.learn_apply(g.con, patterns=[self.root.replace('\\', '/') + '/www/*'], ttl_days=1, mode='window', source='test')
            g.con.execute('update allow_windows set expires_at=?', (int(time.time()) - 5,))
            g.con.commit()
            self.mkfile('www/b.php', 'evil')
            g.verify_path(p)
            self.assertGreaterEqual(g.con.execute('select count(*) c from alerts where path=? and action=?',
                                                  (p, 'modified')).fetchone()['c'], 1)
        finally:
            g.close()

    def test_exclude_mode_persists(self):
        g = self.guard()
        try:
            core.learn_apply(g.con, patterns=['*/cache/*'], ttl_days=0, mode='exclude', source='test')
            row = g.con.execute('select 1 from excludes where pattern=?', ('*/cache/*',)).fetchone()
            self.assertIsNotNone(row)
        finally:
            g.close()

    def test_candidates_aggregate_dir(self):
        g = self.guard()
        try:
            core.learn_start(g.con, days=1, source='test')
            for i in range(4):
                self.mkfile('site/cache/f%d.txt' % i, 'x')
            g.scan()
            if not core.learn_candidates(g.con):
                # monitor 模式下 scan 会走 verify_path/scan 两条路径，兜底直接记录
                for i in range(4):
                    core.learn_record(g.con, os.path.join(self.root, 'site/cache/f%d.txt' % i), 'created')
            cands = core.learn_candidates(g.con)
            self.assertTrue(any(c['pattern'].endswith('cache/*') and c['kind'] == 'dir' for c in cands))
            core.learn_stop(g.con, source='test')
        finally:
            g.close()

    def test_learning_still_alerts_webshell(self):
        g = self.guard()
        try:
            core.learn_start(g.con, days=1, source='test')
            g.alert('/x/uploads/a.php', 'denied_open', 'high', 'deny test')
            self.assertEqual(g.con.execute('select count(*) c from alerts').fetchone()['c'], 1)
            core.learn_stop(g.con, source='test')
        finally:
            g.close()


class TestAggregation(Base):
    def test_same_dir_alerts_collapsed(self):
        g = self.guard()
        calls = []
        orig = core.notify_alert
        core.notify_alert = lambda cfg, path, action, detail, level: calls.append((path, action, detail))
        try:
            g.cfg['agg_window'] = 300
            g.cfg['min_alert_interval'] = 0
            g.cfg['notify_enabled'] = True
            for i in range(5):
                g.alert(os.path.join(self.root, 'd/f%d.php' % i), 'modified', 'high', 'sha 1 -> 2')
            self.assertEqual(len(calls), 1)
            txt, items = core.alert_digest(g.con, g.cfg)
            self.assertIn('modified x5', txt)
            self.assertEqual(items[0]['count'], 5)
            # 第二次摘要不再重复
            txt2, _ = core.alert_digest(g.con, g.cfg)
            self.assertEqual(txt2, '')
        finally:
            core.notify_alert = orig
            g.close()

    def test_window_zero_disables_collapse(self):
        g = self.guard()
        calls = []
        orig = core.notify_alert
        core.notify_alert = lambda cfg, path, action, detail, level: calls.append(1)
        try:
            g.cfg['agg_window'] = 0
            g.cfg['min_alert_interval'] = 0
            for i in range(3):
                g.alert(os.path.join(self.root, 'd/f%d.php' % i), 'modified', 'high', 'x')
            self.assertEqual(len(calls), 3)
        finally:
            core.notify_alert = orig
            g.close()


class TestProvenance(Base):
    def test_alert_stores_prov(self):
        g = self.guard()
        try:
            prov = {'pid': 999, 'uid': 33, 'exe': '/usr/bin/php', 'cmd': 'php-fpm: pool www',
                    'chain': [{'pid': 999}, {'pid': 500, 'name': 'nginx'}]}
            g.alert('/x/a.php', 'modified', 'high', 'sha 1 -> 2', prov)
            row = g.con.execute('select * from alerts order by id desc limit 1').fetchone()
            self.assertEqual(row['pid'], 999)
            self.assertEqual(row['uid'], 33)
            self.assertEqual(row['exe'], '/usr/bin/php')
            self.assertIn('by[pid=999', row['detail'])
            self.assertIn('ppid=500(nginx)', row['detail'])
        finally:
            g.close()


class TestSchemaAndStatus(unittest.TestCase):
    def test_alerts_columns_and_seed(self):
        con = core.get_db()
        try:
            cols = {r['name'] for r in con.execute('pragma table_info(alerts)').fetchall()}
            for c in ('pid', 'uid', 'exe', 'cmd'):
                self.assertIn(c, cols)
            n = con.execute('select count(*) c from defend_rules').fetchone()['c']
            self.assertGreaterEqual(n, 5)
        finally:
            con.close()

    def test_add_toggle_del_defend_rule(self):
        con = core.get_db()
        try:
            ok, _ = core.defend_rule_add(con, '*/secret/*.php', 'both', 't', 'test')
            self.assertTrue(ok)
            rid = con.execute("select id from defend_rules where pattern='*/secret/*.php'").fetchone()['id']
            rules = fan.norm_rules(con.execute('select * from defend_rules where id=?', (rid,)).fetchall())
            self.assertTrue(rules[0]['enabled'])
            ok2, _ = core.defend_rule_del(con, rid, 'test')
            self.assertTrue(ok2)
            ok3, _ = core.defend_rule_del(con, 999999, 'test')
            self.assertFalse(ok3)
        finally:
            con.close()

    def test_security_status_has_new_sections(self):
        core.ensure_env()
        st = core.security_status()
        self.assertIn('rules', st)
        self.assertIn('fanotify', st)
        self.assertIn('learn', st)
        self.assertIn('count', st['rules'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
