# -*- coding: utf-8 -*-
"""
前置拦截升级片段离线测试（纯标准库 unittest，也可被 pytest 自动发现）
兼容在 Linux / macOS / Windows 上运行（eBPF 真实内核挂载自检需在目标 Linux 上按 README 验收）。
"""
import os
import sys
import json
import time
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
for sub in ('db', 'policy', 'backend', 'api'):
    p = os.path.join(ROOT, sub)
    if p not in sys.path:
        sys.path.insert(0, p)

import migrate
import judge
import prehook_service as ps
import apparmor_gen
import panel_api_snippet as papi


def create_core_tables(con):
    con.executescript("""
    CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY, sha256 TEXT, size INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS dirs(path TEXT UNIQUE NOT NULL, recursive INTEGER DEFAULT 1, enabled INTEGER DEFAULT 1, added_at INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS alerts(
      id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER DEFAULT 0, path TEXT, action TEXT,
      level TEXT DEFAULT 'high', detail TEXT DEFAULT '', source TEXT DEFAULT 'scan',
      handled INTEGER DEFAULT 0, handled_at INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS allow_windows(
      id INTEGER PRIMARY KEY AUTOINCREMENT, pattern TEXT, note TEXT DEFAULT '',
      created_at INTEGER DEFAULT 0, expires_at INTEGER DEFAULT 0, hits INTEGER DEFAULT 0);
    """)
    con.commit()


class FakeCore(object):
    """模拟 tg_core 对外契约，使 Mixin 在任意平台可测。"""

    def __init__(self, root):
        self.dir = root
        self.db_path = os.path.join(root, 'tg.db')
        self.DATA_DIR = root
        self.PLUGIN_DIR = root
        self._cfg = {'mode': 'restore', 'notify_enabled': False, 'notify_url': ''}
        self.notices = []
        self._seed()

    def _seed(self):
        con = self.get_db()
        create_core_tables(con)
        # 预先放入“原有基线”与“原有告警/恢复日志”证明升级不破坏它们
        con.execute("INSERT INTO baseline(path, sha256, size) VALUES('/www/a.php','abc123',100)")
        now = int(time.time())
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 100, '/www/old.php', 'modified', 'high', '旧模式修改详情', 'inotify'))
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 90, '/www/old.php', 'restored', 'high', '已从备份恢复', 'inotify'))
        # 一条前置拦截摘要 alerts 行（测试 restore 查询不会混入它）
        con.execute("INSERT INTO alerts(ts,path,action,level,detail,source,handled) VALUES(?,?,?,?,?,?,0)",
                    (now - 50, '/www/pre.php', 'prehook_modify_file', 'high', '前置拦截摘要', 'prehook'))
        con.execute("INSERT INTO dirs(path, enabled) VALUES('/www/wwwroot/site', 1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, hits) VALUES('*/legacy/*','学习窗口',?,0,0)",
                    (now,))
        con.commit()
        con.close()

    def get_db(self):
        con = sqlite3.connect(self.db_path, timeout=10)
        con.row_factory = sqlite3.Row
        return con

    def load_config(self):
        return json.loads(json.dumps(self._cfg))

    def save_config(self, cfg):
        self._cfg = json.loads(json.dumps(cfg))

    def notify_alert(self, cfg, path, action, detail, level):
        self.notices.append({'path': path, 'action': action, 'detail': detail, 'level': level, 'cfg': cfg})

    def alert_agg_bump(self, con, action, path, cfg, sample_detail=''):
        return True, 1

    def daemon_status(self):
        return {'running': True, 'pid': 4321}


class BaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='ph_test_')
        self.core = FakeCore(self.tmp)
        con = self.core.get_db()
        migrate.migrate_db(con)
        con.close()
        ps._ENV_CACHE.update({'ts': 0.0, 'val': None})
        papi._CORE_OVERRIDE = self.core
        papi._SVC_SINGLETON = None
        papi._MIGRATED_CONNS.clear()
        self.api = papi.PrehookApiMixin()

    def tearDown(self):
        papi._CORE_OVERRIDE = None
        papi._SVC_SINGLETON = None
        papi._MIGRATED_CONNS.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def policy(self, gcfg=None, dirs=None, wl=None, wins=None, now=None):
        now = int(now or time.time())
        g = judge.merge_cfg(gcfg or {'enabled': True})
        return {
            'global': g,
            'dirs': dirs or [],
            'site_dirs': [],
            'whitelist': wl or [],
            'windows': wins if wins is not None else [],
            'win_channels': {},
            'loaded_at': now,
        }


class TestMigration(BaseTest):
    def test_migration_idempotent_and_preserves_original(self):
        con = self.core.get_db()
        migrate.migrate_db(con)
        migrate.migrate_db(con)  # 执行三次验证幂等
        b = con.execute('SELECT sha256 FROM baseline WHERE path=?', ('/www/a.php',)).fetchone()
        self.assertEqual(b['sha256'], 'abc123')
        old_alerts = con.execute("SELECT COUNT(*) c FROM alerts WHERE source='inotify'").fetchone()
        self.assertEqual(old_alerts['c'], 2)
        # allow_windows 补了 channel 列且原学习窗口 channel 默认 'legacy'
        r = con.execute("SELECT channel FROM allow_windows WHERE note='学习窗口'").fetchone()
        self.assertEqual(r['channel'], 'legacy')
        # 统一视图区分 prehook / restore 两类且排除 prehook 摘要行
        vrows = [dict(r) for r in con.execute('SELECT log_type, action, path FROM v_tamper_unified_logs').fetchall()]
        self.assertEqual(len(vrows), 2)
        self.assertTrue(all(v['log_type'] == 'restore' for v in vrows))
        con.close()


class TestJudgeOrder(BaseTest):
    def _wl(self, kind, pattern, vt='auto'):
        return {'id': 1, 'kind': kind, 'pattern': pattern, 'value_type': vt, 'enabled': 1}

    def test_order_path_before_suffix_whitelist_action(self):
        # 路径不在保护范围，即使后缀命中、白名单命中、动作开启，也在第 1 步 path 返回
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': 'php', 'priority': 100}],
                        wl=[self._wl('user', '0', 'uid')], gcfg={'enabled': True, 'ext_filter': 'php'})
        r = judge.judge({'action': 'modify_file', 'path': '/etc/passwd', 'uid': 0}, p)
        self.assertEqual(r['verdict'], 'allow')
        self.assertEqual(r['stage'], 'path')
        self.assertEqual(len(r['trace']), 1)
        self.assertEqual(r['trace'][0]['stage'], 'path')

    def test_order_suffix_before_whitelist(self):
        # 后缀不命中时直接放行，不会进入白名单阶段（虽然 UID=0 在白名单）
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': 'php', 'priority': 100}],
                        wl=[self._wl('user', '0', 'uid')], gcfg={'enabled': True, 'ext_filter': 'php'})
        r = judge.judge({'action': 'modify_file', 'path': '/www/protected/readme.txt', 'uid': 0}, p)
        self.assertEqual(r['stage'], 'suffix')
        stages = [t['stage'] for t in r['trace']]
        self.assertEqual(stages, ['path', 'suffix'])

    def test_order_whitelist_before_action(self):
        # 白名单命中但动作未开启：返回 stage='whitelist' 而不是 'action'（证明白名单先于操作类型校验）
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        wl=[self._wl('process', 'nginx')], gcfg={'enabled': True, 'actions': {'modify_file': False}})
        r = judge.judge({'action': 'modify_file', 'path': '/www/protected/a.php', 'comm': 'nginx'}, p)
        self.assertEqual(r['stage'], 'whitelist')
        self.assertIn('进程白名单', r['reason'])

    def test_action_check_then_deny(self):
        base_dir = {'id': 1, 'path': '/www/protected', 'use_global': 0, 'actions': json.dumps({'modify_file': False, 'delete_file': True}), 'ext_filter': '', 'priority': 100}
        p = self.policy(dirs=[base_dir], gcfg={'enabled': True})
        r_off = judge.judge({'action': 'modify_file', 'path': '/www/protected/a.php', 'uid': 1234}, p)
        self.assertEqual((r_off['verdict'], r_off['stage']), ('allow', 'action'))
        r_on = judge.judge({'action': 'delete_file', 'path': '/www/protected/a.php', 'uid': 1234}, p)
        self.assertEqual((r_on['verdict'], r_on['stage']), ('deny', 'final'))

    def test_master_switch_disabled_short_circuit(self):
        p = self.policy(dirs=[{'id': 1, 'path': '/www', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        gcfg={'enabled': False})
        r = judge.judge({'action': 'delete_file', 'path': '/www/a.php'}, p)
        self.assertEqual(r['verdict'], 'allow')
        self.assertEqual(r['stage'], 'disabled')
        self.assertEqual(r['trace'], [])

    def test_rename_bypass_suffix_blocked(self):
        # mv a.php a.txt 试图把 php 改名为 txt 绕过后缀过滤 → 源路径后缀命中仍拒绝
        p = self.policy(dirs=[{'id': 1, 'path': '/www/p', 'use_global': 0, 'actions': json.dumps({'rename': True}), 'ext_filter': 'php', 'priority': 100}],
                        gcfg={'enabled': True})
        r = judge.judge({'action': 'rename', 'path': '/www/p/a.txt', 'src_path': '/www/p/a.php'}, p)
        self.assertEqual(r['verdict'], 'deny')
        # 纯 txt -> txt 不命中后缀
        r2 = judge.judge({'action': 'rename', 'path': '/www/p/b.txt', 'src_path': '/www/p/a.txt'}, p)
        self.assertEqual((r2['verdict'], r2['stage']), ('allow', 'suffix'))

    def test_path_traversal_normalized(self):
        p = self.policy(dirs=[{'id': 1, 'path': '/www/protected', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}],
                        gcfg={'enabled': True})
        # /www/other/../protected/a.php 规范化后在保护目录内
        r = judge.judge({'action': 'modify_file', 'path': '/www/other/../protected/a.php'}, p)
        self.assertEqual(r['verdict'], 'deny')
        # 相似前缀 /www/protected2 不应被 /www/protected 误匹配
        r2 = judge.judge({'action': 'modify_file', 'path': '/www/protected2/a.php'}, p)
        self.assertEqual((r2['verdict'], r2['stage']), ('allow', 'path'))


class TestGranularityAndWhitelist(BaseTest):
    def test_dir_independent_overrides_global_and_priority(self):
        now = int(time.time())
        con = self.core.get_db()
        con.execute("INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, added_at, updated_at) "
                    "VALUES('/www/site', 'custom', 1, 0, ?, 'php', 100, ?, ?)",
                    (json.dumps({'modify_file': False, 'create_file': True}), now, now))
        # 更具体的子目录独立规则：开启 modify_file
        con.execute("INSERT INTO prehook_dir_rules(path, source, enabled, use_global, actions, ext_filter, priority, added_at, updated_at) "
                    "VALUES('/www/site/sub', 'custom', 1, 0, ?, '', 200, ?, ?)",
                    (json.dumps({'modify_file': True}), now, now))
        con.commit()
        pol = judge.load_policy_from_db(con, {'enabled': True, 'actions': {'modify_file': True}, 'ext_filter': 'html'})
        pol['site_dirs'] = ['/www/wwwroot/site']
        r1 = judge.judge({'action': 'modify_file', 'path': '/www/site/a.php'}, pol)
        self.assertEqual(r1['verdict'], 'allow')  # 目录独立配置 modify_file=False 覆盖全局 True
        self.assertEqual(r1['stage'], 'action')
        r2 = judge.judge({'action': 'modify_file', 'path': '/www/site/sub/b.php'}, pol)
        self.assertEqual(r2['verdict'], 'deny')   # 更长前缀子目录规则优先（且独立后缀为空不限）
        self.assertEqual(r2['dir_path'], '/www/site/sub')
        con.close()

    def test_site_implicit_dir_uses_global(self):
        con = self.core.get_db()
        pol = judge.load_policy_from_db(con, {'enabled': True, 'ext_filter': 'php'})
        pol['site_dirs'] = ['/www/wwwroot/site']
        r = judge.judge({'action': 'modify_file', 'path': '/www/wwwroot/site/x.php'}, pol)
        self.assertEqual(r['verdict'], 'deny')
        self.assertEqual(r['rule_id'], 0)
        r_txt = judge.judge({'action': 'modify_file', 'path': '/www/wwwroot/site/x.log'}, pol)
        self.assertEqual(r_txt['stage'], 'suffix')
        con.close()

    def test_all_five_whitelist_kinds_and_glob(self):
        d = {'id': 1, 'path': '/www/p', 'use_global': 1, 'actions': '', 'ext_filter': '', 'priority': 100}
        cases = [
            ('process_name_glob', {'kind': 'process', 'pattern': 'php-fpm*', 'value_type': 'auto'}, {'comm': 'php-fpm8.2'}),
            ('process_path_glob', {'kind': 'process', 'pattern': '/usr/bin/python3*', 'value_type': 'auto'}, {'comm': 'python3', 'exe': '/usr/bin/python3.11'}),
            ('user_name_glob', {'kind': 'user', 'pattern': 'www*', 'value_type': 'name'}, {'uid': 1001, 'uname': 'www'}),
            ('user_uid', {'kind': 'user', 'pattern': '1001', 'value_type': 'auto'}, {'uid': 1001}),
            ('group_gid_supp', {'kind': 'group', 'pattern': '33', 'value_type': 'gid'}, {'uid': 9, 'gid': 100, 'gids': [100, 33]}),
            ('group_name', {'kind': 'group', 'pattern': 'docker*', 'value_type': 'name'}, {'gid': 999, 'gname': 'docker'}),
            ('exclude_dir_glob', {'kind': 'exclude_dir', 'pattern': '*/cache/*', 'value_type': 'auto'}, {'path': '/www/p/runtime/cache/x.php'}),
            ('single_file_glob', {'kind': 'file', 'pattern': '*/config/*.php', 'value_type': 'auto'}, {'path': '/www/p/config/db.php'}),
        ]
        for name, w, ev in cases:
            w.update({'id': 1, 'enabled': 1})
            p = self.policy(dirs=[d], wl=[w], gcfg={'enabled': True})
            ev2 = {'action': 'modify_file', 'path': '/www/p/index.php'}
            ev2.update(ev)
            r = judge.judge(ev2, p)
            self.assertEqual(r['verdict'], 'allow', 'case %s failed: %s' % (name, r))
            self.assertEqual(r['stage'], 'whitelist', 'case %s stage' % name)

    def test_temp_pass_expiry_and_channel_isolation(self):
        now = int(time.time())
        con = self.core.get_db()
        # 1. 未过期前置放行（先声明 /www/p 为保护目录）
        con.execute("INSERT INTO prehook_dir_rules(path, use_global, enabled) VALUES('/www/p', 1, 1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/www/p/release/*', '发布中', ?, ?, 'prehook')",
                    (now - 10, now + 600))
        # 2. 已过期前置放行
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/www/p/old/*', '已过期', ?, ?, 'prehook')",
                    (now - 900, now - 10))
        con.commit()
        pol = judge.load_policy_from_db(con, {'enabled': True})
        r_active = judge.judge({'action': 'modify_file', 'path': '/www/p/release/a.php'}, pol, now=now)
        self.assertEqual((r_active['verdict'], r_active['stage']), ('allow', 'whitelist'))
        # 到期后同一窗口立即失效（用 now+601 模拟时间流逝）
        r_expired_future = judge.judge({'action': 'modify_file', 'path': '/www/p/release/a.php'}, pol, now=now + 601)
        self.assertEqual(r_expired_future['verdict'], 'deny')
        # 已过期任务不加载进 windows 列表
        self.assertEqual(len(pol['windows']), 1)

        # 3. channel='legacy' 的学习模式放行窗口不会被前置拦截当作豁免（两个体系互不干扰）
        pol2 = judge.load_policy_from_db(con, {'enabled': True})
        r_legacy = judge.judge({'action': 'modify_file', 'path': '/any/legacy/file.php'}, pol2, now=now)
        # 不在保护目录 /www/p 内所以是 path；放进保护目录内测试：
        r_legacy2 = judge.judge({'action': 'modify_file', 'path': '/www/p/legacy/a.php'}, pol2, now=now)
        # legacy 窗口 pattern 是 */legacy/* 但 channel='legacy' 被过滤 → 应拒绝
        self.assertEqual(r_legacy2['verdict'], 'deny')
        con.close()

    def test_compile_policy_lines_format_and_dedupe(self):
        now = int(time.time())
        con = self.core.get_db()
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('user','1000','uid',1)")
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('group','33','gid',1)")
        con.execute("INSERT INTO prehook_whitelist(kind, pattern, value_type, enabled) VALUES('process','nginx','name',1)")
        con.execute("INSERT INTO prehook_dir_rules(path, use_global, actions, ext_filter, enabled) VALUES('/www/exact',0,'{\"modify_file\":1}','php',1)")
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/tmp/pub', 'ci', ?, ?, 'prehook')",
                    (now, now + 300))
        con.execute("INSERT INTO allow_windows(pattern, note, created_at, expires_at, channel) VALUES('/tmp/expired', 'old', ?, ?, 'prehook')",
                    (now - 500, now - 10))
        con.commit()
        lines = ps.compile_policy_lines(con, {'enabled': True, 'include_site_dirs': False}, extra_pids=[555], id_cache=ps.IdentityCache())
        con.close()
        self.assertIn('CFG 1 0\n', lines)
        self.assertTrue(any(l.startswith('DIR ') and ' modify_file' not in l and l.endswith(' /www/exact') for l in lines.splitlines()))
        self.assertIn('UID 1000', lines.splitlines())
        self.assertIn('GID 33', lines.splitlines())
        self.assertIn('COMM nginx', lines.splitlines())
        self.assertIn('PID 555', lines.splitlines())
        self.assertIn('ALLOW 1 %d /tmp/pub' % (now + 300), lines.splitlines())
        self.assertFalse(any('/tmp/expired' in l for l in lines.splitlines()))


class TestEnvAndAppArmor(BaseTest):
    def test_env_non_linux_fallback(self):
        if sys.platform.startswith('linux'):
            self.skipTest('在 Windows 主机测试非 Linux 分支')
        env = ps.detect_env({'enabled': True}, deep=False, use_cache=False)
        self.assertFalse(env['supported'])
        self.assertTrue(env['fallback'])
        self.assertIn('回退原有', env['fallback_reason'])

    def test_env_priority_ebpf_then_apparmor_then_fallback(self):
        # 用 mock 模拟 Linux 下三种组合，验证严格优先级与回退
        with mock.patch.object(ps.sys, 'platform', 'linux'):
            with mock.patch.object(ps, '_kernel_version_tuple', return_value=(5, 15, '5.15.0')), \
                 mock.patch.object(ps.os.path, 'isfile', side_effect=lambda p: p in ('/sys/kernel/btf/vmlinux',)), \
                 mock.patch('builtins.open', mock.mock_open(read_data='capability,bpf')), \
                 mock.patch.object(ps, '_has_cap_bpf_or_admin', return_value=True):
                # 情况 A：loader 产物在、自检通过 → 优先 eBPF
                orig_isfile = os.path.isfile
                def fake_isfile(p):
                    if p.endswith('tg_prehook.bpf.o') or p.endswith('tg_prehook_loader'):
                        return True
                    if p.endswith('parameters/enabled'):
                        return False
                    if p == '/sys/kernel/btf/vmlinux':
                        return True
                    return orig_isfile(p)
                with mock.patch.object(ps.os.path, 'isfile', side_effect=fake_isfile), \
                     mock.patch.object(ps.os, 'access', return_value=True), \
                     mock.patch.object(ps.os.path, 'isdir', return_value=True), \
                     mock.patch.object(ps.subprocess, 'run') as mrun, \
                     mock.patch.object(ps.shutil, 'which', return_value='/sbin/apparmor_parser'):
                    mrun.return_value = mock.Mock(returncode=0, stdout='{"type":"check_ok","progs":9}', stderr='')
                    env1 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                    self.assertEqual(env1['selected'], 'ebpf')
                    self.assertFalse(env1['fallback'])

                    # 情况 B：eBPF check 失败 → 自动选 AppArmor
                    mrun.return_value = mock.Mock(returncode=1, stdout='', stderr='Operation not permitted')
                    env2 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                    self.assertEqual(env2['selected'], 'apparmor')
                    self.assertFalse(env2['fallback'])
                    self.assertIn('AppArmor', env2['prompt'])

                    # 情况 C：AppArmor parser 也不存在 → selected=None 且 fallback=True 提示回退
                    with mock.patch.object(ps.shutil, 'which', return_value=None):
                        env3 = ps.detect_env({'enabled': True, 'backend': 'auto'}, deep=True, use_cache=False)
                        self.assertIsNone(env3['selected'])
                        self.assertTrue(env3['fallback'])
                        self.assertIn('回退原有', env3['fallback_reason'])

    def test_apparmor_policy_gen_and_limits(self):
        dirs = [{'path': '/www/site', 'use_global': 1, 'actions': '{}', 'ext_filter': ''}]
        wl = [
            {'kind': 'user', 'pattern': 'root', 'value_type': 'auto'},
            {'kind': 'process', 'pattern': '/usr/local/bin/deploy.sh', 'value_type': 'path'},
            {'kind': 'exclude_dir', 'pattern': '/www/site/uploads', 'value_type': 'auto'},
        ]
        text, meta = apparmor_gen.build_apparmor_policy_text({'enabled': True}, dirs, wl)
        self.assertIn('/www/site/** r,', text)
        self.assertIn('allow /www/site/uploads rwlk,', text)
        self.assertIn('/usr/local/bin/deploy.sh rmx,', text)
        self.assertTrue(meta['granularity_limited'])
        self.assertTrue(any('用户/用户组' in n for n in meta['limited_notes']))
        # 不在受保护路径外写 deny（利用 implicit deny 保证白名单 allow 生效）
        self.assertNotIn('deny /www/site/**', text)

        outdir = os.path.join(self.tmp, 'aa_profiles')
        os.makedirs(outdir)
        fp, m2 = apparmor_gen.apparmor_profile_files(outdir, {'enabled': True}, dirs, wl, binaries=['/usr/bin/php'])
        self.assertTrue(os.path.isfile(fp))
        full = open(fp, encoding='utf-8').read()
        self.assertIn('profile /usr/bin/php', full)

    def test_parse_apparmor_audit_lines(self):
        ev = ps.parse_apparmor_audit_line(
            'type=SYSCALL msg=audit(1.0:1): apparmor="DENIED" operation="unlink" profile="/usr/bin/php" name="/www/a.php" pid=88 comm="rm"')
        self.assertIsNotNone(ev)
        self.assertEqual(ev['action'], 'delete_file')
        self.assertEqual(ev['path'], '/www/a.php')
        self.assertEqual(ev['pid'], 88)
        self.assertIsNone(ps.parse_apparmor_audit_line('apparmor="ALLOWED" operation="open" name="/www/a.php"'))


class TestServiceFallbackAndPolicy(BaseTest):
    def _make_svc(self):
        return ps.PrehookService(
            db_factory=self.core.get_db,
            cfg_loader=lambda: judge.merge_cfg(self.core.load_config().get('prehook_cfg')),
            notify_func=self.core.notify_alert,
            alert_agg_func=self.core.alert_agg_bump,
            data_dir=self.tmp,
            core_cfg_loader=self.core.load_config,
        )

    def test_crash_triggers_alert_webhook_and_fallback_latch(self):
        svc = self._make_svc()
        # 模拟服务本来处于 active 运行态
        con = self.core.get_db()
        ps.set_meta(con, ps.META_ACTIVE, '1')
        ps.set_meta(con, ps.META_BACKEND, 'ebpf')
        con.close()
        svc.backend = 'ebpf'
        svc.active = True

        # 模拟子进程异常退出触发 handle_crash
        svc.handle_crash('loader 退出码 -11 (SIGSEGV)')

        self.assertFalse(svc.active)
        self.assertIsNone(svc.backend)
        con = self.core.get_db()
        self.assertEqual(ps.get_meta(con, ps.META_DISABLED, ''), '1')
        self.assertEqual(ps.get_meta(con, ps.META_ACTIVE, ''), '0')
        self.assertIn('切换回原有事件检测', ps.get_meta(con, ps.META_FALLBACK, ''))
        arow = con.execute("SELECT action, detail FROM alerts WHERE action='prehook_service_down'").fetchone()
        self.assertIsNotNone(arow)
        con.close()
        # Webhook 已推送（即使原 notify_enabled=False 的强制告警也调用了注入接口）
        self.assertTrue(any(n['action'] == 'prehook_service_down' for n in self.core.notices))

        # 回退后即使配置仍 enabled=True，start() 也不拉起钩子，保持旧模式兜底
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        self.core.save_config(cfg)
        st = svc.start(deep=False)
        self.assertFalse(st['active'])
        self.assertTrue(st['fallback'])
        self.assertIsNone(svc.proc)

        # 管理员点击重试清除回退锁存（非 Linux 本机测试环境下会走不支持回退，重点验证锁存被清除）
        con = self.core.get_db()
        ps.set_meta(con, ps.META_DISABLED, '0')
        con.close()
        self.assertEqual(self.api.retry_prehook_service({})['status'], True)
        con = self.core.get_db()
        self.assertEqual(ps.get_meta(con, ps.META_DISABLED, '0'), '0')
        self.assertTrue(ps.get_meta(con, 'prehook_restart_request', ''))
        con.close()

    def test_kernel_event_writes_prehook_logs_alerts_and_webhook(self):
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        cfg['notify_enabled'] = True
        cfg['notify_url'] = 'https://example.invalid/hook'
        self.core.save_config(cfg)
        svc = self._make_svc()
        ok = svc.handle_kernel_event(
            {'action': 'modify_file', 'path': '/www/wwwroot/site/index.php', 'pid': 98765,
             'uid': 0, 'gid': 0, 'comm': 'bash'}, backend='ebpf')
        # uid=0 不在白名单 → 记录（pid 不是当前进程）
        self.assertTrue(ok)
        con = self.core.get_db()
        row = con.execute('SELECT action, verdict, comm, dir_path FROM prehook_logs ORDER BY id DESC LIMIT 1').fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row['action'], 'modify_file')
        self.assertEqual(row['verdict'], 'deny')
        self.assertEqual(row['dir_path'], '/www/wwwroot/site')  # 命中现有 dirs 表的站点目录
        cnt_summary = con.execute("SELECT COUNT(*) c FROM alerts WHERE source='prehook' AND action='prehook_modify_file'").fetchone()['c']
        self.assertGreaterEqual(cnt_summary, 1)
        con.close()
        self.assertTrue(any(n['action'] == 'prehook_modify_file' for n in self.core.notices))


class TestPanelApiMethods(BaseTest):
    def test_global_config_save_and_actions_merge(self):
        r = self.api.save_prehook_config({
            'enabled': 1, 'backend': 'auto', 'ext_filter': 'php, html, .htaccess',
            'actions': json.dumps({'modify_file': False, 'chown': False})
        })
        self.assertTrue(r['status'])
        self.assertFalse(r['config']['actions']['modify_file'])
        self.assertFalse(r['config']['actions']['chown'])
        self.assertTrue(r['config']['actions']['create_file'])  # 未传键保留原默认 True
        self.assertEqual(r['config']['ext_filter'], '.php,.html,.htaccess')
        bad = self.api.save_prehook_config({'backend': 'kernel_module'})
        self.assertFalse(bad['status'])

    def test_dirs_crud_and_override_priority(self):
        r1 = self.api.save_prehook_dir({'path': '/www/a/', 'use_global': 0, 'actions': {'modify_file': 0}, 'ext_filter': 'php'})
        self.assertTrue(r1['status'])
        # 相同 path 再保存更新而非报错
        r2 = self.api.save_prehook_dir({'path': '/www/a', 'use_global': 1, 'note': '改为继承全局'})
        self.assertTrue(r2['status'])
        got = self.api.get_prehook_dirs({})
        self.assertEqual(len(got['rows']), 1)
        self.assertEqual(got['rows'][0]['note'], '改为继承全局')
        self.assertEqual(got['rows'][0]['use_global'], 1)
        # site_rows 不重复列出已显式配置的 path
        self.assertFalse(any(sr['path'] == '/www/a' for sr in got['site_rows']))
        self.assertTrue(self.api.del_prehook_dir({'id': got['rows'][0]['id']})['status'])
        self.assertEqual(self.api.get_prehook_dirs({})['rows'], [])

    def test_whitelist_crud_and_duplicate_guard(self):
        r = self.api.add_prehook_whitelist({'kind': 'process', 'pattern': 'deploy*', 'note': 'ci'})
        self.assertTrue(r['status'])
        dup = self.api.add_prehook_whitelist({'kind': 'process', 'pattern': 'deploy*', 'value_type': 'auto', 'note': 'ci2'})
        self.assertFalse(dup['status'])
        bad_kind = self.api.add_prehook_whitelist({'kind': 'ip', 'pattern': '1.2.3.4'})
        self.assertFalse(bad_kind['status'])
        wid = self.api.get_prehook_whitelist({'kind': 'process'})['rows'][0]['id']
        self.assertTrue(self.api.toggle_prehook_whitelist({'id': wid, 'enabled': 0})['status'])
        self.assertEqual(self.api.get_prehook_whitelist({'kind': 'process'})['rows'][0]['enabled'], 0)
        self.assertTrue(self.api.del_prehook_whitelist({'id': wid})['status'])

    def test_pass_task_lifecycle_and_bounds(self):
        self.assertFalse(self.api.add_prehook_pass_task({'pattern': '/a', 'duration': 5})['status'])   # 小于60秒拒绝
        self.assertFalse(self.api.add_prehook_pass_task({'pattern': '/', 'duration': 0})['status'])   # 根目录永久拒绝
        ok = self.api.add_prehook_pass_task({'pattern': '/www/site', 'duration': 600, 'note': '发布任务A'})
        self.assertTrue(ok['status'])
        rows = self.api.get_prehook_pass_tasks({})['rows']
        active = [r for r in rows if r['pattern'] == '/www/site'][0]
        self.assertEqual(active['state'], 'running')
        self.assertTrue(540 <= active['remaining'] <= 600)
        # 立即结束
        self.assertTrue(self.api.del_prehook_pass_task({'id': active['id']})['status'])
        self.assertFalse(any(r['id'] == active['id'] for r in self.api.get_prehook_pass_tasks({})['rows']))

    def test_logs_separation_kw_pagination_export_and_stats(self):
        now = int(time.time())
        con = self.core.get_db()
        for i in range(25):
            con.execute('INSERT INTO prehook_logs(ts, backend, action, verdict, path, comm, reason) VALUES(?,?,?,?,?,?,?)',
                        (now - i, 'ebpf', 'modify_file' if i % 2 == 0 else 'delete_file', 'deny',
                         '/www/site/file%d.php' % i, 'bash' if i < 15 else 'curl', '拦截测试 %d' % i))
        con.commit()
        con.close()

        pre = self.api.get_prehook_logs({'log_type': 'prehook', 'kw': 'php', 'p': 1, 'rows': 10})
        self.assertTrue(pre['status'])
        self.assertEqual(pre['total'], 25)
        self.assertEqual(pre['pages'], 3)
        self.assertEqual(len(pre['rows']), 10)
        self.assertTrue(all(r['log_type'] == 'prehook' for r in pre['rows']))

        # kw 搜索 comm
        by_comm = self.api.get_prehook_logs({'log_type': 'prehook', 'kw': 'curl'})
        self.assertEqual(by_comm['total'], 10)

        # 动作筛选
        dels = self.api.get_prehook_logs({'log_type': 'prehook', 'action': 'delete_file'})
        self.assertEqual(dels['total'], 12)

        # restore 只返回旧模式恢复日志，不包含 source='prehook' 摘要
        res = self.api.get_prehook_logs({'log_type': 'restore'})
        self.assertTrue(res['status'])
        self.assertEqual(res['total'], 2)
        self.assertTrue(all(r['log_type'] == 'restore' for r in res['rows']))
        # all 合并返回 27 条
        both = self.api.get_prehook_logs({'log_type': 'all'})
        self.assertEqual(both['total'], 27)

        # CSV 导出带 BOM 且包含中文表头与分类列
        exp = self.api.export_prehook_logs({'log_type': 'restore'})
        self.assertTrue(exp['status'])
        self.assertTrue(exp['csv'].startswith('﻿'))
        self.assertIn('旧模式恢复日志', exp['csv'])
        self.assertEqual(exp['count'], 2)

        stats = self.api.get_prehook_stats({'days': 7})
        self.assertTrue(stats['status'])
        self.assertEqual(stats['total_blocks'], 25)
        self.assertEqual(len(stats['by_action']), 9)
        self.assertEqual(sum(stats['pre_series']), 25)

    def test_simulate_attack_dry_and_disabled_real(self):
        self.api.save_prehook_config({'enabled': 1})
        self.api.save_prehook_dir({'path': '/tmp/simdir', 'use_global': 0, 'actions': {'modify_file': 1}})
        r = self.api.simulate_prehook_attack({'path': '/tmp/simdir/a.php', 'action': 'modify_file', 'mode': 'dry'})
        self.assertTrue(r['status'])
        res = r['result']
        self.assertEqual(res['mode'], 'dry')
        self.assertEqual(res['verdict'], 'deny')
        self.assertEqual(len(res['matrix']), 9)
        stages = [s['stage'] for s in res['trace']]
        self.assertEqual(stages, ['path', 'whitelist', 'final'])  # 无后缀筛选跳过 suffix trace 细节

    def test_unsupported_env_auto_fallback_via_start(self):
        # 前置开启 + 非支持平台（Windows）→ start 自动写回退锁存并产生提示与告警
        cfg = self.core.load_config()
        cfg['prehook_cfg'] = judge.merge_cfg({'enabled': True})
        self.core.save_config(cfg)
        svc = ps.PrehookService(db_factory=self.core.get_db,
                                cfg_loader=lambda: judge.merge_cfg(self.core.load_config().get('prehook_cfg')),
                                notify_func=self.core.notify_alert, data_dir=self.tmp,
                                core_cfg_loader=self.core.load_config)
        st = svc.start(deep=False)
        if not sys.platform.startswith('linux'):
            self.assertFalse(st['active'])
            self.assertTrue(st['fallback'])
            self.assertIn('前置拦截', st['fallback_reason'])


class TestCSyntaxAndStaticAssets(unittest.TestCase):
    def test_c_files_syntax(self):
        import subprocess
        r = subprocess.run([sys.executable, os.path.join(HERE, 'check_c_syntax.py')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('tg_prehook.bpf.c rc= 0', r.stdout)
        self.assertIn('loader.c rc= 0', r.stdout)

    def test_frontend_js_syntax(self):
        import subprocess
        if not shutil.which('node'):
            self.skipTest('node 不在 PATH')
        r = subprocess.run(['node', '--check', os.path.join(ROOT, 'frontend', 'prehook.js')],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
