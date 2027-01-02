# -*- coding: utf-8 -*-
"""在线更新 / 补丁中心 / 隐私协议 测试。"""
import base64
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
UPGRADE = os.path.dirname(HERE)
ROOT = os.path.dirname(UPGRADE)
sys.path.insert(0, UPGRADE)
sys.path.insert(0, os.path.join(UPGRADE, 'api'))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tamper_guard'))

import online_update as ou
import online_center_api


class FakeCore(object):
    def __init__(self, tmp, plugin_dir):
        self.key = 'online-test-machine-key'
        self.db_path = os.path.join(tmp, 'guard.db')
        self.CONFIG_PATH = os.path.join(tmp, 'config.json')
        self.PLUGIN_DIR = plugin_dir
        self.DATA_DIR = os.path.join(tmp, 'data')
        self.VERSION = '1.5.0'
        self.config = {}
        self.audit = []

    def read_key(self):
        return self.key

    def load_config(self):
        return dict(self.config)

    def save_config(self, cfg):
        self.config = dict(cfg)

    def get_db(self):
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        return con

    def get_meta(self, con, key, default=''):
        row = con.execute('select v from meta where k=?', (key,)).fetchone()
        return row['v'] if row else default

    def set_meta(self, con, key, value):
        con.execute('insert or replace into meta(k, v) values(?, ?)', (key, str(value)))
        con.commit()

    def audit_append(self, con, action, path, detail, source):
        self.audit.append((action, path, detail, source))


class OnlineCenterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='tg_online_ut_')
        self.plugin = os.path.join(self.tmp, 'tamper_guard')
        shutil.copytree(os.path.join(ROOT, 'tamper_guard'), self.plugin)
        self.core = FakeCore(self.tmp, self.plugin)
        online_center_api._CORE_OVERRIDE = self.core
        self.api = online_center_api.OnlineCenterApiMixin()
        self._orig_http_get = ou._http_get

    def tearDown(self):
        ou._http_get = self._orig_http_get
        online_center_api._CORE_OVERRIDE = None
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_privacy_gate_and_accept(self):
        st = ou.privacy_state(self.core)
        self.assertTrue(st['need_accept'])
        self.assertFalse(st['accepted'])
        self.assertIn('不会上传', st['text'])
        # 未同意前禁止在线补丁与更新检查
        self.assertTrue(self.api.list_online_patches({}).get('need_privacy'))
        self.assertTrue(self.api.check_online_update({}).get('need_privacy'))
        ok, msg = ou.accept_privacy(self.core)
        self.assertTrue(ok, msg)
        st = ou.privacy_state(self.core)
        self.assertTrue(st['accepted'])
        self.assertEqual(st['accepted_version'], ou.PRIVACY_VERSION)
        self.assertTrue(any(a[0] == 'privacy_accept' for a in self.core.audit))
        self.assertFalse(self.api.accept_privacy({'version': '0.9'})['status'])

    def test_token_encryption_and_public_config(self):
        tok = ou.encrypt_token('ghp_secret_token', self.core)
        self.assertTrue(tok.startswith('v1:'))
        self.assertEqual(ou.decrypt_token(tok, self.core), 'ghp_secret_token')
        self.core.key = 'other-key'
        with self.assertRaises(ValueError):
            ou.decrypt_token(tok, self.core)
        self.core.key = 'online-test-machine-key'
        self.core.config['online_token_enc'] = tok
        pub = ou.online_config_public(self.core.config)
        self.assertTrue(pub['has_token'])
        self.assertNotIn('online_token_enc', pub)
        self.assertNotIn('ghp_secret_token', str(pub))

    def test_unified_diff_apply_and_rollback(self):
        p = os.path.join(self.plugin, 'tg_core.py')
        orig = open(p, encoding='utf-8').read()
        lines = orig.splitlines(True)
        # 删除 import hmac 后插入一行，制造偏移场景
        diff = ('--- a/tg_core.py\n+++ b/tg_core.py\n'
                '@@ -1,2 +1,3 @@\n'
                ' # -*- coding: utf-8 -*-\n'
                '+# patched by online center\n'
                ' """\n')
        r = ou.apply_patch_text(diff, self.plugin, dry_run=True)
        self.assertTrue(r['ok'], r['error'])
        self.assertEqual(open(p, encoding='utf-8').read(), orig)
        r = ou.apply_patch_text(diff, self.plugin, dry_run=False)
        self.assertTrue(r['ok'], r['error'])
        self.assertIn('# patched by online center', open(p, encoding='utf-8').read())
        ok, msg = ou.rollback_patch_backup(r['backup_dir'], self.plugin)
        self.assertTrue(ok, msg)
        self.assertEqual(open(p, encoding='utf-8').read(), orig)

    def test_multi_hunk_and_new_file(self):
        diff = ('--- a/info.json\n+++ b/info.json\n'
                '@@ -1,2 +1,3 @@\n'
                ' {\n'
                '+ "online": true,\n'
                '@@ -3,2 +4,2 @@\n'
                '- "old": 1\n'
                '+ "new": 2\n'
                '--- /dev/null\n+++ b/static/js/online_probe.js\n'
                '@@ -0,0 +1,2 @@\n'
                '+window.probe = 1;\n')
        p = os.path.join(self.plugin, 'info.json')
        orig = '{\n "name": "tamper_guard",\n "old": 1\n}\n'
        with open(p, 'w', encoding='utf-8') as f:
            f.write(orig)
        r = ou.apply_patch_text(diff, self.plugin, dry_run=False)
        self.assertTrue(r['ok'], r['error'])
        self.assertIn('"online": true', open(p, encoding='utf-8').read())
        self.assertIn('"new": 2', open(p, encoding='utf-8').read())
        self.assertNotIn('"old": 1', open(p, encoding='utf-8').read())
        self.assertEqual(open(os.path.join(self.plugin, 'static/js/online_probe.js'), encoding='utf-8').read(),
                         'window.probe = 1;\n')
        ok, msg = ou.rollback_patch_backup(r['backup_dir'], self.plugin)
        self.assertTrue(ok, msg)
        self.assertEqual(open(p, encoding='utf-8').read(), orig)
        self.assertFalse(os.path.exists(os.path.join(self.plugin, 'static/js/online_probe.js')))

    def test_delete_file_rollback(self):
        probe = os.path.join(self.plugin, 'static/js/obsolete.js')
        with open(probe, 'w', encoding='utf-8') as f:
            f.write('window.obsolete = 1;\n')
        diff = ('--- a/static/js/obsolete.js\n+++ /dev/null\n'
                '@@ -1,1 +0,0 @@\n-window.obsolete = 1;\n')
        r = ou.apply_patch_text(diff, self.plugin)
        self.assertTrue(r['ok'], r['error'])
        self.assertFalse(os.path.exists(probe))
        ok, msg = ou.rollback_patch_backup(r['backup_dir'], self.plugin)
        self.assertTrue(ok, msg)
        self.assertEqual(open(probe, encoding='utf-8').read(), 'window.obsolete = 1;\n')

    def test_path_traversal_and_whitelist_rejection(self):
        bad = ('--- a/../../etc/passwd\n+++ b/../../etc/passwd\n'
               '@@ -1,1 +1,1 @@\n-old\n+hacked\n')
        r = ou.apply_patch_text(bad, self.plugin, dry_run=True)
        self.assertFalse(r['ok'])
        bad2 = ('--- a/evil.py\n+++ b/evil.py\n'
                '@@ -0,0 +1,1 @@\n+evil\n')
        r = ou.apply_patch_text(bad2, self.plugin, dry_run=True)
        self.assertFalse(r['ok'])
        self.assertIn('白名单', r['error'])
        with self.assertRaises(ValueError):
            ou.validate_repo('bad repo/name;rm')
        with self.assertRaises(ValueError):
            ou.validate_rel_path('a/../../b')

    def test_github_client_mocked(self):
        self.core.config = ou.merge_online_config(self.core.config)
        ou.accept_privacy(self.core)
        patch_text = '--- a/tg_core.py\n+++ b/tg_core.py\n@@ -1,2 +1,3 @@\n # -*- coding: utf-8 -*-\n+# from github\n'
        def fake_get(url, cfg=None, timeout=20):
            if 'contents/prehook_upgrade/patches/p1.diff' in url:
                return json.dumps({'encoding': 'base64',
                                   'content': base64.b64encode(patch_text.encode()).decode(),
                                   'download_url': 'https://raw/p1.diff'})
            if 'contents/prehook_upgrade/patches' in url and '?ref=' in url:
                return json.dumps([{'type': 'file', 'name': 'p1.diff',
                                    'path': 'prehook_upgrade/patches/p1.diff', 'sha': 'abc',
                                    'size': len(patch_text), 'download_url': 'https://raw/p1.diff'}])
            if 'releases/latest' in url:
                return json.dumps({'tag_name': 'v9.9.9', 'name': 'new', 'body': 'notes',
                                   'published_at': '2027-01-02T00:00:00Z',
                                   'html_url': 'https://github.com/ikkjz/tamper-guard/releases/tag/v9.9.9'})
            if url == 'https://raw/p1.diff':
                return patch_text
            raise RuntimeError('unexpected url ' + url)
        ou._http_get = fake_get
        items = ou.list_patches(self.core.config)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['sha256'], hashlib.sha256(patch_text.encode()).hexdigest())
        info = ou.check_update(self.core.config, core_mod=self.core)
        self.assertEqual(info['ref'], 'v9.9.9')
        self.assertTrue(info['update_available'])
        r = self.api.apply_online_patch({'path': items[0]['path'], 'name': 'p1.diff', 'sha256': items[0]['sha256']})
        self.assertTrue(r['status'], r['msg'])
        self.assertIn('# from github', open(os.path.join(self.plugin, 'tg_core.py'), encoding='utf-8').read())
        bad = self.api.apply_online_patch({'content': patch_text, 'sha256': 'wrong'})
        self.assertFalse(bad['status'])
        self.assertEqual(self.api.get_online_logs({'type': 'patch'})['total'], 1)

    def test_integration_script_full_stack_and_rollback(self):
        target = os.path.join(self.tmp, 'full')
        shutil.copytree(os.path.join(ROOT, 'tamper_guard'), target)
        for script in ('apply_upgrade.py', 'apply_dbg_upgrade.py', 'apply_mail_upgrade.py', 'apply_online_upgrade.py'):
            r = subprocess.run([sys.executable, os.path.join(UPGRADE, script), '--target', target],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, script + ': ' + r.stdout + r.stderr)
        main_src = open(os.path.join(target, 'tamper_guard_main.py'), encoding='utf-8').read()
        for mixin in ('PrehookApiMixin', 'DbGuardApiMixin', 'MailNotifyApiMixin', 'OnlineCenterApiMixin'):
            self.assertIn(mixin, main_src)
        idx = open(os.path.join(target, 'index.html'), encoding='utf-8').read()
        self.assertIn('data-tab="online"', idx)
        self.assertIn('static/js/online.js', idx)
        self.assertIn('static/css/online.css', idx)
        r = subprocess.run([sys.executable, os.path.join(UPGRADE, 'apply_online_upgrade.py'),
                            '--target', target, '--dry-run'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        baks = [d for d in os.listdir(os.path.dirname(target)) if d.startswith('tamper_guard_online_backup_')]
        self.assertEqual(len(baks), 1)
        before_rb = open(os.path.join(target, 'tamper_guard_main.py'), encoding='utf-8').read()
        r = subprocess.run([sys.executable, os.path.join(UPGRADE, 'apply_online_upgrade.py'),
                            '--target', target, '--rollback', os.path.join(os.path.dirname(target), baks[0])],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('OnlineCenterApiMixin', open(os.path.join(target, 'tamper_guard_main.py'), encoding='utf-8').read())
        self.assertIn('MailNotifyApiMixin', open(os.path.join(target, 'tamper_guard_main.py'), encoding='utf-8').read())
        self.assertFalse(os.path.exists(os.path.join(target, 'online_update.py')))
        self.assertNotEqual(before_rb, open(os.path.join(target, 'tamper_guard_main.py'), encoding='utf-8').read())


if __name__ == '__main__':
    unittest.main()
