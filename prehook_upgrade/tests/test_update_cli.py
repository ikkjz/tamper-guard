# -*- coding: utf-8 -*-
"""面板更新指令（update_cli.py / update.sh / tg_ctl.py update）测试。"""
import base64
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
UPGRADE = os.path.dirname(HERE)
ROOT = os.path.dirname(UPGRADE)
for p in (UPGRADE, os.path.join(ROOT, 'tamper_guard'), ROOT):
    if p not in sys.path:
        sys.path.insert(0, p)

import online_update as ou
import update_cli
from test_online_center import FakeCore


class UpdateCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='tg_update_cli_')
        self.plugin = os.path.join(self.tmp, 'tamper_guard')
        shutil.copytree(os.path.join(ROOT, 'tamper_guard'), self.plugin)
        for mod in ('update_cli.py', 'online_update.py'):
            shutil.copyfile(os.path.join(UPGRADE, mod), os.path.join(self.plugin, mod))
        self.core = FakeCore(self.tmp, self.plugin)
        self._orig_core = update_cli._core
        self._orig_http_get = ou._http_get
        update_cli._core = lambda: self.core

    def tearDown(self):
        update_cli._core = self._orig_core
        ou._http_get = self._orig_http_get
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = update_cli.main(argv)
        return rc, buf.getvalue()

    def test_privacy_gate_and_accept(self):
        rc, out = self._run(['check', '--json'])
        self.assertEqual(rc, update_cli.EXIT_NEED_PRIVACY)
        data = json.loads(out)
        self.assertTrue(data['need_privacy'])
        self.assertIn('privacy', data)

        rc, out = self._run(['privacy'])
        self.assertEqual(rc, 0)
        self.assertIn('尚未同意', out)

        rc, out = self._run(['privacy', '--accept', '--json'])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)['privacy']['accepted'])
        self.assertTrue(any(a[0] == 'privacy_accept' for a in self.core.audit))

        def offline(*a, **k):
            raise RuntimeError('offline test')
        ou._http_get = offline
        rc, out = self._run(['check', '--json', '--accept-privacy'])
        self.assertNotEqual(rc, update_cli.EXIT_NEED_PRIVACY)  # 门禁已放行
        self.assertNotIn('need_privacy', json.loads(out))

    def test_check_and_list_patches_mocked(self):
        ou.accept_privacy(self.core)
        patch_text = ('--- a/tg_core.py\n+++ b/tg_core.py\n'
                      '@@ -1,2 +1,3 @@\n'
                      ' # -*- coding: utf-8 -*-\n'
                      '+# patched by update_cli\n'
                      ' """\n')
        sha = hashlib.sha256(patch_text.encode('utf-8')).hexdigest()

        def fake_get(url, cfg=None, timeout=20):
            if 'releases/latest' in url:
                raise Exception('no release')
            if 'commits/main' in url:
                return json.dumps({'sha': 'abcdef1234567890',
                                   'commit': {'message': 'feat: test',
                                              'committer': {'date': '2027-01-02T00:00:00Z'}}})
            if 'contents/prehook_upgrade/patches/?ref=' in url:
                return json.dumps([{'type': 'file', 'name': 'p1.diff',
                                    'path': 'prehook_upgrade/patches/p1.diff',
                                    'sha': 'abc', 'size': len(patch_text),
                                    'download_url': 'https://raw/p1.diff'}])
            if 'contents/prehook_upgrade/patches/p1.diff?ref=' in url:
                return json.dumps({'encoding': 'base64',
                                   'content': base64.b64encode(patch_text.encode('utf-8')).decode('ascii')})
            if url == 'https://raw/p1.diff':
                return patch_text
            raise RuntimeError('unexpected url ' + url)

        ou._http_get = fake_get
        rc, out = self._run(['check', '--json'])
        self.assertEqual(rc, 0)
        info = json.loads(out)
        self.assertEqual(info['remote_sha'], 'abcdef123456')
        self.assertNotIn('online_token_enc', json.dumps(info))

        rc, out = self._run(['list-patches', '--json'])
        self.assertEqual(rc, 0)
        items = json.loads(out)['items']
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]['sha256'], sha)

        rc, out = self._run(['patch', 'prehook_upgrade/patches/p1.diff', '--sha256', 'deadbeef', '--json'])
        self.assertEqual(rc, 1)
        self.assertIn('SHA256', json.loads(out)['msg'])

        rc, out = self._run(['patch', 'prehook_upgrade/patches/p1.diff', '--sha256', sha, '--dry-run', '--json'])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)['changed'], ['tg_core.py'])
        self.assertNotIn('# patched by update_cli', open(os.path.join(self.plugin, 'tg_core.py'), encoding='utf-8').read())

        rc, out = self._run(['patch', 'prehook_upgrade/patches/p1.diff', '--sha256', sha, '--no-restart', '--json'])
        self.assertEqual(rc, 0)
        res = json.loads(out)
        self.assertIn('# patched by update_cli', open(os.path.join(self.plugin, 'tg_core.py'), encoding='utf-8').read())

        rc, out = self._run(['rollback', '--patch-backup', res['backup_dir'], '--no-restart', '--json'])
        self.assertEqual(rc, 0)
        self.assertNotIn('# patched by update_cli', open(os.path.join(self.plugin, 'tg_core.py'), encoding='utf-8').read())

    def test_update_dry_run_and_rollback_backup(self):
        ou.accept_privacy(self.core)
        ou._http_get = lambda url, cfg=None, timeout=20: json.dumps({'tag_name': 'v9.9.9'})

        rc, out = self._run(['update', '--dry-run', '--json'])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)['ok'])

        rc, out = self._run(['rollback', '--json'])
        self.assertEqual(rc, 1)
        self.assertIn('未找到', json.loads(out)['msg'])

        # 造一个真实备份包并验证 rollback 可使用
        data_dir = os.path.join(self.tmp, 'data', 'backups')
        os.makedirs(data_dir, exist_ok=True)
        bp = os.path.join(data_dir, 'online_update_20270102.tar.gz')
        with tarfile.open(bp, 'w:gz') as tf:
            tf.add(self.plugin, arcname='tamper_guard')
        rc, out = self._run(['rollback', '--backup', bp, '--no-restart', '--json'])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)['ok'])

    def test_tg_ctl_update_forwarding(self):
        ctl = os.path.join(self.plugin, 'tg_ctl.py')
        env = dict(os.environ)
        env['TG_DATA_DIR'] = os.path.join(self.tmp, 'data')
        r = subprocess.run([sys.executable, ctl, 'update', 'privacy', '--json'],
                           capture_output=True, text=True, env=env, cwd=self.plugin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertFalse(json.loads(r.stdout)['privacy']['accepted'])

        r = subprocess.run([sys.executable, ctl, 'update', 'privacy', '--accept', '--json'],
                           capture_output=True, text=True, env=env, cwd=self.plugin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)['privacy']['accepted'])

        r = subprocess.run([sys.executable, ctl, 'update', '--check', '--json'],
                           capture_output=True, text=True, env=env, cwd=self.plugin)
        self.assertNotEqual(r.returncode, 2, r.stderr)  # --check 映射为 check，门禁已通过
        self.assertNotIn('need_privacy', json.loads(r.stdout))

    def test_update_sh_syntax_and_help(self):
        sh = os.path.join(ROOT, 'update.sh')
        self.assertTrue(os.path.isfile(sh))
        r = subprocess.run(['bash', '-n', sh], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run(['bash', sh, '--help'], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('tg_ctl.py update', r.stdout)
        self.assertIn('--check', r.stdout)


if __name__ == '__main__':
    unittest.main()
