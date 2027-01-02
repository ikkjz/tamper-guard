# -*- coding: utf-8 -*-
"""邮件通知模块测试：真实本地 SMTP 假服务器 + 加密/脱敏/节流/API/告警接入。"""
import os
import socket
from email import header as email_header, parser as email_parser
import sqlite3
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
UPGRADE = os.path.dirname(HERE)
ROOT = os.path.dirname(UPGRADE)
sys.path.insert(0, UPGRADE)
sys.path.insert(0, os.path.join(UPGRADE, 'api'))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, 'tamper_guard'))

import mail_notify
import mail_notify_api


class FakeSmtpServer(object):
    """最小 SMTP 服务端，真实 socket 收信，用于验证邮件内容确实投递成功。"""

    def __init__(self):
        self.messages = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(5)
        self.sock.settimeout(0.3)
        self.port = self.sock.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while self.running:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn:
            f = conn.makefile('rwb')
            f.write(b'220 fake.smtp.local ESMTP\r\n')
            f.flush()
            in_data = False
            buf = []
            while True:
                line = f.readline()
                if not line:
                    break
                if in_data:
                    if line.strip() == b'.':
                        in_data = False
                        self.messages.append(b'\n'.join(buf).decode('utf-8', 'replace'))
                        f.write(b'250 OK queued\r\n')
                        f.flush()
                    else:
                        if line.startswith(b'..'):
                            line = line[1:]
                        buf.append(line.rstrip(b'\r\n'))
                    continue
                up = line.upper()
                if up.startswith(b'EHLO') or up.startswith(b'HELO'):
                    f.write(b'250-fake.smtp.local\r\n250 AUTH PLAIN LOGIN\r\n')
                elif up.startswith(b'AUTH'):
                    f.write(b'235 Authentication successful\r\n')
                elif up.startswith(b'MAIL FROM') or up.startswith(b'RCPT TO'):
                    f.write(b'250 OK\r\n')
                elif up.startswith(b'DATA'):
                    in_data = True
                    buf = []
                    f.write(b'354 End data with <CR><LF>.<CR><LF>\r\n')
                elif up.startswith(b'QUIT'):
                    f.write(b'221 Bye\r\n')
                    break
                else:
                    f.write(b'250 OK\r\n')
                f.flush()

    def close(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


class FakeCore(object):
    def __init__(self, tmp):
        self.key = 'test-machine-key-0123456789'
        self.db_path = os.path.join(tmp, 'guard.db')
        self.CONFIG_PATH = os.path.join(tmp, 'config.json')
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

    def audit_append(self, con, action, path, detail, source):
        self.audit.append((action, path, detail, source))


class MailNotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='tg_mail_ut_')
        self.core = FakeCore(self.tmp)
        self.api = mail_notify_api.MailNotifyApiMixin()
        mail_notify_api._CORE_OVERRIDE = self.core
        mail_notify._LAST_SEND.clear()
        self.smtp = FakeSmtpServer()
        self.cfg = {
            'mail_enabled': True,
            'mail_host': '127.0.0.1',
            'mail_port': self.smtp.port,
            'mail_security': 'none',
            'mail_user': 'sender@example.com',
            'mail_from': 'sender@example.com',
            'mail_to': 'admin@example.com, ops@example.com',
            'mail_cc': '',
            'mail_subject_prefix': '[Tamper Guard 告警]',
            'mail_min_level': 'medium',
            'mail_min_interval': 0,
            'mail_verify_tls': True,
            'mail_timeout': 5,
        }
        self.cfg['mail_pass_enc'] = mail_notify.encrypt_password('app-secret', self.core)

    def tearDown(self):
        self.smtp.close()

    def test_real_smtp_send_and_content(self):
        ok, msg = mail_notify.test_mail(self.cfg, core_mod=self.core)
        self.assertTrue(ok, msg)
        self.assertEqual(len(self.smtp.messages), 1)
        raw = self.smtp.messages[0]
        msg = email_parser.BytesParser().parsebytes(raw.encode('utf-8'))
        subject = email_header.decode_header(msg['Subject'])
        subject = ''.join((s.decode(enc or 'utf-8', 'replace') if isinstance(s, bytes) else s) for s, enc in subject)
        body = msg.get_payload(decode=True).decode('utf-8', 'replace')
        self.assertIn('测试邮件', subject)
        self.assertIn('admin@example.com, ops@example.com', msg['To'])
        self.assertIn('收到本邮件说明 SMTP 配置正确', body)

    def test_password_encryption_and_public_sanitization(self):
        tok = self.cfg['mail_pass_enc']
        self.assertTrue(tok.startswith('v1:'))
        self.assertEqual(mail_notify.decrypt_password(tok, self.core), 'app-secret')
        self.core.key = 'different-key'
        with self.assertRaises(ValueError):
            mail_notify.decrypt_password(tok, self.core)
        self.core.key = 'test-machine-key-0123456789'
        pub = mail_notify.mail_config_public(self.cfg)
        self.assertTrue(pub['has_password'])
        self.assertNotIn('mail_pass_enc', pub)
        self.assertNotIn('app-secret', str(pub))
        self.assertNotIn(tok, str(pub))

    def test_level_filter_and_throttle(self):
        self.cfg['mail_min_interval'] = 300
        ok, why = mail_notify.notify_mail(self.cfg, '/www/a.php', '低危事件', 'x', 'low', self.core)
        self.assertFalse(ok)
        self.assertEqual(why, 'level_filtered')
        self.assertEqual(len(self.smtp.messages), 0)
        ok, why = mail_notify.notify_mail(self.cfg, '/www/a.php', '篡改自动恢复', 'SHA256 不匹配', 'high', self.core)
        self.assertTrue(ok, why)
        ok, why = mail_notify.notify_mail(self.cfg, '/www/b.php', '数据库SQL拦截', 'DROP TABLE', 'high', self.core)
        self.assertFalse(ok)
        self.assertEqual(why, 'throttled')
        self.assertEqual(len(self.smtp.messages), 1)
        con = self.core.get_db()
        try:
            rows = con.execute('select * from mail_notify_logs').fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]['status'], 'ok')
            self.assertEqual(rows[0]['action'], '篡改自动恢复')
        finally:
            con.close()

    def test_recipients_and_config_validation(self):
        self.assertEqual(mail_notify.parse_recipients('a@x.com; b@x.com, a@x.com'), ['a@x.com', 'b@x.com'])
        with self.assertRaises(ValueError):
            mail_notify.parse_recipients('not-an-email')
        with self.assertRaises(ValueError):
            mail_notify.validate_mail_config({'mail_host': '', 'mail_to': 'a@x.com'})
        c, sender, to, cc = mail_notify.validate_mail_config(self.cfg)
        self.assertEqual(to, ['admin@example.com', 'ops@example.com'])
        self.assertEqual(sender, 'sender@example.com')

    def test_api_full_flow_and_no_password_leak(self):
        self.core.config = dict(self.cfg)
        r = self.api.get_mail_config({})
        self.assertTrue(r['status'])
        self.assertNotIn('mail_pass_enc', r['config'])
        self.assertTrue(r['config']['has_password'])
        r = self.api.save_mail_config({'mail_enabled': True, 'mail_to': 'new@example.com',
                                       'mail_password': 'new-app-secret', 'mail_min_interval': 60})
        self.assertTrue(r['status'], r['msg'])
        self.assertNotIn('mail_pass_enc', r['config'])
        self.assertEqual(mail_notify.decrypt_password(self.core.config['mail_pass_enc'], self.core), 'new-app-secret')
        self.assertEqual(self.core.config['mail_to'], 'new@example.com')
        r = self.api.test_mail_notify({})
        self.assertTrue(r['status'], r['msg'])
        self.assertEqual(len(self.smtp.messages), 1)
        r = self.api.get_mail_logs({'status': 'test'})
        self.assertTrue(r['status'])
        self.assertEqual(r['total'], 1)
        self.assertEqual(r['logs'][0]['status'], 'ok')
        r = self.api.clear_mail_logs({})
        self.assertTrue(r['status'])
        self.assertEqual(self.api.get_mail_logs({})['total'], 0)
        bad = self.api.save_mail_config({'mail_to': 'broken-email'})
        self.assertFalse(bad['status'])

    def test_tg_core_notify_alert_hook_present(self):
        src = open(os.path.join(ROOT, 'tamper_guard', 'tg_core.py'), encoding='utf-8').read()
        # 未打补丁的原插件不含邮件钩子；集成后 apply_mail_upgrade.py 会加入这段调用
        self.assertIn('def notify_alert(cfg, path, action, detail, level):', src)
        tf = open(os.path.join(UPGRADE, 'apply_mail_upgrade.py'), encoding='utf-8').read()
        self.assertIn('mail_notify.notify_mail(', tf)


if __name__ == '__main__':
    unittest.main()
