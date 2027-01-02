# -*- coding: utf-8 -*-
"""Tamper Guard 邮件通知模块（纯 Python 标准库）。

设计要点：
1. 统一挂在 tg_core.notify_alert 上，因此文件篡改恢复、eBPF/AppArmor 前置拦截、
   MySQL/PG SQL 拦截、数据库基线恢复、守护异常都会自动发邮件，无需各自重复实现。
2. 配置存 config.json 的 mail_* 键（受原插件 HMAC 签名保护），SMTP 密码使用
   Encrypt-then-MAC 加密后存 mail_pass_enc，接口与日志绝不返回明文或密文。
3. 级别过滤 + 全局最小发送间隔节流，避免批量篡改时把邮箱塞爆。
4. 每次发送（成功/失败）落入增量表 mail_notify_logs，面板可查发送记录。
"""

import base64
import hashlib
import hmac
import os
import re
import smtplib
import socket
import ssl
import threading
import time

from email.header import Header
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid

LEVEL_RANK = {'low': 0, 'info': 0, 'medium': 1, 'warn': 1, 'high': 2, 'critical': 3}
SECURITY_OPTIONS = ('ssl', 'starttls', 'none')
PRESETS = [
    {'name': 'QQ 邮箱', 'host': 'smtp.qq.com', 'port': 465, 'security': 'ssl',
     'note': '需在 QQ 邮箱设置中开启 SMTP 并使用 16 位授权码（非登录密码）'},
    {'name': '163 / 126 邮箱', 'host': 'smtp.163.com', 'port': 465, 'security': 'ssl',
     'note': '需在网易邮箱开启 SMTP 服务并使用授权码'},
    {'name': '腾讯企业邮', 'host': 'smtp.exmail.qq.com', 'port': 465, 'security': 'ssl',
     'note': '使用企业邮箱账号与密码/客户端专用密码'},
    {'name': 'Gmail', 'host': 'smtp.gmail.com', 'port': 587, 'security': 'starttls',
     'note': '需开启两步验证并使用应用专用密码'},
    {'name': '本地 Postfix / Sendmail', 'host': '127.0.0.1', 'port': 25, 'security': 'none',
     'note': '服务器已装 MTA 时可直接走本机投递，无需账号密码'},
]

MAIL_LOG_SCHEMA = """
CREATE TABLE IF NOT EXISTS mail_notify_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    level TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    recipients TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_mail_notify_ts ON mail_notify_logs(ts);
"""

_EMAIL_RE = re.compile(r'^[^@\s<>;,]+@[^@\s<>;,]+\.[^@\s<>;,]+$')
_LOCK = threading.Lock()
_LAST_SEND = {}


def default_mail_config():
    return {
        'mail_enabled': False,
        'mail_host': '',
        'mail_port': 465,
        'mail_security': 'ssl',
        'mail_user': '',
        'mail_pass_enc': '',
        'mail_from': '',
        'mail_to': '',
        'mail_cc': '',
        'mail_subject_prefix': '[Tamper Guard 告警]',
        'mail_min_level': 'medium',
        'mail_min_interval': 300,
        'mail_verify_tls': True,
        'mail_timeout': 10,
    }


def merge_mail_config(cfg):
    out = default_mail_config()
    if isinstance(cfg, dict):
        for k in out:
            if k in cfg and cfg[k] is not None:
                out[k] = cfg[k]
    try:
        out['mail_port'] = int(out['mail_port'])
    except (TypeError, ValueError):
        out['mail_port'] = 465
    try:
        out['mail_min_interval'] = max(0, int(out['mail_min_interval']))
    except (TypeError, ValueError):
        out['mail_min_interval'] = 300
    try:
        out['mail_timeout'] = max(2, min(30, int(out['mail_timeout'])))
    except (TypeError, ValueError):
        out['mail_timeout'] = 10
    if str(out['mail_security']).lower() not in SECURITY_OPTIONS:
        out['mail_security'] = 'ssl'
    return out


def apply_defaults_to_config(cfg):
    """供 default_config() 调用，把邮件默认键补齐。"""
    if isinstance(cfg, dict):
        for k, v in default_mail_config().items():
            cfg.setdefault(k, v)
    return cfg


# ---------------------------------------------------------------------------
# 密码加密（基于机器密钥，Encrypt-then-MAC，与 db_guard.SecretBox 域分离）
# ---------------------------------------------------------------------------

def _machine_key(core_mod=None):
    if core_mod is not None:
        try:
            k = core_mod.read_key()
            if k:
                return k.encode('utf-8') if isinstance(k, str) else k
        except Exception:
            pass
    try:
        import tg_core as _core
        k = _core.read_key()
        if k:
            return k.encode('utf-8') if isinstance(k, str) else k
    except Exception:
        pass
    return None


def _keystream(enc_key, nonce, length):
    out = bytearray()
    ctr = 0
    while len(out) < length:
        out.extend(hmac.new(enc_key, nonce + str(ctr).encode('ascii'), hashlib.sha256).digest())
        ctr += 1
    return bytes(out[:length])


def encrypt_password(plain, core_mod=None):
    if not plain:
        return ''
    key = _machine_key(core_mod)
    if not key:
        raise RuntimeError('机器密钥不可用，无法安全保存 SMTP 密码')
    enc_key = hmac.new(key, b'tg-mail-enc-v1', hashlib.sha256).digest()
    mac_key = hmac.new(key, b'tg-mail-mac-v1', hashlib.sha256).digest()
    data = str(plain).encode('utf-8')
    nonce = os.urandom(16)
    ks = _keystream(enc_key, nonce, len(data))
    ct = bytes(a ^ b for a, b in zip(data, ks))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:16]
    return 'v1:' + base64.b64encode(nonce + tag + ct).decode('ascii')


def decrypt_password(token, core_mod=None):
    if not token:
        return ''
    if not str(token).startswith('v1:'):
        raise ValueError('未知的邮件密码密文格式')
    key = _machine_key(core_mod)
    if not key:
        raise RuntimeError('机器密钥不可用，无法解密 SMTP 密码')
    enc_key = hmac.new(key, b'tg-mail-enc-v1', hashlib.sha256).digest()
    mac_key = hmac.new(key, b'tg-mail-mac-v1', hashlib.sha256).digest()
    raw = base64.b64decode(str(token)[3:].encode('ascii'))
    if len(raw) < 32:
        raise ValueError('密文长度异常')
    nonce, tag, ct = raw[:16], raw[16:32], raw[32:]
    expect = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expect):
        raise ValueError('密文完整性校验失败（机器密钥不匹配或密文被篡改）')
    ks = _keystream(enc_key, nonce, len(ct))
    return bytes(a ^ b for a, b in zip(ct, ks)).decode('utf-8')


def mail_config_public(cfg):
    """返回前端可见配置，绝不返回密码明文或密文。"""
    out = merge_mail_config(cfg)
    out.pop('mail_pass_enc', None)
    out['has_password'] = bool((cfg or {}).get('mail_pass_enc'))
    return out


# ---------------------------------------------------------------------------
# 校验与发送
# ---------------------------------------------------------------------------

def parse_recipients(text):
    if not text:
        return []
    parts = re.split(r'[,;，；\s]+', str(text))
    seen, out = set(), []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if not _EMAIL_RE.match(p):
            raise ValueError('收件人邮箱格式不正确: %s' % p)
        low = p.lower()
        if low not in seen:
            seen.add(low)
            out.append(p)
    return out


def validate_mail_config(cfg, require_recipients=True):
    c = merge_mail_config(cfg)
    if not c['mail_host'] or not str(c['mail_host']).strip():
        raise ValueError('请填写 SMTP 服务器地址')
    if not (1 <= int(c['mail_port']) <= 65535):
        raise ValueError('SMTP 端口必须在 1~65535 之间')
    if c['mail_security'] not in SECURITY_OPTIONS:
        raise ValueError('加密方式仅支持 ssl / starttls / none')
    to = parse_recipients(c['mail_to'])
    cc = parse_recipients(c['mail_cc'])
    if require_recipients and not to:
        raise ValueError('请至少填写一个收件人邮箱')
    sender = str(c['mail_from'] or '').strip()
    if not sender and c['mail_user']:
        sender = str(c['mail_user']).strip()
    if sender and not _EMAIL_RE.match(sender):
        raise ValueError('发件人邮箱格式不正确: %s' % sender)
    return c, sender or '%s@%s' % (c['mail_user'] or 'tamper-guard', c['mail_host']), to, cc


def _smtp_context(cfg):
    ctx = ssl.create_default_context()
    if not cfg.get('mail_verify_tls', True):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def send_mail(cfg, subject, body, core_mod=None, override=None):
    """发送一封邮件，返回 (ok, msg)。SMTP 密码只在本函数内部短暂解密。"""
    merged = merge_mail_config(cfg)
    if override:
        merged.update(override)
    try:
        conf, sender, to, cc = validate_mail_config(merged, require_recipients=True)
    except Exception as e:
        return False, str(e)
    password = ''
    if conf.get('mail_pass_enc'):
        try:
            password = decrypt_password(conf['mail_pass_enc'], core_mod)
        except Exception as e:
            return False, 'SMTP 密码解密失败: %s' % e
    msg = MIMEText(body or '', 'plain', 'utf-8')
    msg['Subject'] = Header(str(subject or 'Tamper Guard 通知'), 'utf-8')
    msg['From'] = sender
    msg['To'] = ', '.join(to)
    if cc:
        msg['Cc'] = ', '.join(cc)
    msg['Date'] = formatdate(localtime=True)
    msg['Message-ID'] = make_msgid(domain='tamper-guard.local')
    smtp = None
    try:
        host = str(conf['mail_host']).strip()
        port = int(conf['mail_port'])
        timeout = int(conf['mail_timeout'])
        security = conf['mail_security']
        if security == 'ssl':
            smtp = smtplib.SMTP_SSL(host, port, timeout=timeout, context=_smtp_context(conf))
        else:
            smtp = smtplib.SMTP(host, port, timeout=timeout)
            smtp.ehlo()
            if security == 'starttls':
                smtp.starttls(context=_smtp_context(conf))
                smtp.ehlo()
        user = str(conf.get('mail_user') or '').strip()
        if user:
            smtp.login(user, password)
        refused = smtp.send_message(msg, from_addr=sender, to_addrs=to + cc)
        if refused and len(refused) == len(to) + len(cc):
            return False, '所有收件人均被 SMTP 服务器拒绝'
        return True, '邮件已发送至 %s' % ', '.join(to + cc)
    except Exception as e:
        return False, '%s: %s' % (type(e).__name__, e)
    finally:
        if smtp is not None:
            try:
                smtp.quit()
            except Exception:
                try:
                    smtp.close()
                except Exception:
                    pass


def migrate_mail_notify(con):
    for stmt in MAIL_LOG_SCHEMA.strip().split(';'):
        s = stmt.strip()
        if s:
            con.execute(s)
    con.commit()


def _log_result(cfg, level, action, path, subject, recipients, ok, err, core_mod=None):
    try:
        cm = core_mod
        if cm is None:
            import tg_core as cm
        con = cm.get_db()
        try:
            migrate_mail_notify(con)
            con.execute(
                'INSERT INTO mail_notify_logs(ts, level, action, path, subject, recipients, status, error) '
                'VALUES(?,?,?,?,?,?,?,?)',
                (int(time.time()), str(level or '')[:20], str(action or '')[:120],
                 str(path or '')[:500], str(subject or '')[:300], str(recipients or '')[:500],
                 'ok' if ok else 'failed', str(err or '')[:500]))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def notify_mail(cfg, path, action, detail, level, core_mod=None):
    """由 tg_core.notify_alert 调用；按级别过滤 + 全局最小间隔节流 + 落发送日志。"""
    c = merge_mail_config(cfg)
    if not c.get('mail_enabled'):
        return False, 'disabled'
    rank = LEVEL_RANK.get(str(level or '').lower(), 0)
    min_rank = LEVEL_RANK.get(str(c.get('mail_min_level') or 'medium').lower(), 1)
    if rank < min_rank:
        return False, 'level_filtered'
    key = (str(c.get('mail_host') or ''), str(c.get('mail_to') or ''))
    interval = int(c.get('mail_min_interval') or 0)
    now = time.time()
    with _LOCK:
        last = _LAST_SEND.get(key, 0)
        if interval > 0 and now - last < interval:
            return False, 'throttled'
        _LAST_SEND[key] = now
    subject = '%s %s · %s · %s' % (
        str(c.get('mail_subject_prefix') or '[Tamper Guard 告警]').strip(),
        str(level or 'info').upper(),
        str(action or '文件篡改')[:60],
        socket.gethostname())
    body = (
        'Tamper Guard 安全告警\n'
        '========================================\n'
        '主机     : %s\n'
        '时间     : %s\n'
        '级别     : %s\n'
        '动作     : %s\n'
        '路径     : %s\n'
        '详情     : %s\n'
        '========================================\n'
        '请登录宝塔面板 → 服务器防篡改，查看完整告警与处理记录。\n'
    ) % (socket.gethostname(), time.strftime('%Y-%m-%d %H:%M:%S'),
         str(level or 'info').upper(), action or '', path or '', str(detail or '')[:1500])
    ok, msg = send_mail(c, subject, body, core_mod=core_mod)
    _log_result(c, level, action, path, subject, c.get('mail_to'), ok, '' if ok else msg, core_mod)
    return ok, msg


def test_mail(cfg, core_mod=None, override=None):
    """面板「测试发送」：不受启用开关、级别过滤与节流限制。"""
    c = merge_mail_config(cfg)
    if override:
        c.update(override)
    subject = '%s 测试邮件 · %s' % (
        str(c.get('mail_subject_prefix') or '[Tamper Guard 告警]').strip(), socket.gethostname())
    body = (
        '这是一条来自 Tamper Guard 的测试邮件。\n'
        '主机: %s\n时间: %s\n\n'
        '收到本邮件说明 SMTP 配置正确；网站文件、前置拦截或数据库发生篡改时将第一时间通知你。\n'
    ) % (socket.gethostname(), time.strftime('%Y-%m-%d %H:%M:%S'))
    ok, msg = send_mail(c, subject, body, core_mod=core_mod)
    _log_result(c, 'test', '测试邮件', 'panel://test', subject, c.get('mail_to'), ok, '' if ok else msg, core_mod)
    return ok, msg
