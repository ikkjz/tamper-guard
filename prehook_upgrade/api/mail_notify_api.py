# -*- coding: utf-8 -*-
"""邮件通知面板 API 片段（MailNotifyApiMixin）。

直接混入 tamper_guard_main 即可，零新增数据库表依赖（mail_notify_logs 由模块幂等创建）。
所有接口返回 {'status': bool, 'msg': str, ...}；绝不回传 SMTP 密码明文或密文。
"""
import time

import mail_notify

_CORE_OVERRIDE = None


def _core():
    if _CORE_OVERRIDE is not None:
        return _CORE_OVERRIDE
    import tg_core
    return tg_core


class MailNotifyApiMixin(object):

    # ---- 配置与预设 --------------------------------------------------------

    def get_mail_config(self, args):
        try:
            core = _core()
            cfg = core.load_config()
            con = core.get_db()
            try:
                mail_notify.migrate_mail_notify(con)
                stats = {
                    'total': con.execute('select count(*) c from mail_notify_logs').fetchone()['c'],
                    'ok': con.execute("select count(*) c from mail_notify_logs where status='ok'").fetchone()['c'],
                    'failed': con.execute("select count(*) c from mail_notify_logs where status='failed'").fetchone()['c'],
                }
            finally:
                con.close()
            return {'status': True, 'msg': 'ok',
                    'config': mail_notify.mail_config_public(cfg),
                    'presets': mail_notify.PRESETS,
                    'stats': stats}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def get_mail_presets(self, args):
        return {'status': True, 'msg': 'ok', 'presets': mail_notify.PRESETS}

    def save_mail_config(self, args):
        try:
            core = _core()
            cfg = core.load_config()
            new = dict(cfg)
            mail_notify.mail_config_public(cfg)

            bool_map = {
                'mail_enabled': 'mail_enabled',
                'mail_verify_tls': 'mail_verify_tls',
            }
            for k, target in bool_map.items():
                if k in args:
                    v = args.get(k)
                    new[target] = bool(v) if not isinstance(v, str) else str(v).strip().lower() in ('1', 'true', 'yes', 'on')

            str_map = {
                'mail_host': ('mail_host', 200),
                'mail_security': ('mail_security', 16),
                'mail_user': ('mail_user', 200),
                'mail_from': ('mail_from', 200),
                'mail_to': ('mail_to', 1000),
                'mail_cc': ('mail_cc', 1000),
                'mail_subject_prefix': ('mail_subject_prefix', 120),
                'mail_min_level': ('mail_min_level', 16),
            }
            for k, (target, limit) in str_map.items():
                if k in args:
                    new[target] = str(args.get(k) or '').strip()[:limit]

            for k, lo, hi in (('mail_port', 1, 65535), ('mail_min_interval', 0, 86400), ('mail_timeout', 2, 30)):
                if k in args and str(args.get(k) or '').strip() != '':
                    try:
                        new[k] = max(lo, min(hi, int(args.get(k))))
                    except (TypeError, ValueError):
                        return {'status': False, 'msg': k + ' 必须是整数'}

            # 密码：明文传入即加密；clear_password 显式清空；不传则保持原密文
            if str(args.get('clear_password') or '').strip().lower() in ('1', 'true', 'yes'):
                new['mail_pass_enc'] = ''
            elif str(args.get('mail_password') or ''):
                new['mail_pass_enc'] = mail_notify.encrypt_password(args.get('mail_password'), core_mod=core)

            merged = mail_notify.merge_mail_config(new)
            for k, v in merged.items():
                new[k] = v
            mail_notify.validate_mail_config(new, require_recipients=bool(new.get('mail_enabled')))

            core.save_config(new)
            try:
                con = core.get_db()
                try:
                    core.audit_append(con, 'config_change', core.CONFIG_PATH,
                                      '邮件通知配置变更（enabled=%s, host=%s, to=%s）' % (
                                          new['mail_enabled'], new['mail_host'], new['mail_to']), 'panel')
                finally:
                    con.close()
            except Exception:
                pass
            return {'status': True, 'msg': '邮件通知设置已保存，实时防护将在 2 秒内自动加载新配置',
                    'config': mail_notify.mail_config_public(new)}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def test_mail_notify(self, args):
        try:
            core = _core()
            cfg = core.load_config()
            override = {}
            for k in ('mail_host', 'mail_security', 'mail_user', 'mail_from', 'mail_to', 'mail_cc',
                      'mail_subject_prefix', 'mail_port', 'mail_timeout', 'mail_verify_tls'):
                if k in args and str(args.get(k) or '').strip() != '':
                    override[k] = args.get(k)
            if str(args.get('mail_password') or ''):
                override['mail_pass_enc'] = mail_notify.encrypt_password(args.get('mail_password'), core_mod=core)
            ok, msg = mail_notify.test_mail(cfg, core_mod=core, override=override or None)
            return {'status': True, 'msg': msg} if ok else {'status': False, 'msg': msg}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    # ---- 发送日志 ----------------------------------------------------------

    def get_mail_logs(self, args):
        try:
            core = _core()
            con = core.get_db()
            try:
                mail_notify.migrate_mail_notify(con)
                where, params = [], []
                st = str(args.get('status') or '').strip()
                if st in ('ok', 'failed'):
                    where.append('status=?')
                    params.append(st)
                elif st == 'test':
                    where.append("level='test'")
                kw = str(args.get('keyword') or '').strip()
                if kw:
                    where.append('(path like ? or action like ? or subject like ? or error like ?)')
                    like = '%' + kw[:100] + '%'
                    params.extend([like, like, like, like])
                clause = (' where ' + ' and '.join(where)) if where else ''
                total = con.execute('select count(*) c from mail_notify_logs' + clause, params).fetchone()['c']
                try:
                    page = max(1, int(args.get('page') or 1))
                    size = max(1, min(200, int(args.get('size') or 20)))
                except (TypeError, ValueError):
                    page, size = 1, 20
                rows = con.execute(
                    'select * from mail_notify_logs' + clause + ' order by id desc limit ? offset ?',
                    params + [size, (page - 1) * size]).fetchall()
                return {'status': True, 'msg': 'ok', 'total': total,
                        'logs': [dict(r) for r in rows], 'page': page, 'size': size}
            finally:
                con.close()
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def clear_mail_logs(self, args):
        try:
            core = _core()
            con = core.get_db()
            try:
                mail_notify.migrate_mail_notify(con)
                con.execute('delete from mail_notify_logs')
                con.commit()
            finally:
                con.close()
            return {'status': True, 'msg': '发送日志已清空'}
        except Exception as e:
            return {'status': False, 'msg': str(e)}
