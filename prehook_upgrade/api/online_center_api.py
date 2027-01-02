# -*- coding: utf-8 -*-
"""在线补丁 / 在线更新 / 隐私协议面板 API 片段（OnlineCenterApiMixin）。

混入 tamper_guard_main 即可；所有对外网络请求均要求先同意隐私协议。
"""
import hashlib
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import online_update as ou

_CORE_OVERRIDE = None


def _core():
    if _CORE_OVERRIDE is not None:
        return _CORE_OVERRIDE
    import tg_core
    return tg_core


def _privacy_ok(core):
    return ou.privacy_state(core).get('accepted', False)


class OnlineCenterApiMixin(object):

    # ---- 隐私协议 ----------------------------------------------------------

    def get_privacy_state(self, args):
        try:
            return {'status': True, 'msg': 'ok', 'privacy': ou.privacy_state(_core())}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def accept_privacy(self, args):
        try:
            ok, msg = ou.accept_privacy(_core(), args.get('version'))
            return {'status': ok, 'msg': msg, 'privacy': ou.privacy_state(_core())}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    # ---- 配置与状态 --------------------------------------------------------

    def get_online_config(self, args):
        try:
            core = _core()
            cfg = ou.merge_online_config(core.load_config())
            con = core.get_db()
            try:
                ou.migrate_online(con)
                patch_total = con.execute('select count(*) c from online_patch_logs').fetchone()['c']
                update_total = con.execute('select count(*) c from online_update_logs').fetchone()['c']
                last_backup = con.execute(
                    "select backup_path, ts from online_update_logs where action='update' and status='ok' "
                    'order by id desc limit 1').fetchone()
            finally:
                con.close()
            return {
                'status': True, 'msg': 'ok',
                'config': ou.online_config_public(cfg),
                'privacy': ou.privacy_state(core),
                'local_version': getattr(core, 'VERSION', ''),
                'stats': {'patch_logs': patch_total, 'update_logs': update_total,
                          'last_backup': last_backup['backup_path'] if last_backup else '',
                          'last_backup_at': last_backup['ts'] if last_backup else 0},
            }
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def save_online_config(self, args):
        try:
            core = _core()
            cfg = core.load_config()
            new = dict(cfg)
            for k in ('online_enabled', 'online_auto_check'):
                if k in args:
                    v = args.get(k)
                    new[k] = bool(v) if not isinstance(v, str) else str(v).strip().lower() in ('1', 'true', 'yes', 'on')
            for k, limit in (('online_repo', 120), ('online_branch', 120), ('online_patch_dir', 240)):
                if k in args:
                    new[k] = str(args.get(k) or '').strip()[:limit]
            if str(args.get('clear_token') or '').strip().lower() in ('1', 'true', 'yes'):
                new['online_token_enc'] = ''
            elif str(args.get('online_token') or ''):
                new['online_token_enc'] = ou.encrypt_token(args.get('online_token'), core)
            merged = ou.merge_online_config(new)
            for k, v in merged.items():
                new[k] = v
            ou.validate_repo(new['online_repo'])
            ou.validate_rel_path(new['online_branch'])
            ou.validate_rel_path(new['online_patch_dir'], allow_empty=True)
            if not new['online_enabled']:
                # 关闭在线功能时仍需保留配置，便于再次开启
                pass
            core.save_config(new)
            try:
                con = core.get_db()
                try:
                    core.audit_append(con, 'config_change', core.CONFIG_PATH,
                                      '在线中心配置变更（enabled=%s, repo=%s, patch_dir=%s）' % (
                                          new['online_enabled'], new['online_repo'], new['online_patch_dir']), 'panel')
                finally:
                    con.close()
            except Exception:
                pass
            return {'status': True, 'msg': '在线中心配置已保存', 'config': ou.online_config_public(new)}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    # ---- 在线补丁 ----------------------------------------------------------

    def list_online_patches(self, args):
        try:
            core = _core()
            if not _privacy_ok(core):
                return {'status': False, 'msg': '请先阅读并同意隐私协议后再使用在线补丁功能', 'need_privacy': True}
            cfg = ou.merge_online_config(core.load_config())
            if not cfg.get('online_enabled'):
                return {'status': False, 'msg': '在线功能已关闭，请先在下方启用'}
            items = ou.list_patches(cfg)
            return {'status': True, 'msg': 'ok', 'repo': cfg['online_repo'],
                    'patch_dir': cfg['online_patch_dir'], 'branch': cfg['online_branch'],
                    'patches': [{k: v for k, v in p.items() if k != 'content'} for p in items]}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def preview_online_patch(self, args):
        try:
            core = _core()
            if not _privacy_ok(core):
                return {'status': False, 'msg': '请先同意隐私协议', 'need_privacy': True}
            cfg = ou.merge_online_config(core.load_config())
            content = str(args.get('content') or '')
            if not content and args.get('path'):
                content = ou.get_patch_content(args.get('path'), cfg)
            res = ou.apply_patch_text(content, ou._plugin_dir(core), dry_run=True)
            return {'status': bool(res['ok']), 'msg': res['error'] or ('预检通过，将修改：' + ', '.join(res['changed'])),
                    'changed': res['changed'], 'preview': content[:8000]}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def apply_online_patch(self, args):
        try:
            core = _core()
            if not _privacy_ok(core):
                return {'status': False, 'msg': '请先同意隐私协议', 'need_privacy': True}
            cfg = ou.merge_online_config(core.load_config())
            name = str(args.get('name') or args.get('path') or 'manual.diff')[:200]
            content = str(args.get('content') or '')
            if not content and args.get('path'):
                content = ou.get_patch_content(args.get('path'), cfg)
            if not content:
                return {'status': False, 'msg': '补丁内容为空'}
            expect = str(args.get('sha256') or '').strip()
            if expect:
                actual = hashlib.sha256(content.encode('utf-8')).hexdigest()
                if expect.lower() != actual.lower():
                    return {'status': False, 'msg': '补丁 SHA256 校验不通过（远端内容已变化，请刷新列表）'}
            dry = str(args.get('dry_run') or '').strip().lower() in ('1', 'true', 'yes')
            res = ou.apply_patch_text(content, ou._plugin_dir(core), dry_run=dry)
            con = core.get_db()
            try:
                ou.migrate_online(con)
                ou.log_online(con, 'online_patch_logs', ts=int(time.time()), patch_name=name,
                              action='dry_run' if dry else 'apply',
                              status='ok' if res['ok'] else 'failed',
                              detail=(res['error'] or ', '.join(res['changed']))[:1900],
                              backup_dir=res.get('backup_dir', ''))
            finally:
                con.close()
            if not res['ok']:
                return {'status': False, 'msg': '补丁应用失败：' + res['error']}
            if dry:
                return {'status': True, 'msg': '预检通过，将修改：' + ', '.join(res['changed']), 'changed': res['changed']}
            extra = ou._resume_plugin(ou._plugin_dir(core), ou._data_dir(core), restart=False)
            return {'status': True, 'msg': '补丁已应用（%d 个文件），备份：%s；%s' % (
                len(res['changed']), res['backup_dir'], extra),
                'changed': res['changed'], 'backup_dir': res['backup_dir']}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def rollback_online_patch(self, args):
        try:
            core = _core()
            backup_dir = str(args.get('backup_dir') or '').strip()
            ok, msg = ou.rollback_patch_backup(backup_dir, ou._plugin_dir(core))
            con = core.get_db()
            try:
                ou.migrate_online(con)
                ou.log_online(con, 'online_patch_logs', ts=int(time.time()), patch_name=os.path.basename(backup_dir),
                              action='rollback', status='ok' if ok else 'failed', detail=msg[:1900], backup_dir=backup_dir)
            finally:
                con.close()
            if ok:
                msg += '；' + ou._resume_plugin(ou._plugin_dir(core), ou._data_dir(core), restart=False)
            return {'status': ok, 'msg': msg}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    # ---- 在线更新 ----------------------------------------------------------

    def check_online_update(self, args):
        try:
            core = _core()
            if not _privacy_ok(core):
                return {'status': False, 'msg': '请先同意隐私协议', 'need_privacy': True}
            cfg = ou.merge_online_config(core.load_config())
            if not cfg.get('online_enabled'):
                return {'status': False, 'msg': '在线功能已关闭，请先在下方启用'}
            return {'status': True, 'msg': '检查完成', 'update': ou.check_update(cfg, core_mod=core)}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def do_online_update(self, args):
        try:
            core = _core()
            if not _privacy_ok(core):
                return {'status': False, 'msg': '请先同意隐私协议', 'need_privacy': True}
            cfg = ou.merge_online_config(core.load_config())
            if not cfg.get('online_enabled'):
                return {'status': False, 'msg': '在线功能已关闭'}
            dry = str(args.get('dry_run') or '').strip().lower() in ('1', 'true', 'yes')
            restart = str(args.get('restart') or '1').strip().lower() not in ('0', 'false', 'no')
            res = ou.perform_online_update(cfg, core_mod=core, dry_run=dry, restart=restart)
            return {'status': bool(res['ok']), 'msg': res['msg'],
                    'backup_path': res.get('backup_path', ''), 'ref': res.get('ref', '')}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    def rollback_online_update(self, args):
        try:
            core = _core()
            ok, msg = ou.rollback_online_update(args.get('backup_path'), core_mod=core)
            return {'status': ok, 'msg': msg}
        except Exception as e:
            return {'status': False, 'msg': str(e)}

    # ---- 日志 --------------------------------------------------------------

    def get_online_logs(self, args):
        try:
            core = _core()
            con = core.get_db()
            try:
                ou.migrate_online(con)
                table = 'online_update_logs' if str(args.get('type') or '') == 'update' else 'online_patch_logs'
                try:
                    page = max(1, int(args.get('page') or 1))
                    size = max(1, min(200, int(args.get('size') or 20)))
                except (TypeError, ValueError):
                    page, size = 1, 20
                total = con.execute('select count(*) c from ' + table).fetchone()['c']
                rows = con.execute('select * from ' + table + ' order by id desc limit ? offset ?',
                                   [size, (page - 1) * size]).fetchall()
                return {'status': True, 'msg': 'ok', 'total': total, 'logs': [dict(r) for r in rows],
                        'page': page, 'size': size}
            finally:
                con.close()
        except Exception as e:
            return {'status': False, 'msg': str(e)}
