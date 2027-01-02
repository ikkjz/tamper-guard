# -*- coding: utf-8 -*-
"""Tamper Guard 面板更新指令（命令行入口，纯 Python 标准库）。

部署位置：插件目录根 <plugin>/update_cli.py（由 apply_online_upgrade.py 同步）。
与面板「在线更新与补丁」共用同一套 online_update.py 引擎、同一份 config.json、
同一个 SQLite 数据库与隐私协议状态，命令行与面板操作完全互通。

常用指令：
  python3 update_cli.py check                     # 检查远端版本 / 最新提交
  python3 update_cli.py update                    # 执行面板更新（备份 → 同步 → 重放补丁 → self-seal）
  python3 update_cli.py update --dry-run          # 更新预检
  python3 update_cli.py list-patches              # 列出 GitHub 补丁目录中的 .diff/.patch
  python3 update_cli.py patch <path> [--sha256 H] # 拉取并执行指定补丁
  python3 update_cli.py rollback [--backup PATH]  # 回滚到最近一次 / 指定更新前备份
  python3 update_cli.py rollback --patch-backup D # 回滚单个热补丁
  python3 update_cli.py privacy [--accept]        # 查看 / 同意首次隐私协议
  python3 update_cli.py --help                    # 全部参数

所有联网指令均受首次隐私协议门禁约束，未同意时退出码为 2；
加 --accept-privacy 可在非交互脚本中显式确认（同样写入隐私同意审计）。
"""
import argparse
import hashlib
import json
import os
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import online_update as ou

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_NEED_PRIVACY = 2


def _core():
    import tg_core
    return tg_core


def _config(core, args, extra=None):
    cfg = ou.merge_online_config(core.load_config())
    overrides = {}
    if getattr(args, 'repo', None):
        overrides['online_repo'] = args.repo
    if getattr(args, 'branch', None):
        overrides['online_branch'] = args.branch
    if getattr(args, 'patch_dir', None):
        overrides['online_patch_dir'] = args.patch_dir
    if getattr(args, 'token', None):
        # 明文 token 仅在本进程内存中加密后供本次请求使用，不写回 config.json、不进日志
        overrides['online_token_enc'] = ou.encrypt_token(args.token, core)
    cfg.update(overrides)
    if extra:
        cfg.update(extra)
    return cfg


def _privacy_gate(core, args):
    """联网指令统一门禁；--accept-privacy 显式同意后放行。"""
    st = ou.privacy_state(core)
    if st.get('accepted'):
        return True, None
    if getattr(args, 'accept_privacy', False):
        ok, msg = ou.accept_privacy(core, st.get('version'))
        return ok, {'ok': ok, 'need_privacy': not ok, 'msg': msg}
    return False, {
        'ok': False,
        'need_privacy': True,
        'msg': '首次使用需先同意隐私协议：执行 "python3 update_cli.py privacy --accept" '
               '或加 --accept-privacy 参数；也可在面板「在线更新与补丁」中点击同意。',
        'privacy': st,
    }


def _emit(result, as_json=False, human=None):
    if as_json:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
    else:
        print(human if human is not None else result.get('msg', ''))
    if result.get('need_privacy'):
        return EXIT_NEED_PRIVACY
    return EXIT_OK if result.get('ok') else EXIT_FAIL


def cmd_privacy(args, core):
    st = ou.privacy_state(core)
    if getattr(args, 'accept', False) or getattr(args, 'accept_privacy', False):
        ok, msg = ou.accept_privacy(core, st.get('version'))
        st = ou.privacy_state(core)
        return {'ok': ok, 'msg': msg, 'privacy': st}
    return {'ok': True, 'msg': ('已同意隐私协议 v%s（%s）' % (st['accepted_version'], st['accepted_at']))
            if st.get('accepted') else '尚未同意隐私协议 v%s，请执行 privacy --accept' % st['version'],
            'privacy': st}


def cmd_check(args, core):
    gate = _privacy_gate(core, args)
    if not gate[0]:
        return gate[1] if gate[1] else {'ok': False, 'need_privacy': True, 'msg': '请先同意隐私协议'}
    cfg = _config(core, args)
    info = ou.check_update(cfg, core_mod=core, timeout=args.timeout)
    cfg_public = ou.online_config_public(cfg)
    info['ok'] = True
    info['config'] = cfg_public
    info['msg'] = ('有可用更新：%s（%s，%s）' % (info.get('ref', '-'), info.get('channel', '-'),
                                             info.get('name', '-'))) if info.get('update_available') \
        else ('当前已是最新：%s（本地 v%s）' % (info.get('ref', '-'), info.get('local_version', '-')))
    return info


def cmd_update(args, core):
    gate = _privacy_gate(core, args)
    if not gate[0]:
        return gate[1] if gate[1] else {'ok': False, 'need_privacy': True, 'msg': '请先同意隐私协议'}
    cfg = _config(core, args)
    res = ou.perform_online_update(cfg, core_mod=core, dry_run=args.dry_run,
                                   restart=not args.no_restart, timeout=args.timeout)
    res['ok'] = bool(res.get('ok'))
    res['msg'] = res.get('msg', '')
    return res


def cmd_list_patches(args, core):
    gate = _privacy_gate(core, args)
    if not gate[0]:
        return gate[1] if gate[1] else {'ok': False, 'need_privacy': True, 'msg': '请先同意隐私协议'}
    cfg = _config(core, args)
    items = ou.list_patches(cfg, timeout=args.timeout)
    msg = ('远端补丁目录 %s 共 %d 个补丁：\n' % (cfg['online_patch_dir'], len(items)) +
           '\n'.join('  - %s  (%s bytes, sha256 %s)' % (it['path'], it['size'], it.get('sha256', '-')[:12])
                     for it in items)) if items else '远端补丁目录没有 .diff / .patch 文件'
    return {'ok': True, 'items': items, 'msg': msg}


def cmd_patch(args, core):
    gate = _privacy_gate(core, args)
    if not gate[0]:
        return gate[1] if gate[1] else {'ok': False, 'need_privacy': True, 'msg': '请先同意隐私协议'}
    cfg = _config(core, args)
    path = str(args.patch or '').strip()
    if not path:
        return {'ok': False, 'msg': '请指定补丁路径，如 prehook_upgrade/patches/xxx.diff'}
    content = ou.get_patch_content(path, cfg, timeout=args.timeout, download_url=args.download_url or None)
    if args.sha256:
        actual = hashlib.sha256(content.encode('utf-8')).hexdigest()
        if actual.lower() != args.sha256.strip().lower():
            return {'ok': False, 'msg': '补丁 SHA256 校验不通过：期望 %s，实际 %s' % (args.sha256, actual)}
    res = ou.apply_patch_text(content, ou._plugin_dir(core), dry_run=args.dry_run)
    con = core.get_db()
    try:
        ou.migrate_online(con)
        ou.log_online(con, 'online_patch_logs', ts=int(time.time()), patch_name=os.path.basename(path),
                      action='dry_run' if args.dry_run else 'apply',
                      status='ok' if res['ok'] else 'failed',
                      detail=(res.get('error') or ', '.join(res.get('changed', [])))[:1900],
                      backup_dir=res.get('backup_dir', ''))
    finally:
        con.close()
    if not res['ok']:
        return {'ok': False, 'msg': '补丁应用失败：' + res['error']}
    if args.dry_run:
        return {'ok': True, 'changed': res['changed'],
                'msg': '补丁预检通过，将修改：' + ', '.join(res['changed'])}
    extra = ou._resume_plugin(ou._plugin_dir(core), ou._data_dir(core), restart=not args.no_restart)
    return {'ok': True, 'changed': res['changed'], 'backup_dir': res['backup_dir'],
            'msg': '补丁已应用（%d 个文件），备份：%s；%s' % (len(res['changed']), res['backup_dir'], extra)}


def _latest_update_backup(core):
    con = core.get_db()
    try:
        ou.migrate_online(con)
        row = con.execute("select backup_path from online_update_logs "
                          "where action='update' and status='ok' and backup_path!='' "
                          'order by id desc limit 1').fetchone()
        return row['backup_path'] if row else ''
    finally:
        con.close()


def cmd_rollback(args, core):
    if args.patch_backup:
        ok, msg = ou.rollback_patch_backup(args.patch_backup, ou._plugin_dir(core))
        if ok and not args.no_restart:
            ou._resume_plugin(ou._plugin_dir(core), ou._data_dir(core), restart=True)
        return {'ok': ok, 'msg': msg}
    bp = args.backup or _latest_update_backup(core)
    if not bp:
        return {'ok': False, 'msg': '未找到可用的在线更新备份，请用 --backup <路径> 指定'}
    ok, msg = ou.rollback_online_update(bp, core_mod=core, restart=not args.no_restart)
    return {'ok': ok, 'backup_path': bp, 'msg': msg}


def build_parser():
    p = argparse.ArgumentParser(prog='update_cli.py', description='Tamper Guard 面板更新指令')
    p.add_argument('op', nargs='?', default='update',
                   choices=['check', 'update', 'list-patches', 'patch', 'rollback', 'privacy'],
                   help='操作（默认 update）')
    p.add_argument('patch', nargs='?', default='', help='patch 操作的 GitHub 仓库内补丁路径')
    p.add_argument('--dry-run', action='store_true', help='只做预检，不修改任何文件')
    p.add_argument('--no-restart', action='store_true', help='更新/回滚后不重启守护进程')
    p.add_argument('--accept-privacy', action='store_true', help='非交互确认首次隐私协议')
    p.add_argument('--backup', default='', help='rollback 指定的在线更新备份路径')
    p.add_argument('--patch-backup', default='', help='rollback 指定的热补丁备份目录')
    p.add_argument('--sha256', default='', help='patch 操作的预期补丁 SHA256')
    p.add_argument('--download-url', default='', help='patch 操作的自定义补丁下载地址（测试/内网用）')
    p.add_argument('--repo', default='', help='覆盖 GitHub 仓库 owner/repo')
    p.add_argument('--branch', default='', help='覆盖分支或标签')
    p.add_argument('--patch-dir', default='', help='覆盖补丁目录')
    p.add_argument('--token', default='', help='本次请求临时使用的 GitHub Token（不落盘）')
    p.add_argument('--timeout', type=int, default=180, help='网络超时秒数（默认 180）')
    p.add_argument('--json', action='store_true', help='以 JSON 输出结果')
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        core = _core()
        if args.op == 'privacy':
            res = cmd_privacy(args, core)
        elif args.op == 'check':
            res = cmd_check(args, core)
        elif args.op == 'list-patches':
            res = cmd_list_patches(args, core)
        elif args.op == 'patch':
            res = cmd_patch(args, core)
        elif args.op == 'rollback':
            res = cmd_rollback(args, core)
        else:
            res = cmd_update(args, core)
        return _emit(res, as_json=args.json)
    except Exception as e:
        return _emit({'ok': False, 'msg': '执行失败：%s' % e}, as_json=args.json)


if __name__ == '__main__':
    sys.exit(main())
