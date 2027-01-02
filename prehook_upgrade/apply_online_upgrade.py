#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
在线更新 / 补丁中心 / 首次隐私协议 增量集成工具
================================================
用法：
  python3 apply_online_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
  python3 apply_online_upgrade.py --target /www/server/panel/plugin/tamper_guard
  python3 apply_online_upgrade.py --target /www/server/panel/plugin/tamper_guard --rollback <备份目录>
"""
import argparse
import ast
import datetime
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = ('tamper_guard_main.py', 'index.html')


def _read(p):
    with open(p, encoding='utf-8', newline='') as f:
        return f.read()


def _write(p, text):
    with open(p, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def transform_main(src):
    if 'import online_center_api\n' in src:
        return src
    imp = 'import online_center_api\n'
    for anchor in ('import mail_notify_api\n', 'import db_guard_panel_api\n',
                   'import prehook_panel_api\n', 'import tg_core as core\n'):
        if anchor in src:
            src = src.replace(anchor, anchor + imp, 1)
            break
    else:
        raise RuntimeError('tamper_guard_main.py 找不到 import 锚点')

    candidates = [
        ('class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin):',
         'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin):',
         'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin):',
         'class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin):',
         'class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(prehook_panel_api.PrehookApiMixin, mail_notify_api.MailNotifyApiMixin):',
         'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, mail_notify_api.MailNotifyApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(prehook_panel_api.PrehookApiMixin):',
         'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main(mail_notify_api.MailNotifyApiMixin):',
         'class tamper_guard_main(mail_notify_api.MailNotifyApiMixin, online_center_api.OnlineCenterApiMixin):'),
        ('class tamper_guard_main:', 'class tamper_guard_main(online_center_api.OnlineCenterApiMixin):'),
    ]
    for a, b in candidates:
        if a in src:
            return src.replace(a, b, 1)
    raise RuntimeError('未识别的 tamper_guard_main 类声明')


def transform_index(src):
    menu = '            <p data-tab="online" onclick="tg.tab(\'online\')">在线更新与补丁</p>\n'
    if 'data-tab="online"' not in src:
        for anchor in ('data-tab="mail"', 'data-tab="dbg"', 'data-tab="prehook"', 'data-tab="defend"'):
            if anchor in src:
                lines, out, done = src.splitlines(True), [], False
                for ln in lines:
                    out.append(ln)
                    if not done and anchor in ln:
                        out.append(menu)
                        done = True
                src = ''.join(out)
                break
        else:
            raise RuntimeError('index.html 找不到左侧菜单锚点')

    if 'static/js/online.js' not in src:
        main_js = '<script type="text/javascript" src="/tamper_guard/static/js/main.js"></script>'
        if main_js not in src:
            raise RuntimeError('index.html 找不到 main.js 引用锚点')
        css = '<link rel="stylesheet" href="/tamper_guard/static/css/online.css">\n'
        js = '<script type="text/javascript" src="/tamper_guard/static/js/online.js"></script>'
        src = src.replace(main_js, css + main_js + '\n' + js, 1)
    return src


def do_install(target, backup_dir=None, dry_run=False):
    target = os.path.abspath(target)
    for f in TARGETS + ('tg_core.py',):
        if not os.path.isfile(os.path.join(target, f)):
            raise RuntimeError('目标目录不是有效的 tamper_guard 插件目录（缺少 %s）' % f)

    tfns = {'tamper_guard_main.py': transform_main, 'index.html': transform_index}
    new_texts = {}
    for fn, tf in tfns.items():
        p = os.path.join(target, fn)
        orig = _read(p)
        new_texts[fn] = (p, orig, tf(orig))
    ast.parse(new_texts['tamper_guard_main.py'][2])

    if dry_run:
        print('[dry-run] 内存预检全部通过，未修改任何文件：')
        for fn, (_, orig, new) in new_texts.items():
            print('  - %s: %s' % (fn, '将更新' if orig != new else '已是集成状态'))
        return {'backup_dir': '', 'changed': 0}

    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    bak = os.path.abspath(backup_dir) if backup_dir else os.path.join(os.path.dirname(target), 'tamper_guard_online_backup_%s' % ts)
    os.makedirs(bak, exist_ok=True)
    changed = 0
    for fn, (p, orig, new) in new_texts.items():
        shutil.copyfile(p, os.path.join(bak, fn + '.orig'))
        if orig != new:
            _write(p, new)
            changed += 1
            print('已更新 %s' % fn)
        else:
            print('%s 已是集成状态，跳过写入' % fn)

    for src_rel, dst_rel in (
        ('online_update.py', 'online_update.py'),
        ('update_cli.py', 'update_cli.py'),
        ('api/online_center_api.py', 'online_center_api.py'),
        ('frontend/online.js', os.path.join('static', 'js', 'online.js')),
        ('frontend/online.css', os.path.join('static', 'css', 'online.css')),
    ):
        dst = os.path.join(target, dst_rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(os.path.join(HERE, src_rel), dst)

    env = dict(os.environ)
    data_dir = env.get('TG_DATA_DIR', '/www/server/tamper_guard')
    env['TG_DATA_DIR'] = data_dir
    tg_ctl = os.path.join(target, 'tg_ctl.py')
    if os.path.isfile(tg_ctl):
        rs = subprocess.run([sys.executable, tg_ctl, 'self-seal'], env=env, capture_output=True, text=True)
        if rs.returncode == 0:
            print('已重新执行 self-seal 自检封存')
        else:
            print('提示：self-seal 尚未执行（未初始化数据目录属正常）：' + (rs.stdout or rs.stderr)[-200:])
    print('在线中心集成完成！备份目录：' + bak)
    return {'backup_dir': bak, 'changed': changed}


def do_rollback(target, backup_dir):
    target = os.path.abspath(target)
    for fn in TARGETS:
        bp, dp = os.path.join(backup_dir, fn + '.orig'), os.path.join(target, fn)
        if os.path.isfile(bp) and os.path.isfile(dp):
            shutil.copyfile(bp, dp)
            print('已恢复原文件 %s' % dp)
    for rel in ('online_update.py', 'update_cli.py', 'online_center_api.py',
                os.path.join('static', 'js', 'online.js'), os.path.join('static', 'css', 'online.css')):
        p = os.path.join(target, rel)
        if os.path.isfile(p):
            os.remove(p)
    env = dict(os.environ)
    env['TG_DATA_DIR'] = env.get('TG_DATA_DIR', '/www/server/tamper_guard')
    tg_ctl = os.path.join(target, 'tg_ctl.py')
    if os.path.isfile(tg_ctl):
        subprocess.run([sys.executable, tg_ctl, 'self-seal'], env=env, capture_output=True, text=True)
    print('在线中心回滚完成（online_*_logs 表与隐私协议同意记录保留不删除）')


def main():
    ap = argparse.ArgumentParser(description='在线更新与补丁中心集成脚本')
    ap.add_argument('--target', default='/www/server/panel/plugin/tamper_guard')
    ap.add_argument('--backup-dir', default='')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--rollback', default='', help='传入备份目录执行回滚')
    args = ap.parse_args()
    try:
        if args.rollback:
            do_rollback(args.target, args.rollback)
        else:
            do_install(args.target, args.backup_dir or None, args.dry_run)
        return 0
    except Exception as e:
        print('错误：%s' % e, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
