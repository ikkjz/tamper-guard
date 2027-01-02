#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
邮件通知（网站/文件/数据库被篡改发邮件提醒）增量集成工具
==========================================================
用法：
  python3 apply_mail_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
  python3 apply_mail_upgrade.py --target /www/server/panel/plugin/tamper_guard
  python3 apply_mail_upgrade.py --target /www/server/panel/plugin/tamper_guard --rollback <备份目录>

特性：
  - 兼容未打 / 已打【前置拦截】【数据库防篡改】补丁的插件；
  - 只改 3 个原文件（tg_core.py / tamper_guard_main.py / index.html），新增 4 个文件；
  - 幂等 + AST 语法预检 + 逐字节回滚 + 重新 self-seal 自检封存。
"""
import argparse
import ast
import datetime
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGETS = ('tg_core.py', 'tamper_guard_main.py', 'index.html')


def _read(p):
    with open(p, encoding='utf-8', newline='') as f:
        return f.read()


def _write(p, text):
    with open(p, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def transform_core(src):
    if 'import mail_notify\n' in src and 'mail_notify.notify_mail(' in src:
        return src
    if 'import mail_notify\n' not in src:
        anchor = 'import tg_opt\n'
        if anchor not in src:
            raise RuntimeError('tg_core.py 找不到 import tg_opt 锚点')
        src = src.replace(anchor, anchor + 'import mail_notify\n', 1)
    anchor = 'def notify_alert(cfg, path, action, detail, level):\n'
    if anchor not in src:
        raise RuntimeError('tg_core.py 找不到 notify_alert 锚点')
    hook = (
        "    try:\n"
        "        mail_notify.notify_mail(\n"
        "            mail_notify.apply_defaults_to_config(dict(cfg or {})),\n"
        "            path, action, detail, level, core_mod=sys.modules[__name__])\n"
        "    except Exception:\n"
        "        pass\n"
    )
    src = src.replace(anchor, anchor + hook, 1)
    return src


def transform_main(src):
    if 'import mail_notify_api\n' in src:
        return src
    imp = 'import mail_notify_api\n'
    if 'import db_guard_panel_api\n' in src:
        src = src.replace('import db_guard_panel_api\n', 'import db_guard_panel_api\n' + imp, 1)
    elif 'import prehook_panel_api\n' in src:
        src = src.replace('import prehook_panel_api\n', 'import prehook_panel_api\n' + imp, 1)
    elif 'import tg_core as core\n' in src:
        src = src.replace('import tg_core as core\n', 'import tg_core as core\n' + imp, 1)
    else:
        raise RuntimeError('tamper_guard_main.py 找不到 import 锚点')

    # 在已有 Mixin 继承链末尾追加
    a1 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin):'
    b1 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin):'
    a2 = 'class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin):'
    b2 = 'class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin, mail_notify_api.MailNotifyApiMixin):'
    a3 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin):'
    b3 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, mail_notify_api.MailNotifyApiMixin):'
    a4 = 'class tamper_guard_main:'
    b4 = 'class tamper_guard_main(mail_notify_api.MailNotifyApiMixin):'
    for a, b in ((a1, b1), (a2, b2), (a3, b3), (a4, b4)):
        if a in src:
            return src.replace(a, b, 1)
    raise RuntimeError('未识别的 tamper_guard_main 类声明')


def transform_index(src):
    menu = '            <p data-tab="mail" onclick="tg.tab(\'mail\')">邮件通知</p>\n'
    if 'data-tab="mail"' not in src:
        # 菜单顺序：dbg -> mail -> prehook -> defend
        for anchor in ('data-tab="dbg"', 'data-tab="prehook"', 'data-tab="defend"'):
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

    if 'static/js/mail.js' not in src:
        main_js = '<script type="text/javascript" src="/tamper_guard/static/js/main.js"></script>'
        if main_js not in src:
            raise RuntimeError('index.html 找不到 main.js 引用锚点')
        css = '<link rel="stylesheet" href="/tamper_guard/static/css/mail.css">\n'
        js = '<script type="text/javascript" src="/tamper_guard/static/js/mail.js"></script>'
        src = src.replace(main_js, css + main_js + '\n' + js, 1)
    return src


def do_install(target, backup_dir=None, dry_run=False):
    target = os.path.abspath(target)
    for f in TARGETS:
        if not os.path.isfile(os.path.join(target, f)):
            raise RuntimeError('目标目录不是有效的 tamper_guard 插件目录（缺少 %s）: %s' % (f, target))

    tfns = {'tg_core.py': transform_core, 'tamper_guard_main.py': transform_main, 'index.html': transform_index}
    new_texts = {}
    for fn, tf in tfns.items():
        p = os.path.join(target, fn)
        orig = _read(p)
        new_texts[fn] = (p, orig, tf(orig))
    for fn in ('tg_core.py', 'tamper_guard_main.py'):
        ast.parse(new_texts[fn][2])

    if dry_run:
        print('[dry-run] 内存预检全部通过，未修改任何文件：')
        for fn, (_, orig, new) in new_texts.items():
            print('  - %s: %s' % (fn, '将更新' if orig != new else '已是集成状态'))
        return {'backup_dir': '', 'changed': 0}

    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    bak = os.path.abspath(backup_dir) if backup_dir else os.path.join(os.path.dirname(target), 'tamper_guard_mail_backup_%s' % ts)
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
        ('mail_notify.py', 'mail_notify.py'),
        ('api/mail_notify_api.py', 'mail_notify_api.py'),
        ('frontend/mail.js', os.path.join('static', 'js', 'mail.js')),
        ('frontend/mail.css', os.path.join('static', 'css', 'mail.css')),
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
    print('邮件通知集成完成！备份目录：' + bak)
    return {'backup_dir': bak, 'changed': changed}


def do_rollback(target, backup_dir):
    target = os.path.abspath(target)
    for fn in TARGETS:
        bp, dp = os.path.join(backup_dir, fn + '.orig'), os.path.join(target, fn)
        if os.path.isfile(bp) and os.path.isfile(dp):
            shutil.copyfile(bp, dp)
            print('已恢复原文件 %s' % dp)
    for rel in ('mail_notify.py', 'mail_notify_api.py',
                os.path.join('static', 'js', 'mail.js'), os.path.join('static', 'css', 'mail.css')):
        p = os.path.join(target, rel)
        if os.path.isfile(p):
            os.remove(p)
    env = dict(os.environ)
    env['TG_DATA_DIR'] = env.get('TG_DATA_DIR', '/www/server/tamper_guard')
    tg_ctl = os.path.join(target, 'tg_ctl.py')
    if os.path.isfile(tg_ctl):
        subprocess.run([sys.executable, tg_ctl, 'self-seal'], env=env, capture_output=True, text=True)
    print('邮件通知回滚完成（mail_notify_logs 表保留不删除，不影响原有功能）')


def main():
    ap = argparse.ArgumentParser(description='邮件通知集成脚本')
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
