#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
数据库防篡改（MySQL / PostgreSQL）增量集成工具
============================================
用法：
  python3 apply_dbg_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run
  python3 apply_dbg_upgrade.py --target /www/server/panel/plugin/tamper_guard --restart
  python3 apply_dbg_upgrade.py --target /www/server/panel/plugin/tamper_guard --rollback <备份目录>

特性：
  - 兼容未打过或已打过【前置拦截】补丁的插件文件（tamper_guard_main / tamper_daemon / index.html）；
  - 幂等：重复执行不会重复插入 import / 菜单 / 守护钩子；
  - 备份被修改的原文件到 ../tamper_guard_dbg_backup_<时间戳>/ 或指定备份目录；
  - 把 prehook 前端静态资源路径同步修正为宝塔官方 static/ 映射（/tamper_guard/static/js/prehook.js），避免线上 404。
"""
import argparse
import datetime
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

MAIN_TARGETS = ('tamper_guard_main.py', 'tamper_daemon.py', 'index.html')


def _read(p):
    with open(p, encoding='utf-8', newline='') as f:
        return f.read()


def _write(p, text):
    with open(p, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def transform_main(src):
    if 'db_guard_panel_api' in src:
        return src
    # 1. import 注入：优先放在 import prehook_panel_api 之后，或 import tg_core 之后
    imp = 'import db_guard_panel_api\n'
    if 'import prehook_panel_api\n' in src:
        src = src.replace('import prehook_panel_api\n', 'import prehook_panel_api\n' + imp, 1)
    elif 'import tg_core as core\n' in src:
        src = src.replace('import tg_core as core\n', 'import tg_core as core\n' + imp, 1)
    else:
        raise RuntimeError('tamper_guard_main.py 中找不到 import tg_core as core 锚点')

    # 2. 类继承注入
    a1 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin):'
    b1 = 'class tamper_guard_main(prehook_panel_api.PrehookApiMixin, db_guard_panel_api.DbGuardApiMixin):'
    a2 = 'class tamper_guard_main:'
    b2 = 'class tamper_guard_main(db_guard_panel_api.DbGuardApiMixin):'
    if a1 in src:
        src = src.replace(a1, b1, 1)
    elif a2 in src:
        src = src.replace(a2, b2, 1)
    else:
        raise RuntimeError('未识别的 tamper_guard_main 类声明，请手工让该类继承 DbGuardApiMixin')
    return src


def transform_daemon(src):
    if 'db_guard_sup' in src:
        return src
    init_code = (
        "            self.db_guard_sup = None\n"
        "            try:\n"
        "                from db_guard.supervisor import DbGuardSupervisor\n"
        "                self.db_guard_sup = DbGuardSupervisor(core, logger=getattr(self.log, 'info', None))\n"
        "                self.db_guard_sup.start()\n"
        "            except Exception as _dbg_e:\n"
        "                try:\n"
        "                    self.log.error('db_guard supervisor init failed: %s' % _dbg_e)\n"
        "                except Exception:\n"
        "                    pass\n"
        "                self.db_guard_sup = None\n"
    )
    anchor1 = '            self._digest_thread.start()\n'
    if anchor1 not in src:
        raise RuntimeError('tamper_daemon.py 找不到 self._digest_thread.start() 锚点')
    src = src.replace(anchor1, anchor1 + init_code, 1)

    anchor2 = '                    self.check_reload()\n'
    tick_code = '                    if getattr(self, "db_guard_sup", None) is not None:\n                        self.db_guard_sup.tick()\n'
    if anchor2 not in src:
        raise RuntimeError('tamper_daemon.py 找不到 self.check_reload() 锚点')
    src = src.replace(anchor2, anchor2 + tick_code, 1)

    anchor3 = '    def cleanup(self):\n        self.running = False\n'
    clean_code = (
        '        if getattr(self, "db_guard_sup", None) is not None:\n'
        '            try:\n'
        '                self.db_guard_sup.shutdown()\n'
        '            except Exception:\n'
        '                pass\n'
        '            self.db_guard_sup = None\n'
    )
    if anchor3 not in src:
        raise RuntimeError('tamper_daemon.py 找不到 cleanup() 锚点')
    src = src.replace(anchor3, anchor3 + clean_code, 1)
    return src


def transform_index(src):
    # 顺带把 prehook 前端静态资源统一收敛到宝塔官方 /tamper_guard/static/ 映射路径
    src = src.replace('/tamper_guard/prehook/prehook.css', '/tamper_guard/static/css/prehook.css')
    src = src.replace('/tamper_guard/prehook/prehook.js', '/tamper_guard/static/js/prehook.js')

    # 菜单项注入
    menu_item = '            <p data-tab="dbg" onclick="tg.tab(\'dbg\')">数据库防篡改</p>\n'
    if 'data-tab="dbg"' not in src:
        if 'data-tab="prehook"' in src:
            # 放在前置拦截菜单后面
            lines = src.splitlines(True)
            out, done = [], False
            for ln in lines:
                out.append(ln)
                if not done and 'data-tab="prehook"' in ln:
                    out.append(menu_item)
                    done = True
            src = ''.join(out)
        elif 'data-tab="defend"' in src:
            src = src.replace('<p data-tab="defend" onclick="tg.tab(\'defend\')">预拦截与请求检测</p>',
                              '<p data-tab="defend" onclick="tg.tab(\'defend\')">预拦截与请求检测</p>\n' + menu_item.rstrip('\n'), 1)
            # 若 prehook 也在 defend 前插入，则保持顺序
        else:
            raise RuntimeError('index.html 找不到左侧菜单锚点 data-tab="defend"')

    # CSS / JS 注入到 main.js 前后
    if 'dbg.js' not in src:
        tag_js = '<script type="text/javascript" src="/tamper_guard/static/js/dbg.js"></script>\n'
        tag_css = '<link rel="stylesheet" href="/tamper_guard/static/css/dbg.css">\n'
        main_js_tag = '<script type="text/javascript" src="/tamper_guard/static/js/main.js"></script>'
        if main_js_tag not in src:
            raise RuntimeError('index.html 找不到 main.js 引用锚点')
        if 'prehook.js' in src:
            # 若已经有 prehook.css 链接，则 CSS 直接插 prehook.css 后，保证排在后面覆盖微调
            prehook_css_line = '<link rel="stylesheet" href="/tamper_guard/static/css/prehook.css">\n'
            if prehook_css_line in src:
                src = src.replace(prehook_css_line, prehook_css_line + tag_css, 1)
            else:
                src = src.replace(main_js_tag, tag_css + main_js_tag, 1)
            src = src.replace(main_js_tag, main_js_tag + '\n' + tag_js.rstrip('\n'), 1)
        else:
            src = src.replace(main_js_tag, tag_css + main_js_tag + '\n' + tag_js.rstrip('\n'), 1)
    return src


def copy_clean(src, dst):
    if os.path.isdir(dst):
        shutil.rmtree(dst)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if os.path.isdir(src):
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.pytest_cache'))
    else:
        shutil.copyfile(src, dst)


def do_install(target, backup_dir=None, dry_run=False):
    target = os.path.abspath(target)
    for f in MAIN_TARGETS + ('tg_core.py',):
        if not os.path.isfile(os.path.join(target, f)):
            raise RuntimeError('目标目录不是有效的 tamper_guard 插件目录（缺少 %s）: %s' % (f, target))

    # 先在内存中完成全部转换预检，任何一步失败都不会写坏原文件
    new_texts = {}
    for fn, fn_tf in (('tamper_guard_main.py', transform_main),
                      ('tamper_daemon.py', transform_daemon),
                      ('index.html', transform_index)):
        p = os.path.join(target, fn)
        new_texts[fn] = (p, _read(p), fn_tf(_read(p)))

    # 校验 Python 语法（内存预检）
    import ast
    for fn in ('tamper_guard_main.py', 'tamper_daemon.py'):
        ast.parse(new_texts[fn][2])

    if dry_run:
        print('[dry-run] 内存预检全部通过，未修改任何文件：')
        for fn in new_texts:
            changed = new_texts[fn][1] != new_texts[fn][2]
            print('  - %s: %s' % (fn, '将更新（或已部分集成则补齐其余项）' if changed else '已是最新（无需变动）'))
        return {'backup_dir': '', 'changed': 0}

    # 备份原文件
    ts = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    bak = os.path.abspath(backup_dir) if backup_dir else os.path.join(os.path.dirname(target), 'tamper_guard_dbg_backup_%s' % ts)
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

    # 复制核心包、API 与前端静态资源
    copy_clean(os.path.join(HERE, 'db_guard'), os.path.join(target, 'db_guard'))
    copy_clean(os.path.join(HERE, 'api', 'db_guard_panel_api.py'), os.path.join(target, 'db_guard_panel_api.py'))
    copy_clean(os.path.join(HERE, 'frontend', 'dbg.js'), os.path.join(target, 'static', 'js', 'dbg.js'))
    copy_clean(os.path.join(HERE, 'frontend', 'dbg.css'), os.path.join(target, 'static', 'css', 'dbg.css'))

    # 同时保障 prehook 前端在 static/ 下可访问（若本地有）
    for src_p, dst_rel in (
        (os.path.join(HERE, 'frontend', 'prehook.js'), os.path.join('static', 'js', 'prehook.js')),
        (os.path.join(HERE, 'frontend', 'prehook.css'), os.path.join('static', 'css', 'prehook.css')),
    ):
        if os.path.isfile(src_p):
            os.makedirs(os.path.join(target, os.path.dirname(dst_rel)), exist_ok=True)
            shutil.copyfile(src_p, os.path.join(target, dst_rel))

    # 执行数据库增量迁移 + 自检封存
    env = dict(os.environ)
    data_dir = env.get('TG_DATA_DIR', '/www/server/tamper_guard')
    env['TG_DATA_DIR'] = data_dir
    mig_code = (
        "import sys; sys.path.insert(0, sys.argv[1]); sys.path.insert(0, sys.argv[2]); "
        "import tg_core; from db_guard.db_baseline import migrate_db_guard; "
        "con = tg_core.get_db(); migrate_db_guard(con); con.close(); print('db_guard migrate OK')"
    )
    r = subprocess.run([sys.executable, '-c', mig_code, target, os.path.join(target, 'db_guard')],
                       env=env, capture_output=True, text=True)
    if r.returncode == 0:
        print('数据库增量迁移成功（3 张新表已就绪）')
    else:
        print('注意：数据库迁移脚本返回非零（将在面板/守护首次访问时自动执行幂等迁移）：' + (r.stderr or r.stdout)[-300:])

    tg_ctl = os.path.join(target, 'tg_ctl.py')
    if os.path.isfile(tg_ctl):
        rs = subprocess.run([sys.executable, tg_ctl, 'self-seal'], env=env, capture_output=True, text=True)
        if rs.returncode == 0:
            print('已重新执行 self-seal 自检封存（打补丁后的文件不会被误报）')
        else:
            print('提示：self-seal 尚未执行（若插件还未初始化数据目录属正常，install.sh 会在初始化后统一封存）：' + (rs.stdout or rs.stderr)[-200:])

    print('数据库防篡改集成完成！备份目录：' + bak)
    return {'backup_dir': bak, 'changed': changed}


def do_rollback(target, backup_dir):
    target = os.path.abspath(target)
    for fn in MAIN_TARGETS:
        bp = os.path.join(backup_dir, fn + '.orig')
        dp = os.path.join(target, fn)
        if os.path.isfile(bp) and os.path.isfile(dp):
            shutil.copyfile(bp, dp)
            print('已恢复原文件 %s' % dp)
    for rel in ('db_guard', 'db_guard_panel_api.py', os.path.join('static', 'js', 'dbg.js'), os.path.join('static', 'css', 'dbg.css')):
        p = os.path.join(target, rel)
        if os.path.isdir(p):
            shutil.rmtree(p)
        elif os.path.isfile(p):
            os.remove(p)
    print('数据库防篡改回滚完成（数据库中新加的 db_guard_* 三张表保留不删除，不影响任何原有功能）')


def main():
    ap = argparse.ArgumentParser(description='数据库防篡改集成脚本')
    ap.add_argument('--target', default='/www/server/panel/plugin/tamper_guard')
    ap.add_argument('--backup-dir', default='')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--restart', action='store_true')
    ap.add_argument('--rollback', default='', help='传入备份目录执行回滚')
    args = ap.parse_args()
    try:
        if args.rollback:
            do_rollback(args.target, args.rollback)
        else:
            res = do_install(args.target, args.backup_dir or None, args.dry_run)
            if args.restart and not args.dry_run and sys.platform.startswith('linux'):
                subprocess.run(['systemctl', 'restart', 'tamper_guard'], capture_output=True)
                print('已重启防篡改守护进程')
        return 0
    except Exception as e:
        print('错误：%s' % e, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
