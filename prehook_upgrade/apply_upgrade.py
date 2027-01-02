#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
前置拦截升级片段集成工具（不覆盖你手工改过的其它代码；自带备份与回滚）
====================================================================
用法（在 Linux 服务器或任意 Python 3.7+ 环境执行）：

  # 干跑检查：确认目标目录、diff 可干净应用
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --dry-run

  # 正式集成（自动备份被修改文件到 <target>/../tamper_guard_prehook_backup_<时间戳>/）
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard

  # 回滚本次集成
  python3 apply_upgrade.py --target /www/server/panel/plugin/tamper_guard --rollback <备份目录>

它会做：
  1. 复制 prehook_upgrade 的 db/ policy/ backend/ ebpf/ 到 <target>/prehook_kit/；
     复制 api/panel_api_snippet.py 到 <target>/prehook_panel_api.py；
     复制 frontend/prehook.js|css 到 <target>/prehook/；
  2. 应用 4 个最小 unified diff（优先 git apply，无 git 时用内置上下文匹配补丁器）：
     tg_core.py（init_db 挂增量迁移）、tamper_guard_main.py（Mixin 一行继承）、
     tamper_daemon.py（守护循环挂 PrehookSupervisor）、index.html（菜单与资源引用）。
  3. 若目标机器是 Linux 且存在 clang，尝试运行 prehook_kit/ebpf/build.sh 编译 eBPF 产物（失败仅提示，不阻断）。
"""
import os
import sys
import time
import shutil
import argparse
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
DIFF_FILES = ['tg_core.py.diff', 'tamper_guard_main.py.diff', 'tamper_daemon.py.diff', 'index.html.diff']


def parse_unified_diff(text):
    """把单个 unified diff 解析为 [(old_start, [(tag, line), ...]), ...]。"""
    lines = text.splitlines(True)
    hunks = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith('@@'):
            # @@ -l,s +l,s @@
            part = line.split('@@')[1].strip().split()[0]  # -l,s
            l0 = int(part.lstrip('-').split(',')[0])
            i += 1
            hunk = []
            while i < len(lines) and not lines[i].startswith('@@') and not lines[i].startswith('--- '):
                l = lines[i]
                if l.startswith(('+', '-', ' ')):
                    hunk.append((l[0], l[1:]))
                elif l.startswith('\\'):
                    pass
                else:
                    break
                i += 1
            hunks.append((l0, hunk))
        else:
            i += 1
    return hunks


def apply_diff_text(orig_text, diff_text):
    hunks = parse_unified_diff(diff_text)
    src = orig_text.splitlines(True)
    out = []
    pos = 0  # 0-based index into src
    for l0, hunk in hunks:
        target = max(0, l0 - 1)
        # 上下文校验（允许少量漂移，寻找完全匹配的锚点）
        def match_at(p):
            k = p
            for tag, val in hunk:
                if tag in (' ', '-'):
                    if k >= len(src) or src[k] != val:
                        return False
                    k += 1
            return True

        found = None
        if match_at(target):
            found = target
        else:
            for off in range(1, 60):
                if target - off >= pos and match_at(target - off):
                    found = target - off
                    break
                if target + off + pos < len(src) and match_at(target + off):
                    found = target + off
                    break
        if found is None or found < pos:
            raise RuntimeError('补丁块上下文不匹配 @@ -%d（目标文件可能已被修改，建议用 git apply --3way 或手工对照合并）' % l0)
        out.extend(src[pos:found])
        for tag, val in hunk:
            if tag == ' ':
                out.append(val)
            elif tag == '+':
                out.append(val)
        pos = found
        for tag, _ in hunk:
            if tag in (' ', '-'):
                pos += 1
    out.extend(src[pos:])
    return ''.join(out)


def do_patch_file(target_file, diff_path, dry_run=False):
    orig = open(target_file, encoding='utf-8', newline='').read()
    dtext = open(diff_path, encoding='utf-8').read()
    if 'git' in (shutil.which('git') or ''):
        # git apply 支持 check 预检（在非 git 仓库目录同样可用 --unsafe-paths 或直接 apply）
        r = subprocess.run(['git', 'apply', '--check', '-p1', diff_path], cwd=os.path.dirname(target_file),
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError('git apply --check 失败: %s' % r.stderr.strip())
        if dry_run:
            return 'git apply --check OK'
        r2 = subprocess.run(['git', 'apply', '-p1', diff_path], cwd=os.path.dirname(target_file),
                            capture_output=True, text=True)
        if r2.returncode != 0:
            raise RuntimeError('git apply 失败: %s' % r2.stderr.strip())
        return 'git apply 成功'
    new_text = apply_diff_text(orig, dtext)
    if dry_run:
        return '内置补丁器匹配 OK'
    with open(target_file, 'w', encoding='utf-8', newline='') as f:
        f.write(new_text)
    return '内置补丁器应用成功'


def copy_tree_clean(src, dst):
    os.makedirs(dst, exist_ok=True)
    for item in os.listdir(src):
        if item in ('__pycache__', '.pytest_cache') or item.endswith('.pyc'):
            continue
        sp = os.path.join(src, item)
        dp = os.path.join(dst, item)
        if os.path.isdir(sp):
            copy_tree_clean(sp, dp)
        else:
            shutil.copyfile(sp, dp)
            if item.endswith('.sh') or item == 'tg_prehook_loader':
                try:
                    os.chmod(dp, 0o755)
                except OSError:
                    pass


def rollback(target, backup_dir):
    bak_map = {
        'tg_core.py.bak': 'tg_core.py',
        'tamper_guard_main.py.bak': 'tamper_guard_main.py',
        'tamper_daemon.py.bak': 'tamper_daemon.py',
        'index.html.bak': 'index.html',
    }
    for b, t in bak_map.items():
        bp = os.path.join(backup_dir, b)
        if os.path.isfile(bp):
            shutil.copyfile(bp, os.path.join(target, t))
            print('已恢复', os.path.join(target, t))
    print('注：新增目录 prehook_kit/ prehook/ 与文件 prehook_panel_api.py 未删除，确认无误后可手工删除。')


def main():
    ap = argparse.ArgumentParser(description='将前置拦截片段集成进现有 tamper_guard 插件目录')
    ap.add_argument('--target', required=True, help='现有插件目录绝对路径（含 tg_core.py）')
    ap.add_argument('--dry-run', action='store_true', help='仅校验补丁是否可干净应用，不写入')
    ap.add_argument('--rollback', default='', help='指定备份目录以回滚补丁修改的文件')
    ap.add_argument('--build-ebpf', action='store_true', help='集成后在目标 Linux 上尝试编译 eBPF 产物')
    args = ap.parse_args()

    target = os.path.abspath(args.target)
    if args.rollback:
        rollback(target, args.rollback)
        return
    for must in ('tg_core.py', 'tamper_guard_main.py', 'tamper_daemon.py', 'index.html'):
        if not os.path.isfile(os.path.join(target, must)):
            print('目标目录不是有效的 tamper_guard 插件目录，缺少', must)
            sys.exit(2)

    patch_dir = os.path.join(HERE, 'patches')
    # 先在内存中依次试打全部 diff，确保 dry-run 与实际完全一致
    try:
        for df in DIFF_FILES:
            rel = df[:-5]
            orig = open(os.path.join(target, rel), encoding='utf-8', newline='').read()
            dtext = open(os.path.join(patch_dir, df), encoding='utf-8').read()
            apply_diff_text(orig, dtext)
    except Exception as e:
        print('补丁预检失败：%s' % e)
        print('（若目标文件已被你本地改过导致行偏移超出上下文，请按 patches/ 中对应位置手工粘贴片段）')
        sys.exit(3)
    print('4 个 diff 文件上下文预检全部通过。')
    if args.dry_run:
        return

    ts = time.strftime('%Y%m%d_%H%M%S')
    backup_dir = os.path.join(os.path.dirname(target), 'tamper_guard_prehook_backup_' + ts)
    os.makedirs(backup_dir, exist_ok=True)
    for rel in ('tg_core.py', 'tamper_guard_main.py', 'tamper_daemon.py', 'index.html'):
        shutil.copyfile(os.path.join(target, rel), os.path.join(backup_dir, rel + '.bak'))

    # 1. 复制新增文件
    kit = os.path.join(target, 'prehook_kit')
    for sub in ('db', 'policy', 'backend', 'ebpf'):
        copy_tree_clean(os.path.join(HERE, sub), os.path.join(kit, sub))
    shutil.copyfile(os.path.join(HERE, 'api', 'panel_api_snippet.py'), os.path.join(target, 'prehook_panel_api.py'))
    ph_static = os.path.join(target, 'prehook')
    os.makedirs(ph_static, exist_ok=True)
    for f in ('prehook.js', 'prehook.css'):
        shutil.copyfile(os.path.join(HERE, 'frontend', f), os.path.join(ph_static, f))
    # 同时复制到宝塔官方 static/ 映射目录，保证 /tamper_guard/static/js/prehook.js 可直接访问
    for sub, fn in (('js', 'prehook.js'), ('css', 'prehook.css')):
        sdir = os.path.join(target, 'static', sub)
        os.makedirs(sdir, exist_ok=True)
        shutil.copyfile(os.path.join(HERE, 'frontend', fn), os.path.join(sdir, fn))
    print('新增文件已复制到 prehook_kit/、prehook/、prehook_panel_api.py')

    # 2. 打 diff（若 git apply 失败则回退内置补丁器）
    for df in DIFF_FILES:
        rel = df[:-5]
        dp = os.path.join(patch_dir, df)
        fp = os.path.join(target, rel)
        orig = open(fp, encoding='utf-8', newline='').read()
        dtext = open(dp, encoding='utf-8').read()
        new_text = apply_diff_text(orig, dtext)
        with open(fp, 'w', encoding='utf-8', newline='') as f:
            f.write(new_text)
        print('已打补丁', rel)

    # 3. 数据库迁移立即执行一次（只新增表/字段，用插件自身 get_db）
    migrate_py = os.path.join(kit, 'db', 'migrate.py')
    env = dict(os.environ)
    try:
        r = subprocess.run([sys.executable, migrate_py], env=env, capture_output=True, text=True, timeout=30)
        # migrate.py 不带参数时读 TG_DB_PATH；这里通过插件 tg_core.get_db 更稳妥
        code = ("import sys,os; sys.path.insert(0,%r); import tg_core; "
                "con=tg_core.get_db(); sys.path.insert(0,%r); import migrate; "
                "print(migrate.migrate_db(con)); con.close()") % (target, os.path.join(kit, 'db'))
        r2 = subprocess.run([sys.executable, '-c', code], cwd=target, env=env, capture_output=True, text=True, timeout=30)
        print('数据库迁移:', (r2.stdout or r2.stderr).strip()[:300])
    except Exception as e:
        print('数据库迁移执行提示（首次访问 init_db 时也会自动执行）:', e)

    if args.build_ebpf and sys.platform.startswith('linux'):
        bdir = os.path.join(kit, 'ebpf')
        try:
            subprocess.run(['bash', 'build.sh'], cwd=bdir, check=False, timeout=120)
        except Exception as e:
            print('eBPF 编译提示（不阻断）：', e)

    print('集成完成！备份目录：%s' % backup_dir)
    print('下一步：重启后台守护服务（systemctl restart tamper_guard 或面板守护进程重载），打开面板「前置拦截模式」页。')
    print('如需回滚：python3 apply_upgrade.py --target %s --rollback %s' % (target, backup_dir))


if __name__ == '__main__':
    main()
