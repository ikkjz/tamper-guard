# -*- coding: utf-8 -*-
"""
AppArmor 策略生成与下发（次选前置拦截方案）
============================================
优先级：eBPF (BPF LSM) > AppArmor > 不使用自研内核模块。

必须了解的 AppArmor 真实边界（面板需如实展示，不夸大拦截能力）：
1. AppArmor 按「可执行程序 profile」生效：只有受 profile 约束的进程才会被拦截。
   因此本模块为站点运行相关二进制生成专用 profile（默认 php-fpm / php-cli / nginx，
   可在附加配置中指定）；处于 unconfined 状态的交互式 root shell 默认不受其约束。
2. AppArmor 权限位粒度：w 覆盖写入/创建/删除/重命名（文件与目录的 unlink/mkdir/rmdir/rename
   在 AppArmor 中同属 w 权限，不区分单独动作）；l 为硬链接；symlink 创建依赖目录 w 与目标访问。
   因此「9 类动作单独开关」在 AppArmor 下的映射规则为：
     - 任一文件写/建/删/改类动作开启 → 非白名单对受保护目录拒绝 w（配置文件目录写保护）；
     - 「修改权限 chmod / 修改所有者 chown」AppArmor 无独立文件权限位，无法与 modify 分离，
       若用户仅开启 chmod/chown 而未开启 modify_file 等，环境探测结果中标记
       granularity_limited=True 并在 UI 明确提示。
3. 进程白名单在 AppArmor 中通过为指定二进制额外授予目标目录 r/w 权限实现（或在其独立 profile 中放行）。
4. 用户/用户组白名单、复杂进程 glob 在 AppArmor 下不支持按 UID 区分（同一 profile 对所有运行用户一致），
   这些精细维度以 eBPF 为准；AppArmor 模式下 UI 给出对应提示。

兼容 Python 3.7+，纯标准库。
"""
import os
import re
import fnmatch

SUPPORTED_SEPARATE_UID_GID = False  # AppArmor 不支持按 UID/GID 区分放行


def aa_escape_path(p):
    """AppArmor 规则路径转义（含双引号与特殊字符时包裹双引号）。"""
    p = (p or '').replace('\\', '/')
    if any(c in p for c in ('"', ' ', '{', '}', ',', '[', ']')):
        return '"%s"' % p.replace('"', '\\"')
    return p


def build_apparmor_policy_text(global_cfg, dir_rules, whitelist, binaries=None, profile_ns='tg_prehook'):
    """生成 AppArmor profile 文本（纯函数，便于单测与预览）。

    策略模型（deny-by-default 针对受保护路径，对白名单二进制授予写权限）：
      - 生成主 profile 约束站点服务二进制（php-fpm 等）；
      - 在该 profile 内：对保护目录写权限置为 deny 规则（deny 优先级高于普通 allow），
        仅对 exclude_dir / file 白名单路径显式 allow rw（AppArmor 中更具体的子路径规则优先于父目录规则，
        而显式 deny 在 AppArmor 中优先级最高，故此处采用「按目录聚合非白名单区间」不如用子 profile 帽子法清晰）。
    为让「白名单例外」在 AppArmor 语义下严格成立，本生成器采用
      1) 主 profile（约束站点 PHP/Nginx 二进制）：默认 allow r，对保护目录非排除部分 deny wkl；
      2) 对白名单进程：若其是独立二进制，生成独立的 allow profile（包含受保护目录 w），
         或通过 ix (inherit profile) 跳转到 unconfined 不现实——因此白名单二进制默认以 profile 切换
         规则 <exe> Px -> profile_tg_wl_<n> 接入带写权限的子 profile。
    同时返回 meta 说明粒度受限项，供面板提示。
    """
    lines = [
        '#include <tunables/global>',
        '',
        'profile tg_prehook_main flags=(attach_disconnected,mediate_deleted) {',
        '  #include <abstractions/base>',
        '  #include <abstractions/php>',
        '',
        '  # 基础执行与库加载权限（保持 PHP-FPM/Nginx 正常工作）',
        '  /usr/bin/** rmx,',
        '  /usr/sbin/** rmx,',
        '  /usr/lib/** rmx,',
        '  /lib/** rmx,',
        '  /etc/** r,',
        '  /tmp/** rw,',
        '',
    ]
    # 用户组/UID 白名单在 AppArmor 下不可分 UID 表达，记入受限提示
    has_user_group_wl = any(w['kind'] in ('user', 'group') for w in whitelist)
    limited_notes = []
    if has_user_group_wl:
        limited_notes.append('AppArmor 不支持按用户/用户组(UID/GID)区分放行，用户/组白名单在 AppArmor 模式下不生效')
    for w in whitelist:
        if w['kind'] == 'process' and any(ch in w['pattern'] for ch in '*?'):
            limited_notes.append('进程白名单含通配符 "%s"，AppArmor 仅按精确路径放行，已跳过通配项' % w['pattern'])

    # 受保护目录：主 profile 只授予 r（读），不显式授予 w —— 利用 AppArmor 默认拒绝（implicit deny）
    # 机制实现「非白名单不可写」，这样白名单子路径/单文件直接写 allow rwlk 就能生效（若使用显式 deny
    # 规则反而会压过一切 allow，导致白名单目录也无法写入）。
    for d in dir_rules:
        p = aa_escape_path(d['path'].rstrip('/') or '/')
        lines.append('  # 保护目录（隐式拒绝写入/创建/删除/重命名，除非下方白名单显式放行）：%s' % d['path'])
        lines.append('  %s/** r,          # 只读允许' % p)
        lines.append('  %s/ r,' % p)
    for w in whitelist:
        if w['kind'] in ('exclude_dir', 'file'):
            pat = w['pattern'].replace('\\', '/')
            if '*' not in pat and '?' not in pat:
                ep = aa_escape_path(pat.rstrip('/') or '/')
                lines.append('  allow %s rwlk,' % ep)
                lines.append('  allow %s/** rwlk,' % ep)
            else:
                lines.append('  allow %s rwlk,   # glob 白名单' % aa_escape_path(pat))
    # 临时放行目录（由后台服务传入）
    for win in global_cfg.get('pass_windows', []):
        pat = str(win).replace('\\', '/')
        if not any(ch in pat for ch in '*?'):
            ep = aa_escape_path(pat.rstrip('/') or '/')
            lines.append('  allow %s rwlk,   # 临时放行（到期由后台服务移除并重载 profile）' % ep)
    # 二进制执行与域名 socket
    lines += [
        '  /usr/sbin/php-fpm* Px -> tg_prehook_main,',
        '  network inet stream,',
        '  network inet6 stream,',
        '}',
        '',
    ]
    # 白名单二进制 profile：对保护目录有写权限（命名 profile，供 Px 切换或管理员 bind 使用）
    wl_bins = []
    for w in whitelist:
        if w['kind'] == 'process':
            pat = w['pattern']
            if pat.startswith('/') and not any(ch in pat for ch in '*?'):
                wl_bins.append(pat)
    for idx, b in enumerate(sorted(set(wl_bins))):
        lines.append('profile tg_prehook_wl_%d "%s" flags=(attach_disconnected,mediate_deleted) {' % (idx, b))
        lines.append('  #include <abstractions/base>')
        lines.append('  %s rmx,' % aa_escape_path(b))
        for d in dir_rules:
            ep = aa_escape_path(d['path'].rstrip('/') or '/')
            lines.append('  allow %s rwlk,' % ep)
            lines.append('  allow %s/** rwlk,' % ep)
        lines.append('}')
        lines.append('')

    meta = {
        'granularity_limited': bool(limited_notes),
        'limited_notes': limited_notes,
        'uid_gid_supported': SUPPORTED_SEPARATE_UID_GID,
        'whitelist_binaries': sorted(set(wl_bins)),
        'protected_count': len(dir_rules),
    }
    return '\n'.join(lines), meta


def render_main_profile_for_binaries(text, binaries):
    """把主 profile 名绑定到具体受保护二进制（生成主 profile 中可被执行的二进制加载入口说明）。"""
    # 在实际下发时，调用方还会生成 <binary> 文件 profile 引用 include 或 Px 切换；
    # 最小集成片段默认直接对常用 PHP/Nginx 二进制各生成一份继承同样规则的 profile 块。
    blocks = []
    lines = text.split('\n')
    # 抽取主 profile 主体（去掉 php-fpm Px 自引用行）
    body_start = next(i for i, l in enumerate(lines) if l.startswith('profile tg_prehook_main'))
    body_end = next(i for i in range(body_start, len(lines)) if lines[i] == '}')
    body = lines[body_start:body_end + 1]
    for b in binaries:
        b_esc = aa_escape_path(b)
        out = []
        for l in body:
            l2 = l.replace('profile tg_prehook_main', 'profile %s' % b_esc, 1)
            l2 = l2.replace('Px -> tg_prehook_main,', 'Px,')
            out.append(l2)
        blocks.append('\n'.join(out))
    tail = '\n'.join(lines[body_end + 1:])
    return '\n\n'.join(blocks) + '\n' + tail


def apparmor_profile_files(profile_dir, global_cfg, dir_rules, whitelist, binaries=None):
    """生成并写入 /etc/apparmor.d/ 下的 profile 文件列表（调用方负责执行 apparmor_parser -r）。"""
    binaries = binaries or ['/usr/sbin/php-fpm', '/usr/bin/php', '/usr/bin/php8.0', '/usr/bin/php8.1',
                            '/usr/bin/php8.2', '/usr/bin/php8.3', '/usr/sbin/nginx']
    base_text, meta = build_apparmor_policy_text(global_cfg, dir_rules, whitelist, binaries=binaries)
    full_text = render_main_profile_for_binaries(base_text, binaries)
    if not os.path.isdir(profile_dir):
        raise IOError('AppArmor 策略目录不存在: %s' % profile_dir)
    fpath = os.path.join(profile_dir, 'tamper_guard_prehook')
    tmp = fpath + '.tmp'
    with open(tmp, 'w', encoding='utf-8', newline='\n') as f:
        f.write(full_text)
    os.replace(tmp, fpath)
    return fpath, meta
