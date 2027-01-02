#!/usr/bin/env bash
# =============================================================================
# Tamper Guard 一键安装脚本（含 eBPF / AppArmor 前置拦截 + MySQL/PostgreSQL 数据库防篡改 + 邮件提醒 + 在线更新/补丁中心）
# 仓库: https://github.com/ikkjz/tamper-guard
#
# 远程一键安装（推荐 root 执行）：
#   curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash
#
# 带参数远程执行：
#   curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash -s -- --no-pip
#
# 本地克隆后执行：
#   sudo bash install.sh
#
# 模式：
#   （默认 full）      安装或升级防篡改插件 + 集成前置拦截 + 编译 eBPF + 启动服务
#   --prehook-only     只给服务器上已有的 tamper_guard 插件集成前置拦截
#   --rollback-prehook 回滚最近一次前置拦截补丁（恢复 4 个被改原文件并重新自检封存）
# =============================================================================
set -euo pipefail

REPO="ikkjz/tamper-guard"
BRANCH="main"
TARGET=""
DATA_DIR="${TG_DATA_DIR:-/www/server/tamper_guard}"
MODE="full"
BACKUP_DIR=""
WITH_DBG=1
WITH_MAIL=1
WITH_ONLINE=1
INSTALL_DEPS=1
BUILD_EBPF=1
INSTALL_PIP=1
RUN_BASELINE="auto"    # auto: 全新安装执行基线，升级跳过；yes / no
RESTART_PANEL=0
DRY_RUN=0

# ---------- 输出与工具 ----------
if [ -t 1 ]; then
    C_RED='\033[0;31m'; C_GRN='\033[0;32m'; C_YEL='\033[0;33m'; C_BLU='\033[0;36m'; C_RST='\033[0m'
else
    C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_RST=''
fi

info() { printf "${C_BLU}[INFO]${C_RST} %s\n" "$*"; }
ok()   { printf "${C_GRN}[ OK ]${C_RST} %s\n" "$*"; }
warn() { printf "${C_YEL}[WARN]${C_RST} %s\n" "$*" >&2; }
die()  { printf "${C_RED}[FAIL]${C_RST} %s\n" "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Tamper Guard 一键安装脚本（含 eBPF / AppArmor 前置拦截 + MySQL/PostgreSQL 数据库防篡改 + 邮件提醒 + 在线更新/补丁中心）

远程一键安装（推荐 root 执行）：
  curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash

带参数远程执行：
  curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/install.sh | sudo bash -s -- --no-pip

本地克隆后执行：
  sudo bash install.sh

运行模式：
  （默认 full）       安装或升级插件 + 前置拦截 + MySQL/PG 数据库防篡改 + 邮件提醒 + 在线更新/补丁中心
  --prehook-only      只集成文件【前置拦截】（不动数据库防篡改、邮件提醒与在线中心）
  --dbg-only          只给已有插件集成【数据库防篡改】（跳过前置补丁与 eBPF 编译）
  --mail-only         只给已有插件集成【邮件提醒】
  --online-only       只给已有插件集成【在线更新/补丁中心 + 首次隐私协议】
  --rollback-prehook  回滚最近一次前置拦截补丁（恢复 4 个被改原文件并重新自检封存）
  --rollback-dbg      回滚最近一次数据库防篡改补丁（恢复 3 个被改文件并重新自检封存）
  --rollback-mail     回滚最近一次邮件提醒补丁（恢复 3 个被改文件并重新自检封存）
  --rollback-online   回滚最近一次在线中心补丁（恢复 2 个被改文件并重新自检封存）
                      多层补丁同时存在时请按 online → mail → dbg → prehook 逆序回滚

可选参数：
  --target <目录>         插件安装目录（默认 /www/server/panel/plugin/tamper_guard）
  --panel-dir <目录>      宝塔面板根目录，等价于 --target <目录>/plugin/tamper_guard
  --data-dir <目录>       数据与数据库目录（默认 /www/server/tamper_guard）
  --branch <分支或标签>   远程下载的分支/标签/提交（默认 main）
  --repo <owner/repo>     GitHub 仓库（默认 ikkjz/tamper-guard）
  --backup <备份目录>     配合回滚参数指定备份目录
  --no-dbg                全量模式下跳过数据库防篡改集成
  --no-mail               全量模式下跳过邮件提醒集成
  --no-online             全量模式下跳过在线更新/补丁中心集成（含首次隐私协议）
  --no-deps               不自动 apt/yum 安装 eBPF 编译依赖
  --no-ebpf               跳过 eBPF 编译（前置拦截将走 AppArmor 或自动回退）
  --no-pip                不安装 yara/blake3/pymysql 等可选 Python 加速与驱动库
  --baseline              升级后额外执行一次增量基线扫描（默认升级不扫描；首次安装总会建初始基线）
  --restart-panel         安装完成后重启宝塔面板以刷新菜单缓存
  --dry-run               只做环境与补丁预检，不修改任何文件
  -h, --help              显示帮助
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --target)           TARGET="${2:-}"; shift 2 ;;
        --panel-dir)        TARGET="${2%/}/plugin/tamper_guard"; shift 2 ;;
        --data-dir)         DATA_DIR="${2:-}"; shift 2 ;;
        --branch)           BRANCH="${2:-}"; shift 2 ;;
        --repo)             REPO="${2:-}"; shift 2 ;;
        --backup)           BACKUP_DIR="${2:-}"; shift 2 ;;
        --no-deps)          INSTALL_DEPS=0; shift ;;
        --no-ebpf)          BUILD_EBPF=0; shift ;;
        --no-pip)           INSTALL_PIP=0; shift ;;
        --no-dbg)           WITH_DBG=0; shift ;;
        --no-mail)          WITH_MAIL=0; shift ;;
        --no-online)        WITH_ONLINE=0; shift ;;
        --baseline)         RUN_BASELINE="yes"; shift ;;
        --restart-panel)    RESTART_PANEL=1; shift ;;
        --dry-run)          DRY_RUN=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        full|--full)        MODE="full"; shift ;;
        prehook-only|--prehook-only) MODE="prehook-only"; WITH_DBG=0; WITH_MAIL=0; WITH_ONLINE=0; shift ;;
        dbg-only|--dbg-only) MODE="dbg-only"; WITH_DBG=1; WITH_MAIL=0; WITH_ONLINE=0; BUILD_EBPF=0; INSTALL_DEPS=0; shift ;;
        mail-only|--mail-only) MODE="mail-only"; WITH_DBG=0; WITH_MAIL=1; WITH_ONLINE=0; BUILD_EBPF=0; INSTALL_DEPS=0; shift ;;
        online-only|--online-only) MODE="online-only"; WITH_DBG=0; WITH_MAIL=0; WITH_ONLINE=1; BUILD_EBPF=0; INSTALL_DEPS=0; shift ;;
        rollback-prehook|--rollback-prehook) MODE="rollback-prehook"; shift ;;
        rollback-dbg|--rollback-dbg) MODE="rollback-dbg"; shift ;;
        rollback-mail|--rollback-mail) MODE="rollback-mail"; shift ;;
        rollback-online|--rollback-online) MODE="rollback-online"; shift ;;
        *) die "未知参数: $1（使用 --help 查看帮助）" ;;
    esac
done

[ -n "$TARGET" ] || TARGET="/www/server/panel/plugin/tamper_guard"
export TG_DATA_DIR="$DATA_DIR"

# ---------- Python 解释器选择（优先宝塔自带 pyenv） ----------
get_python() {
    local p
    for p in /www/server/panel/pyenv/bin/python3 /www/server/panel/pyenv/bin/python; do
        if [ -x "$p" ]; then printf '%s' "$p"; return 0; fi
    done
    for p in btpython python3 python; do
        if command -v "$p" >/dev/null 2>&1; then command -v "$p"; return 0; fi
    done
    return 1
}

PY="$(get_python || true)"
[ -n "$PY" ] || die "未找到可用的 Python 解释器（python3）"

restart_tamper_service() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && systemctl cat tamper_guard.service >/dev/null 2>&1; then
        systemctl restart tamper_guard
    elif [ -x /etc/init.d/tamper_guard ]; then
        /etc/init.d/tamper_guard restart
    else
        warn "未找到 tamper_guard systemd/init 服务，可稍后手工启动或访问面板插件页触发启动"
    fi
}

re_seal_plugin() {
    info "重新封存插件自检清单（self-seal）..."
    if TG_DATA_DIR="$DATA_DIR" "$PY" "$TARGET/tg_ctl.py" self-seal; then
        ok "自检封存完成"
    else
        warn "自检封存返回非零，可稍后在面板「自检」页点击重新封存"
    fi
}

# ---------- 参数与帮助完成后做权限检查 ----------
if [ "$DRY_RUN" -ne 1 ] && [ "${EUID:-$(id -u)}" -ne 0 ]; then
    die "请使用 root 权限运行（例如：sudo bash install.sh 或 curl ... | sudo bash）"
fi

echo "=============================================================="
echo "  Tamper Guard 一键安装  (repo: $REPO@$BRANCH)"
echo "  模式: $MODE   插件目录: $TARGET"
echo "  数据目录: $DATA_DIR   Python: $PY ($($PY -V 2>&1))"
echo "=============================================================="

# ---------- 回滚前置拦截模式 ----------
if [ "$MODE" = "rollback-prehook" ]; then
    [ -d "$TARGET" ] || die "插件目录不存在: $TARGET"
    if [ -z "$BACKUP_DIR" ]; then
        BACKUP_DIR="$(ls -dt "$(dirname "$TARGET")"/tamper_guard_prehook_backup_* 2>/dev/null | head -n 1 || true)"
    fi
    [ -n "$BACKUP_DIR" ] && [ -d "$BACKUP_DIR" ] || die "未找到可用的 prehook 备份目录，请用 --backup 指定"
    info "使用备份目录回滚: $BACKUP_DIR"
    if [ "$DRY_RUN" -eq 1 ]; then ok "dry-run 完成，未做修改"; exit 0; fi
    for pair in "tg_core.py.bak:tg_core.py" "tamper_guard_main.py.bak:tamper_guard_main.py" "tamper_daemon.py.bak:tamper_daemon.py" "index.html.bak:index.html"; do
        src_b="$BACKUP_DIR/${pair%%:*}"
        dst_b="$TARGET/${pair##*:}"
        [ -f "$src_b" ] && cp -a "$src_b" "$dst_b" && info "已恢复 $dst_b"
    done
    re_seal_plugin
    restart_tamper_service || warn "服务重启未完成，请手工检查"
    ok "前置拦截补丁已回滚。新增目录 prehook_kit/ prehook/ 可手工删除。"
    exit 0
fi

# ---------- 回滚数据库防篡改模式 ----------
if [ "$MODE" = "rollback-dbg" ]; then
    [ -d "$TARGET" ] || die "插件目录不存在: $TARGET"
    DBG_BAK="$BACKUP_DIR"
    if [ -z "$DBG_BAK" ]; then
        DBG_BAK="$(ls -dt "$(dirname "$TARGET")"/tamper_guard_dbg_backup_* 2>/dev/null | head -n 1 || true)"
    fi
    # 兼容备份目录后缀可能是 .orig 命名（apply_dbg_upgrade.py 备份为 <文件名>.orig）
    [ -n "$DBG_BAK" ] && [ -d "$DBG_BAK" ] || die "未找到可用的数据库防篡改备份目录（tamper_guard_dbg_backup_*），请用 --backup 指定"
    # 定位存放备份源码的位置（优先本地源码目录或临时下载）
    info "使用备份目录回滚数据库防篡改: $DBG_BAK"
    if [ "$DRY_RUN" -eq 1 ]; then ok "dry-run 完成，未做修改"; exit 0; fi
    for fn in tamper_guard_main.py tamper_daemon.py index.html; do
        if [ -f "$DBG_BAK/$fn.orig" ]; then
            cp -a "$DBG_BAK/$fn.orig" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        elif [ -f "$DBG_BAK/$fn" ]; then
            cp -a "$DBG_BAK/$fn" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        fi
    done
    rm -rf "$TARGET/db_guard" "$TARGET/db_guard_panel_api.py" "$TARGET/static/js/dbg.js" "$TARGET/static/css/dbg.css"
    re_seal_plugin
    restart_tamper_service || warn "服务重启未完成，请手工检查"
    ok "数据库防篡改已回滚（SQLite 中 db_guard_* 新表保留不影响原功能）。"
    exit 0
fi

# ---------- 回滚邮件提醒模式 ----------
if [ "$MODE" = "rollback-mail" ]; then
    [ -d "$TARGET" ] || die "插件目录不存在: $TARGET"
    MAIL_BAK="$BACKUP_DIR"
    if [ -z "$MAIL_BAK" ]; then
        MAIL_BAK="$(ls -dt "$(dirname "$TARGET")"/tamper_guard_mail_backup_* 2>/dev/null | head -n 1 || true)"
    fi
    [ -n "$MAIL_BAK" ] && [ -d "$MAIL_BAK" ] || die "未找到可用的邮件提醒备份目录（tamper_guard_mail_backup_*），请用 --backup 指定"
    info "使用备份目录回滚邮件提醒: $MAIL_BAK"
    if [ "$DRY_RUN" -eq 1 ]; then ok "dry-run 完成，未做修改"; exit 0; fi
    for fn in tg_core.py tamper_guard_main.py index.html; do
        if [ -f "$MAIL_BAK/$fn.orig" ]; then
            cp -a "$MAIL_BAK/$fn.orig" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        elif [ -f "$MAIL_BAK/$fn" ]; then
            cp -a "$MAIL_BAK/$fn" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        fi
    done
    rm -f "$TARGET/mail_notify.py" "$TARGET/mail_notify_api.py" "$TARGET/static/js/mail.js" "$TARGET/static/css/mail.css"
    re_seal_plugin
    restart_tamper_service || warn "服务重启未完成，请手工检查"
    ok "邮件提醒已回滚（mail_notify_logs 表保留不影响原功能）。"
    exit 0
fi

# ---------- 回滚在线更新/补丁中心模式 ----------
if [ "$MODE" = "rollback-online" ]; then
    [ -d "$TARGET" ] || die "插件目录不存在: $TARGET"
    ON_BAK="$BACKUP_DIR"
    if [ -z "$ON_BAK" ]; then
        ON_BAK="$(ls -dt "$(dirname "$TARGET")"/tamper_guard_online_backup_* 2>/dev/null | head -n 1 || true)"
    fi
    [ -n "$ON_BAK" ] && [ -d "$ON_BAK" ] || die "未找到可用的在线中心备份目录（tamper_guard_online_backup_*），请用 --backup 指定"
    info "使用备份目录回滚在线中心: $ON_BAK"
    if [ "$DRY_RUN" -eq 1 ]; then ok "dry-run 完成，未做修改"; exit 0; fi
    for fn in tamper_guard_main.py index.html; do
        if [ -f "$ON_BAK/$fn.orig" ]; then
            cp -a "$ON_BAK/$fn.orig" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        elif [ -f "$ON_BAK/$fn" ]; then
            cp -a "$ON_BAK/$fn" "$TARGET/$fn"
            info "已恢复原文件 $TARGET/$fn"
        fi
    done
    rm -f "$TARGET/online_update.py" "$TARGET/online_center_api.py" "$TARGET/static/js/online.js" "$TARGET/static/css/online.css"
    re_seal_plugin
    restart_tamper_service || warn "服务重启未完成，请手工检查"
    ok "在线更新/补丁中心已回滚（在线日志与隐私协议记录保留不影响原功能）。"
    exit 0
fi

# ---------- 检查目标插件是否已存在 / 已打过前置补丁 ----------
EXISTING=0
ALREADY_PATCHED=0
if [ -f "$TARGET/tg_core.py" ]; then
    EXISTING=1
fi
if [ "$EXISTING" -eq 1 ] && grep -q "prehook_panel_api" "$TARGET/tamper_guard_main.py" 2>/dev/null \
    && grep -q "prehook_kit" "$TARGET/tamper_daemon.py" 2>/dev/null; then
    ALREADY_PATCHED=1
fi

if [ "$MODE" = "prehook-only" ] || [ "$MODE" = "dbg-only" ] || [ "$MODE" = "mail-only" ] || [ "$MODE" = "online-only" ]; then
    if [ "$EXISTING" -eq 0 ]; then
        die "$MODE 模式要求目标目录已安装 tamper_guard（缺少 $TARGET/tg_core.py）"
    fi
fi

info "目标现状: 已安装插件=$EXISTING, 已集成前置补丁=$ALREADY_PATCHED"

# ---------- 定位或下载源码 ----------
SRC_DIR=""
TMP_WORK=""
cleanup_tmp() {
    if [ -n "$TMP_WORK" ] && [ -d "$TMP_WORK" ]; then
        rm -rf "$TMP_WORK"
    fi
    return 0
}
trap cleanup_tmp EXIT

SCRIPT_SELF="${BASH_SOURCE[0]:-}"
if [ -n "$SCRIPT_SELF" ] && [ -f "$SCRIPT_SELF" ]; then
    SELF_DIR="$(cd "$(dirname "$SCRIPT_SELF")" >/dev/null 2>&1 && pwd || true)"
    if [ -n "$SELF_DIR" ] && [ -f "$SELF_DIR/tamper_guard/tg_core.py" ] \
        && [ -f "$SELF_DIR/prehook_upgrade/apply_upgrade.py" ]; then
        SRC_DIR="$SELF_DIR"
        info "检测到本地源码目录，直接使用: $SRC_DIR"
    fi
fi

if [ -z "$SRC_DIR" ]; then
    TMP_WORK="$(mktemp -d /tmp/tamper-guard-install.XXXXXX)"
    ARCHIVE="$TMP_WORK/source.tar.gz"
    URL="https://github.com/${REPO}/archive/${BRANCH}.tar.gz"
    info "正在下载源码包: $URL"
    if command -v curl >/dev/null 2>&1; then
        curl -fL --connect-timeout 15 --max-time 180 -o "$ARCHIVE" "$URL" || die "下载失败（检查网络或改用 git clone 后本地执行 bash install.sh）"
    elif command -v wget >/dev/null 2>&1; then
        wget -O "$ARCHIVE" -T 180 "$URL" || die "下载失败（检查网络或改用 git clone 后本地执行 bash install.sh）"
    else
        die "系统缺少 curl 和 wget，无法自动下载，请先安装 curl 或手动克隆仓库"
    fi
    mkdir -p "$TMP_WORK/extract"
    tar -xzf "$ARCHIVE" -C "$TMP_WORK/extract" || die "解压源码包失败"
    SRC_DIR="$(find "$TMP_WORK/extract" -maxdepth 1 -mindepth 1 -type d | head -n 1)"
    [ -n "$SRC_DIR" ] && [ -d "$SRC_DIR/prehook_upgrade" ] || die "源码包结构不符合预期"
    ok "源码下载并解压完成"
fi

# 本地 dry-run 时只跑预检
if [ "$DRY_RUN" -eq 1 ]; then
    info "dry-run：检查内核与编译环境..."
    [ -f /sys/kernel/btf/vmlinux ] && ok "内核 BTF 存在" || warn "内核 BTF 不存在（/sys/kernel/btf/vmlinux），eBPF 编译将跳过"
    if [ "$EXISTING" -eq 1 ]; then
        if [ "$MODE" != "dbg-only" ] && [ "$MODE" != "mail-only" ] && [ "$MODE" != "online-only" ] && [ "$ALREADY_PATCHED" -eq 0 ]; then
            "$PY" "$SRC_DIR/prehook_upgrade/apply_upgrade.py" --target "$TARGET" --dry-run
        else
            ok "目标已集成前置补丁（或为单模块模式），跳过前置补丁写入"
        fi
        if [ "$WITH_DBG" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_dbg_upgrade.py" ]; then
            "$PY" "$SRC_DIR/prehook_upgrade/apply_dbg_upgrade.py" --target "$TARGET" --dry-run
        fi
        if [ "$WITH_MAIL" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_mail_upgrade.py" ]; then
            "$PY" "$SRC_DIR/prehook_upgrade/apply_mail_upgrade.py" --target "$TARGET" --dry-run
        fi
        if [ "$WITH_ONLINE" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_online_upgrade.py" ]; then
            "$PY" "$SRC_DIR/prehook_upgrade/apply_online_upgrade.py" --target "$TARGET" --dry-run
        fi
    fi
    ok "dry-run 预检通过，未修改任何文件"
    exit 0
fi

# ---------- 1. 安装或同步原插件文件 ----------
if [ "$MODE" = "full" ]; then
    mkdir -p "$TARGET" "$DATA_DIR/backups"
    if [ "$EXISTING" -eq 1 ]; then
        PKG_BAK="$DATA_DIR/backups/plugin_before_prehook_$(date +%Y%m%d_%H%M%S).tar.gz"
        info "备份当前插件目录到: $PKG_BAK"
        tar -czf "$PKG_BAK" -C "$TARGET" . 2>/dev/null || warn "插件目录打包备份失败，继续执行（apply_upgrade 仍会备份被改的 4 个文件）"
    fi
    info "同步 tamper_guard 插件源码到 $TARGET ..."
    cp -a "$SRC_DIR/tamper_guard/." "$TARGET/"
    chmod +x "$TARGET/install.sh" "$TARGET/uninstall.sh" "$TARGET/tg_ctl.py" 2>/dev/null || true
    ok "原插件文件同步完成（用户配置与数据库位于数据目录，不会被覆盖）"
fi

# ---------- 2. 集成前置拦截（幂等） ----------
if [ "$MODE" = "dbg-only" ] || [ "$MODE" = "mail-only" ] || [ "$MODE" = "online-only" ]; then
    info "单模块模式：跳过前置拦截补丁集成"
elif [ "$ALREADY_PATCHED" -eq 1 ]; then
    info "已集成前置补丁，仅刷新 prehook_kit / 前端 / API 文件并执行幂等数据库迁移..."
    KIT_DIR="$TARGET/prehook_kit"
    mkdir -p "$KIT_DIR" "$TARGET/prehook" "$TARGET/static/js" "$TARGET/static/css"
    for sub in db policy backend ebpf; do
        mkdir -p "$KIT_DIR/$sub"
        cp -a "$SRC_DIR/prehook_upgrade/$sub/." "$KIT_DIR/$sub/"
    done
    cp -a "$SRC_DIR/prehook_upgrade/api/panel_api_snippet.py" "$TARGET/prehook_panel_api.py"
    cp -a "$SRC_DIR/prehook_upgrade/frontend/prehook.js" "$SRC_DIR/prehook_upgrade/frontend/prehook.css" "$TARGET/prehook/"
    cp -a "$SRC_DIR/prehook_upgrade/frontend/prehook.js" "$TARGET/static/js/prehook.js"
    cp -a "$SRC_DIR/prehook_upgrade/frontend/prehook.css" "$TARGET/static/css/prehook.css"
    TG_DATA_DIR="$DATA_DIR" "$PY" -c "
import sys, os
sys.path.insert(0, '$TARGET')
import tg_core
con = tg_core.get_db()
sys.path.insert(0, '$KIT_DIR/db')
import migrate
print('prehook db migrate:', migrate.migrate_db(con))
con.close()
" || warn "数据库增量迁移提示：可稍后由守护进程启动时自动执行"
else
    info "前置拦截补丁预检..."
    "$PY" "$SRC_DIR/prehook_upgrade/apply_upgrade.py" --target "$TARGET" --dry-run
    info "应用前置拦截补丁（自动备份原 4 文件）..."
    TG_DATA_DIR="$DATA_DIR" "$PY" "$SRC_DIR/prehook_upgrade/apply_upgrade.py" --target "$TARGET"
fi

chmod +x "$TARGET/prehook_kit/ebpf/build.sh" 2>/dev/null || true

# ---------- 2.5 集成数据库防篡改（MySQL / PostgreSQL） ----------
DBG_OK=0
if [ "$WITH_DBG" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_dbg_upgrade.py" ]; then
    echo "--------------------------------------------------------------"
    info "集成数据库防篡改模块（SQL 透明代理防火墙 + 基线快照自动恢复）..."
    "$PY" "$SRC_DIR/prehook_upgrade/apply_dbg_upgrade.py" --target "$TARGET"
    DBG_OK=1
    if [ "$INSTALL_PIP" -eq 1 ]; then
        info "安装 MySQL 基线巡检轻量驱动 pymysql（失败不阻断安装）..."
        "$PY" -m pip install --disable-pip-version-check pymysql >/dev/null 2>&1 || warn "pymysql 自动安装未完成，可在面板「数据库防篡改」页点击「安装MySQL驱动」重试"
    fi
fi

# ---------- 2.6 集成邮件提醒（篡改发邮件） ----------
MAIL_OK=0
if [ "$WITH_MAIL" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_mail_upgrade.py" ]; then
    echo "--------------------------------------------------------------"
    info "集成邮件提醒模块（纯标准库 SMTP，篡改自动发邮件）..."
    "$PY" "$SRC_DIR/prehook_upgrade/apply_mail_upgrade.py" --target "$TARGET"
    MAIL_OK=1
fi

# ---------- 2.7 集成在线更新/补丁中心与首次隐私协议 ----------
ONLINE_OK=0
if [ "$WITH_ONLINE" -eq 1 ] && [ -f "$SRC_DIR/prehook_upgrade/apply_online_upgrade.py" ]; then
    echo "--------------------------------------------------------------"
    info "集成在线更新/补丁中心与首次隐私协议..."
    "$PY" "$SRC_DIR/prehook_upgrade/apply_online_upgrade.py" --target "$TARGET"
    ONLINE_OK=1
fi

# ---------- 3. eBPF 编译（失败自动降级，绝不阻断整体安装） ----------
EBPF_OK=0
BPF_DIR="$TARGET/prehook_kit/ebpf"
if [ "$BUILD_EBPF" -eq 1 ] && [ "$(uname -s)" = "Linux" ]; then
    echo "--------------------------------------------------------------"
    info "开始准备 eBPF 编译环境..."
    if [ ! -f /sys/kernel/btf/vmlinux ]; then
        warn "内核未导出 BTF（/sys/kernel/btf/vmlinux 不存在），跳过 eBPF 编译"
        warn "前置拦截将自动尝试 AppArmor；若也不支持会回退到原有事后恢复模式"
    else
        if [ "$INSTALL_DEPS" -eq 1 ]; then
            need_dep=0
            for cmd in clang bpftool cc; do command -v "$cmd" >/dev/null 2>&1 || need_dep=1; done
            [ -f /usr/include/bpf/bpf_helpers.h ] || need_dep=1
            if [ "$need_dep" -eq 1 ]; then
                if command -v apt-get >/dev/null 2>&1; then
                    info "使用 apt-get 安装 eBPF 编译依赖（失败仅提示，不影响原防篡改使用）..."
                    DEBIAN_FRONTEND=noninteractive timeout 120 apt-get update -y </dev/null >/dev/null 2>&1 || warn "apt-get update 未完成"
                    DEBIAN_FRONTEND=noninteractive timeout 240 apt-get install -y --no-install-recommends \
                        clang llvm libbpf-dev libelf-dev zlib1g-dev gcc </dev/null || warn "部分基础编译依赖安装失败"
                    DEBIAN_FRONTEND=noninteractive timeout 120 apt-get install -y bpftool </dev/null \
                        || DEBIAN_FRONTEND=noninteractive timeout 120 apt-get install -y linux-tools-common linux-tools-generic </dev/null \
                        || warn "bpftool 自动安装失败，可稍后手工安装"
                elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
                    YUM_CMD="$(command -v dnf || command -v yum)"
                    info "使用 $YUM_CMD 安装 eBPF 编译依赖（CentOS 7 等老系统可能需要先启用 EPEL）..."
                    timeout 240 "$YUM_CMD" install -y clang llvm libbpf-devel elfutils-libelf-devel zlib-devel gcc </dev/null || warn "部分基础编译依赖安装失败"
                    timeout 120 "$YUM_CMD" install -y bpftool </dev/null || warn "bpftool 自动安装失败（可尝试启用 epel-release 后重跑）"
                else
                    warn "未识别的包管理器（非 apt/dnf/yum），跳过自动安装编译依赖"
                fi
            else
                ok "编译依赖已就绪，跳过包安装"
            fi
        fi

        if command -v clang >/dev/null 2>&1 && command -v bpftool >/dev/null 2>&1 && command -v cc >/dev/null 2>&1; then
            info "执行 ebpf/build.sh 编译 BPF 字节码与 loader..."
            if (cd "$BPF_DIR" && bash build.sh); then
                chmod +x "$BPF_DIR/tg_prehook_loader" 2>/dev/null || true
                info "运行 loader check 真加载自检（验证当前内核是否允许挂载 BPF LSM）..."
                if "$BPF_DIR/tg_prehook_loader" check "$BPF_DIR/tg_prehook.bpf.o"; then
                    EBPF_OK=1
                    ok "eBPF BPF LSM 编译并通过内核真加载自检！"
                else
                    warn "编译产物已生成，但内核拒绝了 BPF LSM 挂载自检"
                    warn "常见原因：内核未开启 CONFIG_BPF_LSM、未在启动参数 lsm= 中包含 bpf、或开启了 Secure Boot 限制"
                    warn "插件已安装成功，前置拦截会在面板显示原因并自动降级（AppArmor 或事后恢复兜底）"
                fi
            else
                warn "eBPF 编译失败（不阻断安装），前置拦截将尝试 AppArmor 或回退原事后恢复模式"
            fi
        else
            warn "编译工具仍不完整（需 clang / bpftool / cc），跳过 eBPF 编译"
        fi
    fi
else
    info "已跳过 eBPF 编译（--no-ebpf 或非 Linux 环境）"
fi

# ---------- 4. 数据目录、自检封存与服务启动 ----------
if [ "$MODE" = "full" ]; then
    echo "--------------------------------------------------------------"
    if [ "$EXISTING" -eq 0 ]; then
        info "首次安装插件主体（初始化数据目录、建立基线、配置 systemd 与双路看门狗）..."
        # 子安装脚本默认写死 /www/server/tamper_guard，自定义 --data-dir 时先对齐再执行（确保 self-seal 在之后执行）
        if [ "$DATA_DIR" != "/www/server/tamper_guard" ]; then
            sed -i "s#^data_path=.*#data_path=$DATA_DIR#" "$TARGET/install.sh"
        fi
        # install.sh 内部的 self-seal 在步骤 8 执行，此时前置补丁已打完，封存的就是最终版本
        if [ "$INSTALL_PIP" -eq 0 ]; then export TG_SKIP_PIP=1; fi
        bash "$TARGET/install.sh" install
    else
        info "升级安装模式：初始化环境、按选项处理基线、重新自检封存并重启守护..."
        TG_DATA_DIR="$DATA_DIR" "$PY" "$TARGET/tg_ctl.py" init >/dev/null || true
        if [ "$RUN_BASELINE" = "yes" ]; then
            TG_DATA_DIR="$DATA_DIR" "$PY" "$TARGET/tg_ctl.py" baseline --quiet || warn "基线更新未完成，可稍后在面板重建基线"
        fi
        re_seal_plugin
        restart_tamper_service || warn "守护进程重启未完成，请检查 systemctl status tamper_guard"
    fi
else
    # prehook-only：插件原本已在运行，只需重新封存补丁文件并重启守护加载新钩子
    re_seal_plugin
    restart_tamper_service || warn "守护进程重启未完成，请检查 systemctl status tamper_guard"
fi

if [ "$RESTART_PANEL" -eq 1 ]; then
    if [ -x /etc/init.d/bt ]; then
        info "重启宝塔面板以刷新插件菜单缓存..."
        /etc/init.d/bt restart || warn "宝塔面板重启命令执行失败，请手动执行 bt restart"
    fi
fi

# ---------- 5. 安装结果汇总 ----------
echo ""
echo "=============================================================="
echo "  安装完成"
echo "  - 插件目录:      $TARGET"
echo "  - 数据/数据库:   $DATA_DIR"
if [ -f "$DATA_DIR/run/daemon.pid" ] && kill -0 "$(cat "$DATA_DIR/run/daemon.pid" 2>/dev/null)" 2>/dev/null; then
    echo "  - 守护进程:      运行中 (pid $(cat "$DATA_DIR/run/daemon.pid"))"
else
    echo "  - 守护进程:      未检测到 pid 文件，请检查 $DATA_DIR/logs/daemon.log"
fi
if [ "$EBPF_OK" -eq 1 ]; then
    echo "  - eBPF 前置拦截: 编译成功 + 内核挂载自检通过（可在面板开启前置拦截）"
else
    echo "  - eBPF 前置拦截: 未启用 BPF LSM（面板会自动选择 AppArmor 或回退事后恢复）"
fi
if [ "$DBG_OK" -eq 1 ]; then
    echo "  - 数据库防篡改:   已集成（MySQL/PG SQL防火墙代理 + 基线快照恢复）"
fi
if [ "$MAIL_OK" -eq 1 ]; then
    echo "  - 邮件提醒:       已集成（篡改/拦截自动发邮件，面板「邮件通知」配置 SMTP）"
fi
if [ "$ONLINE_OK" -eq 1 ]; then
    echo "  - 在线更新/补丁:  已集成（GitHub 补丁中心 + 在线升级 + 首次隐私协议）"
fi
echo "=============================================================="
echo "  使用入口：宝塔面板 → 软件商店 / 安全 → 服务器防篡改 → 「前置拦截模式」/「数据库防篡改」/「邮件通知」/「在线更新与补丁」"
echo "  若菜单未出现或样式未刷新，请按 Ctrl + F5 强制刷新浏览器缓存。"
echo "=============================================================="
