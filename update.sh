#!/usr/bin/env bash
# =============================================================================
# Tamper Guard 面板更新指令（一键更新 / 检查 / 拉补丁 / 回滚）
# 仓库: https://github.com/ikkjz/tamper-guard
#
# 远程一键更新（推荐 root 执行）：
#   curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash
#
# 常用子指令：
#   ... | sudo bash -s -- --check                      # 只检查远端版本
#   ... | sudo bash -s -- --dry-run                    # 更新预检
#   ... | sudo bash -s -- --list-patches               # 列出 GitHub 补丁目录
#   ... | sudo bash -s -- --patch prehook_upgrade/patches/xxx.diff --sha256 <hex>
#   ... | sudo bash -s -- --rollback                   # 回滚到最近一次更新前备份
#   ... | sudo bash -s -- --accept-privacy             # 非交互同意首次隐私协议
#
# 已安装插件内也可直接执行：
#   python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update [--check|--dry-run|--rollback]
#   python3 /www/server/panel/plugin/tamper_guard/update_cli.py check --json
# =============================================================================
set -euo pipefail

REPO="ikkjz/tamper-guard"
BRANCH="main"
TARGET="/www/server/panel/plugin/tamper_guard"
DATA_DIR="${TG_DATA_DIR:-/www/server/tamper_guard}"
PATCH_DIR=""
TOKEN=""
OP="update"
CLI_ARGS=()
DRY_RUN=0
JSON_OUT=0

if [ -t 1 ]; then
    C_RED='\033[0;31m'; C_GRN='\033[0;32m'; C_YEL='\033[0;33m'; C_BLU='\033[0;36m'; C_RST='\033[0m'
else
    C_RED=''; C_GRN=''; C_YEL=''; C_BLU=''; C_RST=''
fi
info() { printf "${C_BLU}[INFO]${C_RST} %s\n" "$*" >&2; }
ok()   { printf "${C_GRN}[ OK ]${C_RST} %s\n" "$*" >&2; }
die()  { printf "${C_RED}[FAIL]${C_RST} %s\n" "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
Tamper Guard 面板更新指令（与面板「在线更新与补丁」共用同一引擎、配置与数据库）

远程一键更新：
  curl -fsSL https://raw.githubusercontent.com/ikkjz/tamper-guard/main/update.sh | sudo bash

子指令：
  --check                     检查远端版本 / 最新提交（不修改文件）
  --list-patches              列出 GitHub 补丁目录中的 .diff / .patch
  --patch <仓库内路径>        拉取并应用指定补丁（可配合 --sha256 / --dry-run）
  --rollback                  回滚到最近一次在线更新前备份
  --patch-backup <目录>       回滚单个热补丁（按 tg_manifest.json 还原/删除）
  --privacy                   查看隐私协议同意状态；--accept-privacy 显式同意

常用参数：
  --target <目录>             插件目录（默认 /www/server/panel/plugin/tamper_guard）
  --data-dir <目录>           数据目录（默认 /www/server/tamper_guard）
  --repo <owner/repo>         GitHub 仓库（默认 ikkjz/tamper-guard）
  --branch <分支或标签>       默认 main
  --patch-dir <目录>          默认 prehook_upgrade/patches
  --token <GitHub Token>      本次请求临时使用，不落盘
  --sha256 <hex>              补丁 SHA256 校验值
  --backup <备份路径>         rollback 指定备份
  --dry-run                   只预检，不修改任何文件
  --no-restart                更新/回滚后不重启守护进程
  --accept-privacy            非交互确认首次隐私协议
  --json                      JSON 格式输出
  --timeout <秒>              网络超时（默认 180）
  -h, --help                  显示帮助

面板内等效命令：
  python3 /www/server/panel/plugin/tamper_guard/tg_ctl.py update
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --check)           OP="check"; shift ;;
        --list-patches)    OP="list-patches"; shift ;;
        --patch)           [ $# -ge 2 ] || die "--patch 需要指定补丁路径"; OP="patch"; CLI_ARGS+=("$2"); shift 2 ;;
        --rollback)        OP="rollback"; shift ;;
        --privacy)         OP="privacy"; shift ;;
        --patch-backup)    [ $# -ge 2 ] || die "--patch-backup 需要指定备份目录"; CLI_ARGS+=("--patch-backup" "$2"); shift 2 ;;
        --backup)          [ $# -ge 2 ] || die "--backup 需要指定备份路径"; CLI_ARGS+=("--backup" "$2"); shift 2 ;;
        --sha256)          [ $# -ge 2 ] || die "--sha256 需要指定摘要"; CLI_ARGS+=("--sha256" "$2"); shift 2 ;;
        --target)          TARGET="${2:-}"; shift 2 ;;
        --data-dir)        DATA_DIR="${2:-}"; shift 2 ;;
        --repo)            REPO="${2:-}"; shift 2 ;;
        --branch)          BRANCH="${2:-}"; shift 2 ;;
        --patch-dir)       PATCH_DIR="${2:-}"; shift 2 ;;
        --token)           TOKEN="${2:-}"; shift 2 ;;
        --timeout)         CLI_ARGS+=("--timeout" "${2:-}"); shift 2 ;;
        --dry-run)         CLI_ARGS+=("--dry-run"); DRY_RUN=1; shift ;;
        --no-restart)      CLI_ARGS+=("--no-restart"); shift ;;
        --accept-privacy|--accept) CLI_ARGS+=("--accept-privacy"); shift ;;
        --json)            CLI_ARGS+=("--json"); JSON_OUT=1; shift ;;
        -h|--help)         usage; exit 0 ;;
        *) die "未知参数: $1（使用 --help 查看帮助）" ;;
    esac
done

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

if [ "$DRY_RUN" -ne 1 ] && [ "$OP" != "check" ] && [ "$OP" != "list-patches" ] && [ "$OP" != "privacy" ] \
    && [ "${EUID:-$(id -u)}" -ne 0 ]; then
    die "更新/打补丁/回滚需要 root 权限（例如：curl ... | sudo bash）"
fi

[ -d "$TARGET" ] && [ -f "$TARGET/tg_core.py" ] || die "未找到已安装的 tamper_guard 插件目录：$TARGET（请先执行 install.sh 安装）"

# 老版本插件未带 update_cli.py / online_update.py 时，从指定仓库补齐这两个纯标准库模块
if [ ! -f "$TARGET/update_cli.py" ] || [ ! -f "$TARGET/online_update.py" ]; then
    info "当前插件未集成命令行更新模块，正在从 $REPO@$BRANCH 补齐..."
    TMP="$(mktemp -d)"
    trap 'rm -rf "$TMP"' EXIT
    RAW="https://raw.githubusercontent.com/$REPO/$BRANCH"
    for mod in update_cli.py online_update.py; do
        curl -fL --connect-timeout 15 --max-time 60 -o "$TMP/$mod" "$RAW/prehook_upgrade/$mod" \
            || die "下载 $mod 失败（检查网络或 --repo/--branch 参数）"
        cp -f "$TMP/$mod" "$TARGET/$mod"
    done
    ok "命令行更新模块已补齐"
fi

[ -n "$PATCH_DIR" ] && CLI_ARGS+=("--patch-dir" "$PATCH_DIR")
[ -n "$TOKEN" ] && CLI_ARGS+=("--token" "$TOKEN")
CLI_ARGS+=("--repo" "$REPO" "--branch" "$BRANCH")

if [ "$JSON_OUT" -ne 1 ]; then
    echo "=============================================================="
    echo "  Tamper Guard 面板更新指令  (repo: $REPO@$BRANCH)"
    echo "  操作: $OP   插件目录: $TARGET   数据目录: $DATA_DIR"
    echo "=============================================================="
fi

exec env TG_DATA_DIR="$DATA_DIR" "$PY" "$TARGET/update_cli.py" "$OP" "${CLI_ARGS[@]}"
