#!/bin/bash
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:~/bin
export PATH

install_path=/www/server/panel/plugin/tamper_guard
data_path=/www/server/tamper_guard
service_name=tamper_guard

get_python()
{
    if [ -x /www/server/panel/pyenv/bin/python3 ]; then
        echo /www/server/panel/pyenv/bin/python3
    elif [ -x /www/server/panel/pyenv/bin/python ]; then
        echo /www/server/panel/pyenv/bin/python
    elif command -v btpython >/dev/null 2>&1; then
        command -v btpython
    elif command -v python3 >/dev/null 2>&1; then
        command -v python3
    else
        command -v python
    fi
}

Install()
{
    echo '正在安装 服务器防篡改 ...'
    PY=$(get_python)
    if [ -z "$PY" ]; then
        echo '错误：未找到可用的 Python 解释器'
        exit 1
    fi
    echo "Python 解释器: $PY ($($PY -V 2>&1))"

    # 1. 数据目录
    mkdir -p "$data_path" "$data_path/logs" "$data_path/run" "$data_path/vault" "$data_path/quarantine"
    chmod 700 "$data_path"

    # 2. 脚本权限
    chmod +x "$install_path/tg_ctl.py" "$install_path/install.sh" "$install_path/uninstall.sh" 2>/dev/null

    # 3. 提高 inotify 监听上限（宝塔默认值偏小，站点文件多时会失败）
    if [ -f /proc/sys/fs/inotify/max_user_watches ]; then
        cur=$(cat /proc/sys/fs/inotify/max_user_watches 2>/dev/null)
        if [ "${cur:-0}" -lt 524288 ] 2>/dev/null; then
            sysctl -w fs.inotify.max_user_watches=524288 >/dev/null 2>&1
            sysctl -w fs.inotify.max_user_instances=1024 >/dev/null 2>&1
            if [ -f /etc/sysctl.conf ] && ! grep -q 'fs.inotify.max_user_watches' /etc/sysctl.conf; then
                echo 'fs.inotify.max_user_watches = 524288' >> /etc/sysctl.conf
                echo 'fs.inotify.max_user_instances = 1024' >> /etc/sysctl.conf
            fi
        fi
    fi

    # 3b. 可选增强依赖（yara-python / blake3 / xxhash / psutil / orjson）
    #     独立安装到数据目录 pylib，不污染面板 Python 环境；逐个安装，失败自动降级，绝不阻断安装
    if [ "${TG_SKIP_PIP:-0}" != "1" ] && [ -f "$install_path/requirements-runtime.txt" ]; then
        if "$PY" -m pip --version >/dev/null 2>&1; then
            mkdir -p "$data_path/pylib"
            echo '正在安装可选增强依赖（失败将自动降级，不影响使用）...'
            pip_ok=0; pip_fail=0
            while IFS= read -r pkg; do
                case "$pkg" in ''|'#'*) continue ;; esac
                if "$PY" -m pip install --disable-pip-version-check --no-input --quiet \
                        --only-binary=:all: --timeout 20 --retries 1 --upgrade \
                        --target "$data_path/pylib" "$pkg" >> "$data_path/logs/pip.log" 2>&1; then
                    pip_ok=$((pip_ok + 1))
                else
                    pip_fail=$((pip_fail + 1))
                fi
            done < "$install_path/requirements-runtime.txt"
            echo "可选增强依赖：成功 $pip_ok 个，未安装 $pip_fail 个（未安装的会自动降级，详见 $data_path/logs/pip.log）"
        else
            echo '提示：未找到可用的 pip，跳过可选依赖安装（插件以纯标准库模式运行）'
        fi
    fi

    # 4. 初始化数据目录与默认配置
    TG_DATA_DIR="$data_path" "$PY" "$install_path/tg_ctl.py" init

    # 4b. 输出可选依赖引擎状态（仅展示，不影响流程）
    TG_DATA_DIR="$data_path" "$PY" "$install_path/tg_ctl.py" deps 2>/dev/null | \
        "$PY" -c "import sys,json; d=json.load(sys.stdin); print('引擎状态: ' + ', '.join('%s=%s' % (k, ('可用' + (v.get('version') or '')) if v.get('available') else '缺失') for k, v in d.get('modules', {}).items()))" 2>/dev/null || true

    # 5. 首次建立基线（已有基线时只做增量更新，不会覆盖历史）
    echo '正在建立文件基线（首次安装可能耗时较长）...'
    TG_DATA_DIR="$data_path" "$PY" "$install_path/tg_ctl.py" baseline --quiet
    if [ $? -ne 0 ]; then
        echo '警告：基线建立未成功，可在插件页面点击「重建基线」重试'
    fi

    # 6. 生成 systemd 单元与 init 脚本
    sed -e "s#@PYTHON@#$PY#g" -e "s#@PLUGIN@#$install_path#g" -e "s#@DATA@#$data_path#g" \
        "$install_path/tamper_guard.service" > "/etc/systemd/system/$service_name.service"
    sed -e "s#@PYTHON@#$PY#g" -e "s#@PLUGIN@#$install_path#g" -e "s#@DATA@#$data_path#g" \
        "$install_path/tamper_guard.init" > "/etc/init.d/$service_name"
    chmod +x "/etc/init.d/$service_name"

    # 7. 看门狗：cron 每分钟检查心跳 / 审计链 / 自检清单并自动拉起；每天凌晨做一次全量校验与归档
    mkdir -p /etc/cron.d
    cat > /etc/cron.d/tamper_guard <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
* * * * * root TG_DATA_DIR=$data_path $PY $install_path/tg_ctl.py watchdog --auto-restart --quiet >> $data_path/logs/watchdog.log 2>&1
17 3 * * * root TG_DATA_DIR=$data_path $PY $install_path/tg_ctl.py verify >> $data_path/logs/verify.log 2>&1; TG_DATA_DIR=$data_path $PY $install_path/tg_ctl.py archive --quiet >> $data_path/logs/verify.log 2>&1
EOF
    chmod 644 /etc/cron.d/tamper_guard

    # 7b. 第二路看门狗（systemd timer）：cron 被删或 cron 服务停止时仍能巡检与拉起
    cat > /etc/systemd/system/tamper_guard_watchdog.service <<EOF
[Unit]
Description=tamper_guard watchdog
After=local-fs.target

[Service]
Type=oneshot
Environment=TG_DATA_DIR=$data_path
ExecStart=$PY $install_path/tg_ctl.py watchdog --auto-restart --quiet
EOF
    cat > /etc/systemd/system/tamper_guard_watchdog.timer <<EOF
[Unit]
Description=tamper_guard watchdog timer

[Timer]
OnBootSec=90s
OnUnitActiveSec=60s
AccuracySec=5s
Unit=tamper_guard_watchdog.service

[Install]
WantedBy=timers.target
EOF
    chmod 644 /etc/systemd/system/tamper_guard_watchdog.service /etc/systemd/system/tamper_guard_watchdog.timer

    # 8. 封存自检清单（插件文件 + 系统侧服务文件哈希，HMAC 签名）
    TG_DATA_DIR="$data_path" "$PY" "$install_path/tg_ctl.py" self-seal >/dev/null 2>&1

    # 9. 启动并设置开机自启
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload
        systemctl enable "$service_name" >/dev/null 2>&1
        systemctl restart "$service_name"
        systemctl enable tamper_guard_watchdog.timer >/dev/null 2>&1
        systemctl restart tamper_guard_watchdog.timer >/dev/null 2>&1
    else
        chkconfig --add "$service_name" >/dev/null 2>&1 || update-rc.d "$service_name" defaults >/dev/null 2>&1 || true
        "/etc/init.d/$service_name" restart
    fi
    sleep 1

    if [ -f "$data_path/run/daemon.pid" ] && kill -0 "$(cat "$data_path/run/daemon.pid" 2>/dev/null)" 2>/dev/null; then
        echo '实时防护守护进程已启动'
    else
        echo "提示：守护进程未启动成功，请查看日志 $data_path/logs/daemon.log"
    fi
    echo '================================================'
    echo '安装完成'
}

Uninstall()
{
    echo '正在卸载 服务器防篡改 ...'
    rm -f /etc/cron.d/tamper_guard
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "$service_name" >/dev/null 2>&1
        systemctl disable "$service_name" >/dev/null 2>&1
        systemctl stop tamper_guard_watchdog.timer >/dev/null 2>&1
        systemctl disable tamper_guard_watchdog.timer >/dev/null 2>&1
        rm -f "/etc/systemd/system/$service_name.service" \
              /etc/systemd/system/tamper_guard_watchdog.timer \
              /etc/systemd/system/tamper_guard_watchdog.service
        systemctl daemon-reload >/dev/null 2>&1
    fi
    rm -f /etc/systemd/system/tamper_guard_watchdog.timer /etc/systemd/system/tamper_guard_watchdog.service
    if [ -f "/etc/init.d/$service_name" ]; then
        "/etc/init.d/$service_name" stop >/dev/null 2>&1
        chkconfig --del "$service_name" >/dev/null 2>&1 || update-rc.d -f "$service_name" remove >/dev/null 2>&1 || true
        rm -f "/etc/init.d/$service_name"
    fi

    # 解除全部 chattr +i 文件锁，避免卸载后文件仍不可变
    PY=$(get_python)
    if [ -n "$PY" ] && [ -f "$data_path/tg.db" ]; then
        "$PY" - "$data_path/tg.db" <<'PYEOF'
import sqlite3, subprocess, sys
try:
    con = sqlite3.connect(sys.argv[1], timeout=10)
    rows = con.execute('select path from locks').fetchall()
    con.close()
except Exception:
    rows = []
for (p,) in rows:
    try:
        subprocess.run(['chattr', '-i', p], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
    except Exception:
        pass
PYEOF
    fi

    rm -rf "$install_path"
    echo '卸载完成'
    echo "历史数据、备份副本与隔离文件保留在 $data_path（如需彻底删除请手动执行：rm -rf $data_path）"
}

if [ "${1}" == 'install' ]; then
    Install
elif [ "${1}" == 'uninstall' ]; then
    Uninstall
else
    echo 'Error! Usage: install.sh install|uninstall'
fi
