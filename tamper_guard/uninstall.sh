#!/bin/bash
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/bin:/usr/local/sbin:~/bin
export PATH

install_path=/www/server/panel/plugin/tamper_guard

if [ -f "$install_path/install.sh" ]; then
    bash "$install_path/install.sh" uninstall
else
    # install.sh 不存在时直接清理解除服务与文件锁
    service_name=tamper_guard
    data_path=/www/server/tamper_guard
    rm -f /etc/cron.d/tamper_guard
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop "$service_name" >/dev/null 2>&1
        systemctl disable "$service_name" >/dev/null 2>&1
    fi
    [ -f "/etc/init.d/$service_name" ] && "/etc/init.d/$service_name" stop >/dev/null 2>&1
    rm -f "/etc/systemd/system/$service_name.service" "/etc/init.d/$service_name" \
          /etc/systemd/system/tamper_guard_watchdog.timer /etc/systemd/system/tamper_guard_watchdog.service
    [ -d /run/systemd/system ] && systemctl daemon-reload >/dev/null 2>&1
    if [ -f "$data_path/tg.db" ]; then
        for PY in /www/server/panel/pyenv/bin/python3 /www/server/panel/pyenv/bin/python python3 python; do
            if command -v "$PY" >/dev/null 2>&1 || [ -x "$PY" ]; then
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
                break
            fi
        done
    fi
    rm -rf "$install_path"
fi
