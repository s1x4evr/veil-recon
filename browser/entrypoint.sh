#!/bin/bash
set -e

VPN_GATEWAY="172.30.0.2"

echo "[browser-init] Configuring VPN routing..."

# 1. Динамически находим сетевой интерфейс до VPN-шлюза
VPN_INTERFACE="$(ip route get "$VPN_GATEWAY" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"

if [ -n "$VPN_INTERFACE" ]; then
    echo "[browser-init] Switching default gateway to $VPN_GATEWAY via $VPN_INTERFACE"
    ip route replace default via "$VPN_GATEWAY" dev "$VPN_INTERFACE"
else
    echo "[browser-init] ERROR: Cannot reach $VPN_GATEWAY! Interface not found."
    exit 1
fi

# 2. Жестко фиксируем DNS через VPN-шлюз (убираем 127.0.0.11 Docker stub)
cat > /etc/resolv.conf <<EOF
nameserver $VPN_GATEWAY
options ndots:0
EOF

echo "[browser-init] Enforced DNS via $VPN_GATEWAY | Active routing table:"
ip route

# 3. Добавляем node_modules/.bin и стандартные пути Node в PATH
export PATH="/usr/local/bin:/usr/src/app/node_modules/.bin:$PATH"
cd /usr/src/app

if id -u blessuser >/dev/null 2>&1; then
    uid="$(id -u blessuser)"
    gid="$(id -g blessuser)"
    # BR-10: setpriv меняет uid, но НЕ трогает HOME — он остаётся /root. Chromium
    # не может создать user-data-dir и crashpad-базу в /root и падает ещё до запуска
    # («Failed to create headless user data directory container» /
    # «chrome_crashpad_handler: --database is required»), из-за чего healthcheck
    # /json/version стабильно валится. Явно ставим HOME из passwd blessuser.
    user_home="$(getent passwd "$uid" | cut -d: -f6)"
    if [ -z "$user_home" ]; then
        user_home="/tmp"
    fi
    mkdir -p "$user_home"
    # CAP_CHOWN в контейнере нет (cap_drop ALL), а каталог в образе уже принадлежит
    # blessuser — поэтому chown только attempt, падать на нём нельзя (`set -e`).
    chown "$uid:$gid" "$user_home" 2>/dev/null || true
    export HOME="$user_home"
    echo "[browser-init] Dropping privileges to blessuser (uid=$uid gid=$gid HOME=$HOME)"
    # BR-09: setpriv вместо `su -s /bin/bash blessuser -c "..."` — аргументы идут массивом
    # execve, PATH не подставляется вложенной оболочке (путь с пробелом не ломает команду),
    # разделитель -- обязателен. Окружение (включая PATH выше) сохраняется setpriv.
    exec setpriv --reuid "$uid" --regid "$gid" --init-groups -- /usr/bin/dumb-init -- node build/index.js
else
    exec /usr/bin/dumb-init -- node build/index.js
fi
