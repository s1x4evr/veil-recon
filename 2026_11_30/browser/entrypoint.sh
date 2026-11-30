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
    echo "[browser-init] Dropping privileges to blessuser"
    exec su -s /bin/bash blessuser -c "export PATH='$PATH'; exec /usr/bin/dumb-init -- node build/index.js"
else
    exec /usr/bin/dumb-init -- node build/index.js
fi
