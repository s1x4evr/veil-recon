#!/bin/sh
set -eu

VPN_GATEWAY="172.30.0.2"

# Динамически определяем интерфейс, смотрящий на VPN-шлюз
VPN_INTERFACE="$(ip route get "$VPN_GATEWAY" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"

if [ -n "$VPN_INTERFACE" ]; then
    CURRENT_GATEWAY="$(ip route | awk '/default/ {print $3; exit}')"
    if [ "$CURRENT_GATEWAY" != "$VPN_GATEWAY" ]; then
        echo "[searxng-init] Switching default gateway to $VPN_GATEWAY via $VPN_INTERFACE"
        ip route replace default via "$VPN_GATEWAY" dev "$VPN_INTERFACE"
    else
        echo "[searxng-init] Default route already points to $VPN_GATEWAY"
    fi
else
    echo "[searxng-init] ERROR: Cannot find route to $VPN_GATEWAY"
    exit 1
fi

# Жестко фиксируем DNS через VPN-шлюз (убираем 127.0.0.11 Docker stub)
cat > /etc/resolv.conf <<EOF
nameserver $VPN_GATEWAY
options ndots:0
EOF

echo "[searxng-init] Enforced DNS via $VPN_GATEWAY | Active routing table:"
ip route

# Передаем управление штатному скрипту SearXNG
exec /usr/local/searxng/entrypoint.sh "$@"