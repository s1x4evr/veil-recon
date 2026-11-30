#!/bin/bash
set -u

echo "[vpn-gateway] initializing network and kill-switch..."

VPN_IFACE="wg0"
VPN_API_PORT="${VPN_API_PORT:-8085}"
VPN_DNS_UPSTREAMS="${VPN_DNS_UPSTREAMS:-1.1.1.1,9.9.9.9}"

# 1. Системные параметры ядра (включаем IPv4 форвардинг, глушим IPv6 во избежание утечек)
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
sysctl -w net.ipv4.conf.all.src_valid_mark=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.all.disable_ipv6=1 >/dev/null 2>&1 || true
sysctl -w net.ipv6.conf.default.disable_ipv6=1 >/dev/null 2>&1 || true

# 2. Авто-определение внешнего (egress) и внутренних (internal) интерфейсов
EGRESS_IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
if [ -z "$EGRESS_IFACE" ]; then
    echo "[vpn-gateway] FATAL: cannot detect default egress interface"
    exit 1
fi

INTERNAL_IFACES=()
INTERNAL_IPS=()
for iface_path in /sys/class/net/eth*; do
    [ -e "$iface_path" ] || continue
    iface="$(basename "$iface_path")"
    if [ "$iface" != "$EGRESS_IFACE" ]; then
        INTERNAL_IFACES+=("$iface")
        ip_addr="$(ip -4 -o addr show dev "$iface" | awk '{print $4}' | cut -d/ -f1 | head -n1)"
        [ -n "$ip_addr" ] && INTERNAL_IPS+=("$ip_addr")
    fi
done

echo "[vpn-gateway] Egress interface: $EGRESS_IFACE | Internal interfaces: ${INTERNAL_IFACES[*]:-none}"

# 3. Жесткий Kill-Switch (Default DROP на FORWARD до поднятия VPN)
iptables -F FORWARD 2>/dev/null || true
iptables -t nat -F POSTROUTING 2>/dev/null || true
iptables -t mangle -F FORWARD 2>/dev/null || true

iptables -P FORWARD DROP

# Разрешаем ответный трафик по уже установленным соединениям через туннель
iptables -A FORWARD -i "$VPN_IFACE" -m state --state RELATED,ESTABLISHED -j ACCEPT

# Разрешаем форвардинг ТОЛЬКО с внутренних интерфейсов строго в туннель wg0
for in_if in "${INTERNAL_IFACES[@]}"; do
    iptables -A FORWARD -i "$in_if" -o "$VPN_IFACE" -j ACCEPT
done

# Явный запрет на любую транзитную пересылку в Egress-интерфейс (доп. страховка к POLICY DROP)
iptables -A FORWARD -o "$EGRESS_IFACE" -j DROP

# NAT (Masquerade) только для трафика, уходящего в wg0
iptables -t nat -A POSTROUTING -o "$VPN_IFACE" -j MASQUERADE

# Корректировка MSS для предотвращения фрагментации и зависания TCP/TLS поверх AmneziaWG
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# 4. Локальный DNS-форвардер (исключает утечку DNS через Docker 127.0.0.11 / хост)
LISTEN_ADDRS="127.0.0.1"
for ip_addr in "${INTERNAL_IPS[@]}"; do
    LISTEN_ADDRS="${LISTEN_ADDRS},${ip_addr}"
done

cat > /run/amnezia/dnsmasq.conf <<EOF
user=root
group=root
port=53
bind-interfaces
listen-address=${LISTEN_ADDRS}
no-resolv
no-hosts
cache-size=2048
EOF

IFS=',' read -ra DNS_LIST <<< "$VPN_DNS_UPSTREAMS"
for dns_ip in "${DNS_LIST[@]}"; do
    dns_ip_trimmed="$(echo "$dns_ip" | xargs)"
    [ -n "$dns_ip_trimmed" ] && echo "server=${dns_ip_trimmed}" >> /run/amnezia/dnsmasq.conf
done

dnsmasq --conf-file=/run/amnezia/dnsmasq.conf
echo "[vpn-gateway] dnsmasq started on ${LISTEN_ADDRS}"

# 5. Передача управления Python-демону
exec python3 -m uvicorn vpn_daemon:app --app-dir /app --host 0.0.0.0 --port "$VPN_API_PORT" --log-level warning