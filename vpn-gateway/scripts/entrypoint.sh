#!/bin/bash
set -euo pipefail

echo "[vpn-gateway] initializing network and kill-switch..."

VPN_IFACE="wg0"
VPN_API_PORT="${VPN_API_PORT:-8085}"
VPN_DNS_UPSTREAMS="${VPN_DNS_UPSTREAMS:-1.1.1.1,9.9.9.9}"

# VG-05: роли интерфейсов задаются явно (подсети + IP шлюза), а не выводятся из
# «интерфейса маршрута по умолчанию» — иначе порядок подключения сетей инвертирует роли.
VPN_INTERNAL_SUBNET="${VPN_INTERNAL_SUBNET:-172.30.0.0/24}"
VPN_EGRESS_SUBNET="${VPN_EGRESS_SUBNET:-172.31.0.0/24}"
VPN_GATEWAY_IP="${VPN_GATEWAY_IP:-172.30.0.2}"
VPN_SERVICE_HOSTS="${VPN_SERVICE_HOSTS:-}"

die() { echo "[vpn-gateway] FATAL: $*" >&2; exit 1; }

ipv4_to_int() {
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

in_subnet() {
    local ip_int base_int mask bits
    bits="${1#*/}"; base="${1%/*}"
    ip_int="$(ipv4_to_int "$2")"
    base_int="$(ipv4_to_int "$base")"
    mask=$(( 0xffffffff << (32 - bits) & 0xffffffff ))
    [ $(( ip_int & mask )) -eq $(( base_int & mask )) ]
}

# 1. VG-01: значения sysctl задаёт docker-compose (блок sysctls:), здесь — только fail-fast
#    проверка: в непривилегированном контейнере /proc/sys read-only, запись невозможна.
for key in net.ipv4.ip_forward net.ipv4.conf.all.src_valid_mark; do
    val="$(sysctl -n "$key" 2>/dev/null || echo 0)"
    [ "$val" = "1" ] || die "$key=$val, ожидалось 1; задайте в docker-compose.yml (sysctls:)"
done
# VG-01b: disable_ipv6 должен быть 0 — awg-quick добавляет маршрут ::/0 через wg0
# (в профилях AllowedIPs содержит ::/0); при disable_ipv6=1 `ip -6 route add` падает
# и awg-quick откатывает wg0 целиком. Fail-fast: без этого туннель не поднимется.
for key in net.ipv6.conf.all.disable_ipv6 net.ipv6.conf.default.disable_ipv6; do
    val="$(sysctl -n "$key" 2>/dev/null || echo unknown)"
    [ "$val" = "0" ] || die "$key=$val, ожидалось 0 (IPv6 нужен awg-quick для ::/0); задайте в docker-compose.yml (sysctls:)"
done

# 2. VG-05: явное определение ролей интерфейсов по подсетям
INTERNAL_IFACE=""
INTERNAL_IP=""
EGRESS_IFACE=""
for iface_path in /sys/class/net/eth*; do
    [ -e "$iface_path" ] || continue
    iface="$(basename "$iface_path")"
    addr="$(ip -4 -o addr show dev "$iface" | awk '{print $4}' | cut -d/ -f1 | head -n1)"
    [ -n "$addr" ] || continue
    if in_subnet "$VPN_INTERNAL_SUBNET" "$addr"; then
        INTERNAL_IFACE="$iface"
        INTERNAL_IP="$addr"
    fi
    if in_subnet "$VPN_EGRESS_SUBNET" "$addr"; then
        EGRESS_IFACE="$iface"
    fi
done

[ -n "$INTERNAL_IFACE" ] || die "не найден интерфейс в подсети $VPN_INTERNAL_SUBNET (сеть vpn-gate_vpn-internal)"
[ -n "$EGRESS_IFACE" ] || die "не найден интерфейс в подсети $VPN_EGRESS_SUBNET (сеть vpn-gate_vpn-egress)"
# X-02: шлюз обязан занимать ровно ожидаемый адрес — клиенты жёстко на него завязаны
[ "$INTERNAL_IP" = "$VPN_GATEWAY_IP" ] || die "адрес внутреннего интерфейса $INTERNAL_IP, ожидалось $VPN_GATEWAY_IP"

echo "[vpn-gateway] internal: $INTERNAL_IFACE ($INTERNAL_IP) | egress: $EGRESS_IFACE | tunnel: $VPN_IFACE"

# 3. Жесткий Kill-Switch (Default DROP на FORWARD до поднятия VPN)
iptables -F FORWARD 2>/dev/null || true
iptables -F OUTPUT 2>/dev/null || true
iptables -t nat -F POSTROUTING 2>/dev/null || true
iptables -t mangle -F FORWARD 2>/dev/null || true

iptables -P FORWARD DROP

# Разрешаем ответный трафик по уже установленным соединениям через туннель
iptables -A FORWARD -i "$VPN_IFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

# Разрешаем форвардинг ТОЛЬКО с внутреннего интерфейса строго в туннель wg0
iptables -A FORWARD -i "$INTERNAL_IFACE" -o "$VPN_IFACE" -j ACCEPT

# Явный запрет на любую транзитную пересылку в Egress-интерфейс (страховка к POLICY DROP)
iptables -A FORWARD -o "$EGRESS_IFACE" -j DROP

# NAT (Masquerade) только для трафика, уходящего в wg0
iptables -t nat -A POSTROUTING -o "$VPN_IFACE" -j MASQUERADE

# Корректировка MSS для предотвращения фрагментации и зависания TCP/TLS поверх AmneziaWG
iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

# 4. VG-02: DNS/DoH-утечка самого контейнера. Kill-switch закрывает только FORWARD,
#    а апстримы dnsmasq идут из OUTPUT — до подъёма wg0 они уходили бы через eth0
#    (egress) открытым текстом. Дропаем DNS/DoH наружу по egress-интерфейсу:
#    апстримы начнут работать только когда появится туннель wg0.
#    udp/443 НЕ блокируется: AmneziaWG в DPI-bypass режиме использует 443/udp как транспорт.
iptables -A OUTPUT -o "$EGRESS_IFACE" -p udp --dport 53 -j DROP
iptables -A OUTPUT -o "$EGRESS_IFACE" -p tcp --dport 53 -j DROP
iptables -A OUTPUT -o "$EGRESS_IFACE" -p tcp --dport 853 -j DROP
iptables -A OUTPUT -o "$EGRESS_IFACE" -p tcp --dport 443 -j DROP

# 5. X-04: статические имена контура — dnsmasq не знает Docker-DNS (127.0.0.11 отключён у клиентов)
mkdir -p /etc/amnezia /run/amnezia
: > /etc/amnezia/service-hosts
if [ -n "$VPN_SERVICE_HOSTS" ]; then
    printf '%s\n' "$VPN_SERVICE_HOSTS" | tr ',' '\n' | while IFS='=' read -r host ip; do
        if [ -n "$host" ] && [ -n "$ip" ]; then
            printf '%s\t%s\n' "$ip" "$host" >> /etc/amnezia/service-hosts
        fi
    done
fi
chmod 0644 /etc/amnezia/service-hosts
echo "[vpn-gateway] service-hosts: $(tr '\n' ' ' < /etc/amnezia/service-hosts)"

# 6. Локальный DNS-форвардер (исключает утечку DNS через Docker 127.0.0.11 / хост)
#    VG-06: stop-dns-rebind + bogus-priv + ограничение интерфейсов/источников.
#    VG-07: dnsmasq работает от непривилегированного пользователя (SETUID/SETGID в cap_add).
#    В Ubuntu 24.04 у пользователя `dnsmasq` нет одноимённой группы (основная — nogroup),
#    поэтому группа берётся из `id -gn`, а не хардкодится; при отсутствии пользователя
#    шлюз падает, а не молча поднимает dnsmasq от root.
DNSMASQ_USER="${VPN_DNSMASQ_USER:-dnsmasq}"
DNSMASQ_GROUP="$(id -gn "$DNSMASQ_USER" 2>/dev/null || true)"
[ -n "$DNSMASQ_GROUP" ] || die "пользователь '$DNSMASQ_USER' отсутствует в образе: dnsmasq не должен работать от root"

cat > /run/amnezia/dnsmasq.conf <<EOF
user=${DNSMASQ_USER}
group=${DNSMASQ_GROUP}
port=53
bind-interfaces
interface=${INTERNAL_IFACE}
interface=lo
listen-address=127.0.0.1,${INTERNAL_IP}
no-resolv
no-hosts
addn-hosts=/etc/amnezia/service-hosts
stop-dns-rebind
bogus-priv
local-service
cache-size=2048
EOF

IFS=',' read -ra DNS_LIST <<< "$VPN_DNS_UPSTREAMS"
for dns_ip in "${DNS_LIST[@]}"; do
    dns_ip_trimmed="${dns_ip//[[:space:]]/}"
    if [ -n "$dns_ip_trimmed" ]; then
        echo "server=${dns_ip_trimmed}" >> /run/amnezia/dnsmasq.conf
    fi
done

dnsmasq --conf-file=/run/amnezia/dnsmasq.conf
sleep 1
pgrep -x dnsmasq >/dev/null || die "dnsmasq не запустился: DNS-изоляция шлюза не работает"
echo "[vpn-gateway] dnsmasq started on 127.0.0.1,${INTERNAL_IP} as ${DNSMASQ_USER}:${DNSMASQ_GROUP} (upstreams: ${VPN_DNS_UPSTREAMS})"

# 7. VG-14: печать эффективных значений (единственный источник истины — compose)
echo "[vpn-gateway] effective: API_PORT=$VPN_API_PORT CHECK_INTERVAL=${VPN_CHECK_INTERVAL:-15} FAIL_THRESHOLD=${VPN_FAIL_THRESHOLD:-2} MTU=${VPN_MTU:-1280} PROBE_TIMEOUT=${VPN_PROBE_TIMEOUT:-2.5} TLS_VERIFY=${VPN_TLS_VERIFY:-1}"

# 8. Передача управления Python-демону
exec python3 -m uvicorn vpn_daemon:app --app-dir /app --host 0.0.0.0 --port "$VPN_API_PORT" --log-level warning
