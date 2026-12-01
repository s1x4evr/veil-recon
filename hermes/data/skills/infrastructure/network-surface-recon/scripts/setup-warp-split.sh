#!/bin/bash
set -euo pipefail

CONF_FILE="/etc/warp-routing.conf"
WARP_CONF="/etc/wireguard/warp0.conf"
WGCF_DIR="/etc/wireguard/wgcf"
WGCF_BIN="/usr/local/bin/wgcf"

MODE="${1:-install}"

# ── Поиск контейнера AmneziaWG ───────────────────────────────────────────────
find_amnezia_container() {
    if [[ -n "${AMN_CONTAINER:-}" ]]; then
        echo "$AMN_CONTAINER"
    else
        docker ps --format '{{.Names}}' | grep -E '^amnezia-awg' | head -n 1 || true
    fi
}

# ── 1. Инициализация конфига /etc/warp-routing.conf с автоопределением ───────
if [[ ! -f "$CONF_FILE" ]]; then
    DETECTED_CONTAINER=$(find_amnezia_container)
    DETECTED_SUBNET="10.9.112.0/24"
    DETECTED_PORT="34598"
    PEERS_INFO=""

    if [[ -n "$DETECTED_CONTAINER" ]]; then
        # Извлекаем CIDR интерфейса awg0 (например, 10.9.115.0/24)
        RAW_CIDR=$(docker exec "$DETECTED_CONTAINER" ip -4 -o addr show awg0 2>/dev/null | awk '{print $4}' | head -n 1 || true)
        if [[ -n "$RAW_CIDR" ]]; then
            DETECTED_SUBNET=$(python3 -c "import ipaddress; print(ipaddress.ip_interface('$RAW_CIDR').network)" 2>/dev/null || echo "$RAW_CIDR")
        fi

        # Извлекаем listen-port (поддерживает и awg, и wg)
        RAW_PORT=$(docker exec "$DETECTED_CONTAINER" sh -c 'awg show awg0 listen-port 2>/dev/null || wg show awg0 listen-port 2>/dev/null' || true)
        if [[ -n "$RAW_PORT" ]]; then
            DETECTED_PORT="$RAW_PORT"
        fi

        # Собираем список IP клиентов внутри awg0 для подсказки
        PEERS_INFO=$(docker exec "$DETECTED_CONTAINER" sh -c 'awg show awg0 allowed-ips 2>/dev/null || wg show awg0 allowed-ips 2>/dev/null' || true)
    fi

    # Формируем заготовку адреса из VPN_SUBNET с последним октетом 0 и без маски (например, 10.9.115.0)
    BASE_IP_TEMPLATE=$(echo "${DETECTED_SUBNET%%/*}" | awk -F'.' '{print $1"."$2"."$3".0"}')

    cat <<EOC > "$CONF_FILE"
# Внутренний VPN-адрес(а) клиентов/шлюза через пробел, которые пойдут в WARP
# ВНИМАНИЕ: замени последний октет .0 на реальный номер клиента из списка (например: "${BASE_IP_TEMPLATE%0}2" или "${BASE_IP_TEMPLATE%0}2 ${BASE_IP_TEMPLATE%0}5")
HERMES_TUNNEL_IPS="${BASE_IP_TEMPLATE}"

# Подсеть клиентов AmneziaWG на этом сервере (определено автоматически)
VPN_SUBNET="${DETECTED_SUBNET}"

# Служебный порт AmneziaWG (определено автоматически)
AWG_PORT="${DETECTED_PORT}"

# Имя контейнера (оставь пустым для автопоиска amnezia-awg*)
AMN_CONTAINER="${DETECTED_CONTAINER}"
EOC

    echo "[!] Создан $CONF_FILE с автоопределёнными параметрами:"
    echo "    Контейнер : ${DETECTED_CONTAINER:-не найден}"
    echo "    Подсеть   : ${DETECTED_SUBNET}"
    echo "    Порт AWG  : ${DETECTED_PORT}"
    echo "    Заготовка : HERMES_TUNNEL_IPS=\"${BASE_IP_TEMPLATE}\""
    if [[ -n "$PEERS_INFO" ]]; then
        echo ""
        echo "[*] Активные клиенты (allowed-ips) внутри ${DETECTED_CONTAINER}:"
        echo "$PEERS_INFO" | awk '{print "    " $2 "  (peer: " substr($1,1,12) "...)"}'
    fi
    echo ""
    echo "[i] Инструкция по настройке перед повторным запуском:"
    echo "    1. Подсети на разных VPS отличаются (10.9.112.x, 10.9.113.x, 10.9.115.x и т.д.)."
    echo "       В $CONF_FILE в поле HERMES_TUNNEL_IPS уже подставлен префикс этой подсети (${BASE_IP_TEMPLATE})."
    echo "    2. Замени последний '0' на реальный IP нужного клиента из списка выше (без /32),"
    echo "       например: HERMES_TUNNEL_IPS=\"${BASE_IP_TEMPLATE%0}2\""
    echo "    3. Если через WARP нужно пустить 2, 3 или больше клиентов — укажи их через пробел,"
    echo "       например: HERMES_TUNNEL_IPS=\"${BASE_IP_TEMPLATE%0}2 ${BASE_IP_TEMPLATE%0}4 ${BASE_IP_TEMPLATE%0}6\""
    echo "    4. Сохрани файл (nano $CONF_FILE) и запусти скрипт повторно: sudo $0"
    exit 0
fi

# SC1090: $CONF_FILE — операторский конфиг, создаваемый этим же скриптом выше
# (VPN_SUBNET / AWG_PORT / HERMES_TUNNEL_IPS). Путь константный, но shellcheck
# не может проследить содержимое; SC2153 ниже относится к тем же переменным.
# shellcheck source=/dev/null
source "$CONF_FILE"

# Защита от запуска с незаменённым шаблоном .0
for ip in $HERMES_TUNNEL_IPS; do
    if [[ "$ip" == *.0 || "$ip" == */* ]]; then
        echo "[!] Ошибка в $CONF_FILE: некорректный адрес '$ip' в HERMES_TUNNEL_IPS."
        echo "    Замени последний октет .0 на конкретный IP клиента (например, ${ip%0}2) и убери маску /32, если она указана."
        exit 1
    fi
done

# ── 2. Установка пакетов и бинарника wgcf ────────────────────────────────────
install_deps() {
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v wg-quick >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
        echo "[*] Устанавливаем wireguard-tools, networkd-dispatcher, curl, iptables..."
        apt-get update -qq
        apt-get install -y -qq wireguard-tools networkd-dispatcher curl iptables
    fi

    if [[ ! -x "$WGCF_BIN" ]]; then
        echo "[*] Скачиваем wgcf..."
        local arch wgcf_arch url
        arch=$(uname -m)
        case "$arch" in
            x86_64)  wgcf_arch="amd64" ;;
            aarch64) wgcf_arch="arm64" ;;
            *) echo "Неподдерживаемая архитектура: $arch"; exit 1 ;;
        esac
        url=$(curl -fsSL https://api.github.com/repos/ViRb3/wgcf/releases/latest \
            | grep -E "browser_download_url.*linux_${wgcf_arch}\"" | cut -d '"' -f 4 | head -n 1)
        curl -fsSL "$url" -o "$WGCF_BIN"
        chmod +x "$WGCF_BIN"
    fi
}

# ── 3. Генерация / ротация профиля Cloudflare WARP через wgcf ────────────────
generate_warp_profile() {
    mkdir -p "$WGCF_DIR"
    cd "$WGCF_DIR"

    if [[ "$MODE" == "--rotate-warp" ]]; then
        echo "[*] Ротация ключей WARP: удаляем старый аккаунт wgcf..."
        rm -f "$WGCF_DIR/wgcf-account.toml" "$WGCF_DIR/wgcf-profile.conf"
    fi

    if [[ ! -f "$WGCF_DIR/wgcf-account.toml" ]]; then
        echo "[*] Регистрируем новый аккаунт Cloudflare WARP..."
        "$WGCF_BIN" register --accept-tos
    fi

    echo "[*] Генерируем WireGuard-профиль wgcf-profile.conf..."
    "$WGCF_BIN" generate
    chmod 600 "$WGCF_DIR/wgcf-account.toml" "$WGCF_DIR/wgcf-profile.conf"
}

# ── 4. Проверка контейнера AmneziaWG ─────────────────────────────────────────
detect_amnezia() {
    AMN_CONTAINER=$(find_amnezia_container)
    if [[ -z "$AMN_CONTAINER" ]]; then
        echo "[!] Ошибка: запущенный контейнер amnezia-awg* не найден."
        exit 1
    fi
    # AWG_PORT / VPN_SUBNET приходят из $CONF_FILE (см. source выше), а не из этого файла.
    # shellcheck disable=SC2153
    echo "[*] Целевой контейнер AmneziaWG: $AMN_CONTAINER (подсеть: $VPN_SUBNET, порт: $AWG_PORT)"
    echo "[*] Клиенты в WARP: $HERMES_TUNNEL_IPS"
}

# ── 5. Сборка /etc/wireguard/warp0.conf ──────────────────────────────────────
build_warp_conf() {
    local src_profile="$WGCF_DIR/wgcf-profile.conf"
    local priv_key addresses pub_key endpoint

    priv_key=$(grep -E '^PrivateKey' "$src_profile" | cut -d'=' -f2- | tr -d ' ')
    addresses=$(grep -E '^Address' "$src_profile" | cut -d'=' -f2- | sed 's/^ *//')
    pub_key=$(grep -E '^PublicKey' "$src_profile" | cut -d'=' -f2- | tr -d ' ')
    endpoint=$(grep -E '^Endpoint' "$src_profile" | cut -d'=' -f2- | tr -d ' ')

    local postup_marks="" postdown_marks="" idx=2
    for ip in $HERMES_TUNNEL_IPS; do
        postup_marks+="PostUp = iptables -t mangle -I PREROUTING ${idx} -s ${ip} -j MARK --set-mark 0x5182"$'\n'
        postdown_marks+="PostDown = iptables -t mangle -D PREROUTING -s ${ip} -j MARK --set-mark 0x5182 2>/dev/null || true"$'\n'
        ((idx++))
    done

    cat <<EOW > "$WARP_CONF"
[Interface]
PrivateKey = ${priv_key}
Address = ${addresses}
MTU = 1280
Table = 51820

# 1. Исключаем служебный порт AmneziaWG и маркируем только указанные IP клиентов
PostUp = iptables -t mangle -I PREROUTING 1 -p udp --sport ${AWG_PORT} -j RETURN
${postup_marks}
# 2. Policy-based routing в таблицу WARP
PostUp = ip rule show | grep -q "fwmark 0x5182 lookup 51820" || ip rule add fwmark 0x5182 table 51820 priority 995

# 3. Коррекция TCP MSS под MTU 1280
PostUp = iptables -t mangle -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
PostUp = iptables -t mangle -I POSTROUTING 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240

# 4. Разрешаем форвардинг и NAT в warp0 (независимо от имени Docker-моста)
PostUp = iptables -I FORWARD 1 -s ${VPN_SUBNET} -o warp0 -j ACCEPT
PostUp = iptables -I FORWARD 2 -i warp0 -d ${VPN_SUBNET} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
PostUp = iptables -t nat -I POSTROUTING 1 -o warp0 -j MASQUERADE

# ── Очистка при остановке ────────────────────────────────────────────────────
PostDown = iptables -t mangle -D PREROUTING -p udp --sport ${AWG_PORT} -j RETURN 2>/dev/null || true
${postdown_marks}PostDown = ip rule del fwmark 0x5182 table 51820 priority 995 2>/dev/null || true
PostDown = iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || true
PostDown = iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || true
PostDown = iptables -D FORWARD -s ${VPN_SUBNET} -o warp0 -j ACCEPT 2>/dev/null || true
PostDown = iptables -D FORWARD -i warp0 -d ${VPN_SUBNET} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
PostDown = iptables -t nat -D POSTROUTING -o warp0 -j MASQUERADE 2>/dev/null || true

[Peer]
PublicKey = ${pub_key}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ${endpoint}
PersistentKeepalive = 25
EOW
    chmod 600 "$WARP_CONF"
}

# ── 6. Защита systemd-networkd и watcher против двойного NAT ─────────────────
setup_watchers() {
    mkdir -p /etc/systemd/networkd.conf.d /etc/networkd-dispatcher/routable.d

    cat <<'EON' > /etc/systemd/networkd.conf.d/99-keep-foreign-rules.conf
[Network]
ManageForeignRoutingPolicyRules=no
EON

    cat <<'EOD' > /etc/networkd-dispatcher/routable.d/50-warp-policy-rule
#!/bin/sh
if ip link show warp0 >/dev/null 2>&1; then
    ip rule show | grep -q "fwmark 0x5182 lookup 51820" || ip rule add fwmark 0x5182 table 51820 priority 995
fi
EOD
    chmod +x /etc/networkd-dispatcher/routable.d/50-warp-policy-rule

    cat <<'EOWATCH' > /usr/local/bin/amnezia-no-nat-watch.sh
#!/bin/bash
source /etc/warp-routing.conf

resolve_container() {
    if [[ -n "${AMN_CONTAINER:-}" ]]; then
        echo "$AMN_CONTAINER"
    else
        docker ps --format '{{.Names}}' | grep -E '^amnezia-awg' | head -n 1
    fi
}

apply_fix() {
    local cname
    cname=$(resolve_container)
    [[ -z "$cname" ]] && return

    if ! docker inspect -f '{{.State.Running}}' "$cname" 2>/dev/null | grep -q "true"; then
        return
    fi

    # 1. Сносим внутренний MASQUERADE на всех возможных интерфейсах контейнера
    docker exec "$cname" iptables -t nat -D POSTROUTING -s "$VPN_SUBNET" -o eth0 -j MASQUERADE 2>/dev/null || true
    docker exec "$cname" iptables -t nat -D POSTROUTING -s "$VPN_SUBNET" -o eth1 -j MASQUERADE 2>/dev/null || true

    # 2. Динамически определяем актуальный src IP контейнера и мост хоста
    local container_src_ip host_bridge
    container_src_ip=$(docker exec "$cname" ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')

    if [[ -n "$container_src_ip" ]]; then
        host_bridge=$(ip -4 route get "$container_src_ip" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}')
        if [[ -n "$host_bridge" ]]; then
            ip route replace "$VPN_SUBNET" via "$container_src_ip" dev "$host_bridge" 2>/dev/null || true
            iptables -t nat -C POSTROUTING -s "$VPN_SUBNET" ! -o "$host_bridge" -j MASQUERADE 2>/dev/null || \
                iptables -t nat -A POSTROUTING -s "$VPN_SUBNET" ! -o "$host_bridge" -j MASQUERADE
        fi
    fi
}

while true; do
    apply_fix
    sleep 5
done
EOWATCH
    chmod +x /usr/local/bin/amnezia-no-nat-watch.sh

    cat <<'EOSVC' > /etc/systemd/system/amnezia-no-nat.service
[Unit]
Description=Keep double-NAT disabled in Amnezia container and maintain VPN subnet route
After=docker.service wg-quick@warp0.service
Requires=docker.service

[Service]
Type=simple
Restart=always
RestartSec=5
ExecStart=/usr/local/bin/amnezia-no-nat-watch.sh

[Install]
WantedBy=multi-user.target
EOSVC
}

# ── Выполнение ───────────────────────────────────────────────────────────────
install_deps
detect_amnezia

if [[ "$MODE" == "--rotate-warp" || ! -f "$WGCF_DIR/wgcf-profile.conf" ]]; then
    generate_warp_profile
fi

build_warp_conf
setup_watchers

iptables -t mangle -F PREROUTING
systemctl daemon-reload
systemctl reset-failed wg-quick@warp0 2>/dev/null || true
systemctl enable --now wg-quick@warp0
systemctl restart wg-quick@warp0
systemctl enable --now amnezia-no-nat.service
systemctl restart amnezia-no-nat.service

sleep 3
echo "[+] Готово! Текущий статус:"
echo "    WARP IP: $(curl -s --interface warp0 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|loc|warp)=' | tr '\n' ' ')"
echo "    VPS  IP: $(curl -s https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|loc|warp)=' | tr '\n' ' ')"
EOF
sudo chmod +x /usr/local/sbin/setup-warp-split.sh
