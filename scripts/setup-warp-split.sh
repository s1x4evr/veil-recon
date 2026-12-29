#!/bin/bash
set -euo pipefail

# ── 0. Проверки окружения и аргументов ──────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    echo "[!] Ошибка: скрипт должен запускаться от root (sudo)." >&2
    exit 1
fi

usage() {
    echo "Usage: $0 [install|--rotate-warp]" >&2
    echo "  install        — установить/переустановить split-routing через WARP (по умолчанию)" >&2
    echo "  --rotate-warp  — перегенерировать аккаунт Cloudflare WARP (новый ключ/endpoint)" >&2
}

MODE="${1:-install}"
case "$MODE" in
    install|--rotate-warp) ;;
    *)
        echo "[!] Неизвестный аргумент: $MODE" >&2
        usage
        exit 1
        ;;
esac

CONF_FILE="/etc/warp-routing.conf"
WARP_CONF="/etc/wireguard/warp0.conf"
WGCF_DIR="/etc/wireguard/wgcf"
WGCF_BIN="/usr/local/bin/wgcf"

# ── 1. Инициализация конфига /etc/warp-routing.conf ──────────────────────────
if [[ ! -f "$CONF_FILE" ]]; then
    cat <<'EOC' > "$CONF_FILE"
# Внутренний VPN-адрес(а) шлюза Hermes через пробел (пойдут в WARP)
HERMES_TUNNEL_IPS="10.9.112.3"

# Подсеть клиентов AmneziaWG на этом сервере
VPN_SUBNET="10.9.112.0/24"

# Служебный порт AmneziaWG (исключается из маркировки)
AWG_PORT="34598"

# Имя контейнера (оставь пустым для автопоиска amnezia-awg*)
AMN_CONTAINER=""

# Кастомный endpoint WARP (опционально). Например "162.159.192.1:4500",
# если стандартный порт 2408 режется на VPS. Пусто — использовать Endpoint
# из wgcf-profile.conf.
WARP_ENDPOINT=""
EOC
    echo "[!] Создан шаблон $CONF_FILE."
    echo "    Отредактируй HERMES_TUNNEL_IPS, VPN_SUBNET и AWG_PORT под этот сервер, затем запусти скрипт повторно."
    exit 0
fi

# shellcheck source=/dev/null
source "$CONF_FILE"

if [[ -z "${HERMES_TUNNEL_IPS:-}" ]]; then
    echo "[!] Ошибка: HERMES_TUNNEL_IPS пуст в $CONF_FILE — нечего маркировать в WARP." >&2
    exit 1
fi

# ── 2. Установка пакетов и бинарника wgcf ────────────────────────────────────
install_deps() {
    export DEBIAN_FRONTEND=noninteractive
    if ! command -v wg-quick >/dev/null 2>&1 || ! command -v resolvconf >/dev/null 2>&1; then
        echo "[*] Устанавливаем wireguard-tools, openresolv, networkd-dispatcher..."
        apt-get update -qq
        apt-get install -y -qq wireguard-tools openresolv networkd-dispatcher curl iptables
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
        url=$(curl -fsSL --max-time 30 https://api.github.com/repos/ViRb3/wgcf/releases/latest \
            | grep -E "browser_download_url.*linux_${wgcf_arch}\"" | cut -d '"' -f 4 | head -n 1)
        if [[ -z "$url" ]]; then
            echo "[!] Ошибка: не удалось получить ссылку на релиз wgcf (GitHub API)." >&2
            exit 1
        fi
        curl -fsSL --max-time 60 "$url" -o "$WGCF_BIN"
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

# ── 4. Автопоиск контейнера AmneziaWG ───────────────────────────────────────
detect_amnezia() {
    if [[ -z "${AMN_CONTAINER:-}" ]]; then
        AMN_CONTAINER=$(docker ps --format '{{.Names}}' | grep -E '^amnezia-awg' | head -n 1 || true)
    fi
    if [[ -z "$AMN_CONTAINER" ]]; then
        echo "[!] Ошибка: запущенный контейнер amnezia-awg* не найден."
        exit 1
    fi
    echo "[*] Целевой контейнер AmneziaWG: $AMN_CONTAINER"
}

# ── 5. Сборка /etc/wireguard/warp0.conf ──────────────────────────────────────
build_warp_conf() {
    local src_profile="$WGCF_DIR/wgcf-profile.conf"
    local priv_key addresses pub_key endpoint

    # Парсинг wgcf-profile.conf с валидацией: битый профиль не должен молча
    # уехать в /etc/wireguard/warp0.conf (python3 exits 1 с понятным текстом).
    _parsed_warp="$(
      python3 - "$src_profile" <<'PY'
import shlex, sys

src = sys.argv[1]
data = {}
try:
    with open(src, encoding="utf-8") as fh:
        for line in fh:
            if "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
except OSError as e:
    sys.exit(f"ERROR: cannot read {src}: {e}")

priv_key = data.get("PrivateKey", "")
pub_key = data.get("PublicKey", "")
addresses = data.get("Address", "")
endpoint = data.get("Endpoint", "")

for name, value in (("PrivateKey", priv_key), ("PublicKey", pub_key)):
    if len(value) != 44 or not value.endswith("="):
        sys.exit(
            f"ERROR: {name} в {src} некорректен (ожидается base64 из 44 символов, "
            f'заканчивающийся на "="): {value!r}'
        )
if not addresses:
    sys.exit(f"ERROR: пустой Address в {src}")
if not endpoint:
    sys.exit(f"ERROR: пустой Endpoint в {src}")

for var, value in (
    ("priv_key", priv_key),
    ("addresses", addresses),
    ("pub_key", pub_key),
    ("endpoint", endpoint),
):
    print(f"{var}={shlex.quote(value)}")
PY
    )"
    eval "$_parsed_warp"

    # Кастомный endpoint из /etc/warp-routing.conf перекрывает wgcf-профиль
    if [[ -n "${WARP_ENDPOINT:-}" ]]; then
        echo "[*] Используем кастомный WARP_ENDPOINT=${WARP_ENDPOINT}"
        endpoint="$WARP_ENDPOINT"
    fi

    # Формируем PostUp / PostDown для каждого IP из HERMES_TUNNEL_IPS.
    # FORWARD и NAT сужены строго до этих адресов (-s/-d ${ip}/32), а не до
    # всей VPN_SUBNET и не «голого» -o warp0.
    local postup_marks="" postdown_marks="" idx=2
    local postup_fwd="" postup_nat="" postdown_fwd="" postdown_nat=""
    for ip in $HERMES_TUNNEL_IPS; do
        postup_marks+="PostUp = iptables -t mangle -I PREROUTING ${idx} -s ${ip} -j MARK --set-mark 0x5182"$'\n'
        postdown_marks+="PostDown = iptables -t mangle -D PREROUTING -s ${ip} -j MARK --set-mark 0x5182 2>/dev/null || true"$'\n'
        postup_fwd+="PostUp = iptables -I FORWARD 1 -s ${ip}/32 -o warp0 -j ACCEPT"$'\n'
        postup_fwd+="PostUp = iptables -I FORWARD 2 -d ${ip}/32 -i warp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"$'\n'
        postup_nat+="PostUp = iptables -t nat -I POSTROUTING 1 -s ${ip}/32 -o warp0 -j MASQUERADE"$'\n'
        postdown_fwd+="PostDown = iptables -D FORWARD -s ${ip}/32 -o warp0 -j ACCEPT 2>/dev/null || true"$'\n'
        postdown_fwd+="PostDown = iptables -D FORWARD -d ${ip}/32 -i warp0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true"$'\n'
        postdown_nat+="PostDown = iptables -t nat -D POSTROUTING -s ${ip}/32 -o warp0 -j MASQUERADE 2>/dev/null || true"$'\n'
        ((idx++))
    done

    cat <<EOW > "$WARP_CONF"
[Interface]
PrivateKey = ${priv_key}
Address = ${addresses}
# DNS намеренно не задаётся: при Table = 51820 wg-quick не должен трогать
# resolv.conf хоста — резолв для WARP-трафика идёт через сам туннель.
MTU = 1280
Table = 51820

# 1. Исключаем служебный порт AmneziaWG и маркируем только IP шлюза(ов) Hermes
PostUp = iptables -t mangle -I PREROUTING 1 -p udp --sport ${AWG_PORT} -j RETURN
${postup_marks}
# 2. Policy-based routing в таблицу WARP
PostUp = ip rule show | grep -q "fwmark 0x5182 lookup 51820" || ip rule add fwmark 0x5182 table 51820 priority 995

# 3. Коррекция TCP MSS под MTU 1280
PostUp = iptables -t mangle -I FORWARD 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240
PostUp = iptables -t mangle -I POSTROUTING 1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240

# 4. Форвардинг и NAT строго до IP шлюза(ов) Hermes (не широкая подсеть)
${postup_fwd}${postup_nat}
# ── Очистка при остановке ────────────────────────────────────────────────────
PostDown = iptables -t mangle -D PREROUTING -p udp --sport ${AWG_PORT} -j RETURN 2>/dev/null || true
${postdown_marks}${postdown_fwd}${postdown_nat}PostDown = ip rule del fwmark 0x5182 table 51820 priority 995 2>/dev/null || true
PostDown = iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || true
PostDown = iptables -t mangle -D POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1240 2>/dev/null || true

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

# Перед перезаписью конфига штатно останавливаем туннель, чтобы PostDown
# старого warp0.conf снял свои правила (замена деструктивного mangle -F PREROUTING).
systemctl stop wg-quick@warp0 2>/dev/null || true

build_warp_conf
setup_watchers

systemctl daemon-reload
systemctl reset-failed wg-quick@warp0 2>/dev/null || true
systemctl enable wg-quick@warp0
systemctl restart wg-quick@warp0
systemctl enable amnezia-no-nat.service
systemctl restart amnezia-no-nat.service

sleep 3
echo "[+] Готово! Текущий статус:"
echo "    WARP IP: $(curl -s --max-time 8 --interface warp0 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|loc|warp)=' | tr '\n' ' ' || true)"
echo "    VPS  IP: $(curl -s --max-time 8 https://1.1.1.1/cdn-cgi/trace | grep -E '^(ip|loc|warp)=' | tr '\n' ' ' || true)"
