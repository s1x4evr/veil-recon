#!/bin/bash

set -euo pipefail

echo "[scanner-init] configuring network..."

VPN_GATEWAY="${VPN_GATEWAY:-172.30.0.2}"

# ------------------------------------------------------------
# Determine interface leading to VPN gateway
# ------------------------------------------------------------

VPN_INTERFACE="$(
    ip route get "$VPN_GATEWAY" 2>/dev/null |
    awk '
        {
            for (i = 1; i <= NF; i++) {
                if ($i == "dev") {
                    print $(i + 1)
                    exit
                }
            }
        }
    '
)"

if [ -z "$VPN_INTERFACE" ]; then
    echo "[scanner-init] ERROR: cannot determine interface for $VPN_GATEWAY"
    echo "[scanner-init] current routes:"
    ip route
    exit 1
fi

echo "[scanner-init] VPN gateway: $VPN_GATEWAY"
echo "[scanner-init] VPN interface: $VPN_INTERFACE"

# ------------------------------------------------------------
# Configure default route
# ------------------------------------------------------------

CURRENT_GATEWAY="$(
    ip route |
    awk '/default/ {print $3; exit}'
)"

if [ "$CURRENT_GATEWAY" != "$VPN_GATEWAY" ]; then
    echo "[scanner-init] replacing default route:"
    echo "  old: ${CURRENT_GATEWAY:-none}"
    echo "  new: $VPN_GATEWAY"

    ip route replace default \
        via "$VPN_GATEWAY" \
        dev "$VPN_INTERFACE"
else
    echo "[scanner-init] default route already correct"
fi

# ------------------------------------------------------------
# Enforce VPN DNS & local service hosts (prevent 127.0.0.11 leak)
# ------------------------------------------------------------

cat > /etc/resolv.conf <<EOF
nameserver $VPN_GATEWAY
options ndots:0
EOF

grep -q "172.30.0.4 searxng" /etc/hosts || echo "172.30.0.4 searxng" >> /etc/hosts
grep -q "172.30.0.10 browser" /etc/hosts || echo "172.30.0.10 browser" >> /etc/hosts

echo "[scanner-init] enforced DNS via $VPN_GATEWAY"
echo "[scanner-init] resulting routes:"
ip route

# ------------------------------------------------------------
# Working directories
#
# SC-31: в compose cap_drop: ALL + cap_add без DAC_OVERRIDE, поэтому «root» внутри
# контейнера не имеет CAP_DAC_OVERRIDE и не может писать в каталоги, принадлежащие
# uid 1001. На уже инициализированном volume (переиспользование ./data между
# перезапусками) прежний `mkdir -p` по подкаталогам $DATA_DIR падал с EACCES и ронял
# весь старт по `set -e`. Поэтому root-этап выполняется ТОЛЬКО когда каталог ещё не
# принадлежит scanner; иначе всё создаётся после setpriv от имени scanner.
# ------------------------------------------------------------

DATA_DIR="${SCANNER_DATA_DIR:-/opt/data/scanner}"
SCANNER_HOME="$DATA_DIR/home"
SCANNER_UID="$(id -u scanner)"
SCANNER_GID="$(id -g scanner)"
UPLOADS_DIR=/opt/data/uploads

# SC-08/HM-05: каталоги нужны API и detached-worker'ам; `repos` — целевой корень
# gitleaks (allowlist в wrappers/validation.py). `repos` создаётся и после setpriv —
# без него gitleaks не принимает цели (SC-31: root-этап теперь условный).
DATA_OWNER="$(stat -c '%u:%g' "$DATA_DIR" 2>/dev/null || true)"

if [ "$DATA_OWNER" = "$SCANNER_UID:$SCANNER_GID" ]; then
    echo "[scanner-init] $DATA_DIR already owned by $SCANNER_UID:$SCANNER_GID — skipping root mkdir/chown"
    echo "[scanner-init] subdirs (jobs/locks/logs/emails/repos/home) are created after setpriv as scanner"
else
    if [ -n "$DATA_OWNER" ]; then
        echo "[scanner-init] $DATA_DIR exists but owned by $DATA_OWNER (expected $SCANNER_UID:$SCANNER_GID) — taking ownership"
    else
        echo "[scanner-init] $DATA_DIR does not exist — creating it as root"
    fi

    mkdir -p \
        "$DATA_DIR" \
        "$DATA_DIR/jobs" \
        "$DATA_DIR/locks" \
        "$DATA_DIR/logs" \
        "$DATA_DIR/emails" \
        "$DATA_DIR/repos" \
        "$SCANNER_HOME"

    if ! chown -R "$SCANNER_UID:$SCANNER_GID" "$DATA_DIR"; then
        echo "[scanner-init] WARN: cannot chown $DATA_DIR to $SCANNER_UID:$SCANNER_GID (missing CAP_CHOWN?)"
    fi
fi

# HM-05: /opt/data/uploads — общий volume с hermes (uid 10000) и scanner (uid 1001).
# sticky 1777 ставит bootstrap-networks.sh; здесь он только сохраняется (не ужесточается),
# иначе обмен файлами между контурами ломается.
if [ -d "$UPLOADS_DIR" ]; then
    if ! chmod 1777 "$UPLOADS_DIR"; then
        echo "[scanner-init] WARN: cannot keep mode 1777 on $UPLOADS_DIR"
    fi
    echo "[scanner-init] uploads dir: $(stat -c '%a %u:%g' "$UPLOADS_DIR")"
else
    echo "[scanner-init] WARN: $UPLOADS_DIR is not mounted (volume osint-uploads?)"
fi

# ------------------------------------------------------------
# Start services as unprivileged user with ambient NET_RAW
# (works cleanly under no-new-privileges:true without setcap)
#
# SC-08: ambient CAP_NET_RAW НЕ эквивалентен привилегированному запуску nmap.
# nmap проверяет euid==0, поэтому под uid 1001 не работают профили, которым нужны
# raw-сокеты/фингерпринтинг: `os` (-O) -> "TCP/IP fingerprinting ... requires root
# privileges", `ids-audit` в режимах syn/fin/null/xmas (-sS/-sF/-sN/-sX) -> "You
# requested a scan type which requires root privileges". Для них мало CAP_NET_RAW —
# нужен запуск с euid=0 (отдельный привилегированный worker; setcap/setuid запрещены
# no-new-privileges:true). `aggressive` (-A) проходит, но OS-детект внутри деградирован.
# ------------------------------------------------------------

echo "[scanner-init] dropping privileges to scanner (ambient +net_raw; nmap raw profiles unavailable)"

export SCANNER_DATA_DIR="$DATA_DIR"
export HOME="$SCANNER_HOME"
export USER="scanner"
export LOGNAME="scanner"
export XDG_CONFIG_HOME="$SCANNER_HOME/.config"
export XDG_CACHE_HOME="$SCANNER_HOME/.cache"

# SC2016: одинарные кавычки намеренны — скрипт внутри bash -c должен читать
# SCANNER_DATA_DIR/HOME уже после setpriv, а не на этапе разбора родителем.
# shellcheck disable=SC2016
exec setpriv \
    --reuid="$SCANNER_UID" \
    --regid="$SCANNER_GID" \
    --init-groups \
    --inh-caps=+net_raw \
    --ambient-caps=+net_raw \
    /bin/bash -c '
set -euo pipefail

mkdir -p \
    "$HOME" \
    "$HOME/.config" \
    "$HOME/.cache" \
    "$SCANNER_DATA_DIR/jobs" \
    "$SCANNER_DATA_DIR/locks" \
    "$SCANNER_DATA_DIR/logs" \
    "$SCANNER_DATA_DIR/emails" \
    "$SCANNER_DATA_DIR/repos"

python3 -m api.server &
API_PID=$!

# P0.2: MCP (:8081) биндится только на адрес в подсети сети hermes-scanner
# (прод: 172.18.0.0/16), а не на 0.0.0.0 — vpn-internal (172.30.0.0/24,
# там browser/searxng) не должен видеть MCP-порт. IP авто-определяется,
# без ipv4_address в compose (он ломает старт при сети без явного --subnet).
# Fallback на 0.0.0.0 с явным WARN — контейнер не падает на нестандартной
# топологии, но открытие всех интерфейсов всегда видно в логах.
if [ "${SCANNER_MCP_HOST:-auto}" = "auto" ]; then
    SCANNER_MCP_HOST="$(
        python3 -m scanner_mcp.hosting \
        || true
    )"
    if [ -z "${SCANNER_MCP_HOST}" ]; then
        echo "[scanner-init] WARN: MCP host resolution failed; falling back to 0.0.0.0"
        SCANNER_MCP_HOST="0.0.0.0"
    fi
fi
export SCANNER_MCP_HOST

echo "[scanner-init] MCP bind host: $SCANNER_MCP_HOST"

python3 -m scanner_mcp.server &
MCP_PID=$!

cleanup() {
    echo "[scanner-init] stopping scanner services"
    kill "$API_PID" "$MCP_PID" 2>/dev/null || true
    wait "$API_PID" "$MCP_PID" 2>/dev/null || true
}

trap cleanup EXIT INT TERM

echo "[scanner-init] scanner API PID: $API_PID"
echo "[scanner-init] scanner MCP PID: $MCP_PID"

wait -n "$API_PID" "$MCP_PID"
EXIT_CODE=$?

echo "[scanner-init] scanner service exited with code $EXIT_CODE"
exit "$EXIT_CODE"
'