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
# Start services as unprivileged user with ambient NET_RAW
# (works cleanly under no-new-privileges:true without setcap)
# ------------------------------------------------------------

echo "[scanner-init] dropping privileges to scanner (ambient +net_raw)"

DATA_DIR="${SCANNER_DATA_DIR:-/opt/data/scanner}"
SCANNER_HOME="$DATA_DIR/home"
SCANNER_UID="$(id -u scanner)"
SCANNER_GID="$(id -g scanner)"

mkdir -p "$DATA_DIR" 2>/dev/null || true

export SCANNER_DATA_DIR="$DATA_DIR"
export HOME="$SCANNER_HOME"
export USER="scanner"
export LOGNAME="scanner"
export XDG_CONFIG_HOME="$SCANNER_HOME/.config"
export XDG_CACHE_HOME="$SCANNER_HOME/.cache"

exec setpriv \
    --reuid="$SCANNER_UID" \
    --regid="$SCANNER_GID" \
    --init-groups \
    --inh-caps=+net_raw \
    --ambient-caps=+net_raw \
    /bin/bash -c '
set -euo pipefail

mkdir -p \
    "$HOME/.config" \
    "$HOME/.cache" \
    "$SCANNER_DATA_DIR/jobs" \
    "$SCANNER_DATA_DIR/locks" \
    "$SCANNER_DATA_DIR/logs" \
    "$SCANNER_DATA_DIR/emails"

python3 -m api.server &
API_PID=$!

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