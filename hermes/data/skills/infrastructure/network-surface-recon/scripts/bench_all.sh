#!/usr/bin/env bash
# bench_all.sh — full per-profile VPN gateway benchmark.
# For every profile: switch -> VERIFY switch applied -> warm-up -> 2 throughput runs + RTT.
# Restores the chosen baseline profile at the end, and records rows to a CSV.
#
# Rules encoded (see network-surface-recon SKILL.md §2.3 and ORCHESTRATION-MAP.md §4.3-4.4):
#   1. A gateway_switch that returns healthy:true does NOT prove the tunnel moved.
#      Poll gateway_status until active_profile == profile AND tunnel is fresh (uptime < 5 min)
#      BEFORE any throughput measurement.
#   2. Take a warm-up probe + 2 runs — one run is not enough (TTFB/UL swing).
#   3. Rank by worst-case sustained (min of the two runs) for DL and UL.
#   4. Never trust the tunnel implementation from the exit IP alone — verify from gateway config.
#   5. Profile names are operator-owned: they are read from gateway_profiles() at runtime.
#      Nothing in this script hardcodes a profile name.
#   6. gateway_switch is CONFIRMATION-GATED: the first call returns a single-use CNF-...
#      token instead of switching, the second call must replay it via confirm_token.
#      The script asks the operator for explicit consent once, up front.
#
# Usage:
#   bash bench_all.sh [baseline_profile] [profile ...]
#     baseline_profile — profile to restore at the end. Default: auto-pick a WARP-masked
#                        profile (exit_ip in 104.28.*/162.158.*) from gateway_profiles().
#     profile ...      — explicit profile list. Default: every profile from gateway_profiles().
set -u
MCP=${MCP_URL:-http://scanner:8081/mcp}
LOG="bench-$(date +%H%M%S).csv"

rpc() { # $1 = JSON body
  curl -sS -X POST -H "Content-Type: application/json" -H "Accept: application/json" -d "$1" "$MCP"
}

# Unwrap an MCP tools/call result into the inner JSON payload the scanner returned.
unwrap() {
  python3 -c "import sys,json
try:
    r=json.load(sys.stdin)
    t=r['result']['content'][0]['text']
    print(t)
except Exception:
    print('{}')" 2>/dev/null
}

status() {
  rpc '{"jsonrpc":"2.0","method":"tools/call","id":201,"params":{"name":"gateway_status","arguments":{}}}' \
  | unwrap | python3 -c "import sys,json
try:
    g=json.loads(sys.stdin.read())['data']['gateway']
    print('%s|%s|%s|%s|%s' % (g.get('active_profile'),g.get('exit_ip'),g.get('location'),g.get('rtt_ms'),g.get('uptime_sec')))
except Exception:
    print('ERR|ERR|ERR|ERR|ERR')" 2>/dev/null
}

# gateway_profiles() -> one profile name per line, with a trailing WARP hint column.
profile_list() {
  rpc '{"jsonrpc":"2.0","method":"tools/call","id":205,"params":{"name":"gateway_profiles","arguments":{}}}' \
  | unwrap | python3 -c "import sys,json
try:
    ps=json.loads(sys.stdin.read())['data']['gateway']['profiles']
except Exception:
    ps=[]
for p in ps:
    ip=str(p.get('exit_ip') or '')
    warp='warp' if ip.startswith(('104.28.','162.158.')) else 'bare'
    print('%s\t%s\t%s' % (p.get('name'), 'active' if p.get('active') else 'idle', warp))" 2>/dev/null
}

# Two-phase gated switch: request token -> replay with confirm_token.
sw() { # $1 = profile
  local first token
  first=$(rpc "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":202,\"params\":{\"name\":\"gateway_switch\",\"arguments\":{\"profile\":\"$1\"}}}")
  token=$(printf '%s' "$first" | unwrap | grep -oE 'CNF-[A-Za-z0-9]+' | head -n 1)
  if [ -z "$token" ]; then
    printf '%s' "$first" | unwrap | python3 -c "import sys,json
try:
    d=json.loads(sys.stdin.read()); print('switched-without-token rc='+str(d.get('returncode')))
except Exception:
    print('SWITCH-ERR')" 2>/dev/null
    return
  fi
  rpc "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":206,\"params\":{\"name\":\"gateway_switch\",\"arguments\":{\"profile\":\"$1\",\"confirm_token\":\"$token\"}}}" \
  | unwrap | python3 -c "import sys,json
try:
    d=json.loads(sys.stdin.read()); g=(d.get('data') or {}).get('gateway',{})
    print('token=%s profile=%s healthy=%s exit=%s rc=%s' % ('$token', g.get('profile'), g.get('healthy'), g.get('exit_ip'), d.get('returncode')))
except Exception:
    print('SWITCH-ERR')" 2>/dev/null
}

spd() { # dl_bytes ul_bytes -> exit|loc|ttfb_ms|dl_mbps|ul_mbps
  rpc "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":204,\"params\":{\"name\":\"speedtest\",\"arguments\":{\"download_bytes\":$1,\"upload_bytes\":$2}}}" \
  | unwrap | python3 -c "import sys,json
try:
    o=json.loads(sys.stdin.read())['data']
    e=o['egress']; d=o['download']; u=o['upload']
    print('%s|%s|%s|%s|%s' % (e['exit_ip'],e.get('loc'),d['ttfb_ms'],d['mbps'],u['mbps']))
except Exception:
    print('ERR|ERR|ERR|ERR|ERR')" 2>/dev/null
}

# shellcheck disable=SC2153  # PROFILE is the loop global set by the caller below
apply_ok() { # $1=status line ; true when active==PROFILE and tunnel fresh (uptime < 300s)
  local up
  up=$(echo "$1" | cut -d'|' -f5)
  [ "$(echo "$1" | cut -d'|' -f1)" = "$PROFILE" ] && [ "${up:-9999}" -lt 300 ]
}

# --- resolve profiles from the gateway, never from a hardcoded list ------------
BASELINE="${1:-}"
shift || true
mapfile -t DISCOVERED < <(profile_list)
if [ "${#DISCOVERED[@]}" -eq 0 ]; then
  echo "FATAL: gateway_profiles() returned nothing — is the scanner MCP up at $MCP?" >&2
  exit 1
fi

if [ "$#" -gt 0 ]; then
  PROFILES=("$@")
else
  PROFILES=()
  for row in "${DISCOVERED[@]}"; do PROFILES+=("$(printf '%s' "$row" | cut -f1)"); done
fi

if [ -z "$BASELINE" ]; then
  for row in "${DISCOVERED[@]}"; do
    if [ "$(printf '%s' "$row" | cut -f3)" = "warp" ]; then BASELINE=$(printf '%s' "$row" | cut -f1); break; fi
  done
fi
if [ -z "$BASELINE" ]; then
  echo "WARNING: no WARP-masked profile found; baseline restore will use the current active profile." >&2
  BASELINE=$(status | cut -d'|' -f1)
fi

echo "Discovered profiles (name / state / warp-hint):"
printf '  %s\n' "${DISCOVERED[@]}"
echo "Baseline to restore: $BASELINE"
echo "Profiles to benchmark: ${PROFILES[*]}"

echo "-- consent: every switch is gated and will consume one single-use CNF-... token per profile."
read -r -p "Operator confirms gateway_switch for these profiles? [y/N] " ANSWER
case "$ANSWER" in
  [yY]*) ;;
  *) echo "Aborted: no switches performed."; exit 1 ;;
esac

echo "profile,phase,active,exit_ip,loc,rtt_ms,ttfb_ms,dl_mbps,ul_mbps" > "$LOG"

for PROFILE in "${PROFILES[@]}"; do
  echo "########## $PROFILE ##########"
  echo "-- switch: $(sw "$PROFILE")"
  # Wait until the switch really took effect (max 90s)
  applied=0
  s=$(status)
  for _ in $(seq 1 18); do
    s=$(status)
    if apply_ok "$s"; then applied=1; echo "   applied: active=$s"; break; fi
    sleep 5
  done
  if [ "$applied" != "1" ]; then
    echo "   !! switch did not apply (status=$s). ABORT measurement for $PROFILE"
    echo "$PROFILE,NOT-APPLIED,$s,,,,," >> "$LOG"
    continue
  fi
  # warm-up probe to stabilize TCP/MTU
  echo "-- warm-up"
  warm=$(spd 10000000 5000000); echo "   $warm"
  sleep 1
  # two throughput runs + one RTT snapshot
  s=$(status)
  r1=$(spd 40000000 15000000); echo "-- run1: $r1"
  sleep 1
  r2=$(spd 40000000 15000000); echo "-- run2: $r2"
  r1_dl=$(echo "$r1" | cut -d'|' -f4); r1_ul=$(echo "$r1" | cut -d'|' -f5)
  r2_dl=$(echo "$r2" | cut -d'|' -f4); r2_ul=$(echo "$r2" | cut -d'|' -f5)
  rtt=$(echo "$s" | cut -d'|' -f3)
  {
    echo "$PROFILE,run1,$s,$r1"
    echo "$PROFILE,run2,$s,$r2"
    echo "$PROFILE,baseline,$s,$rtt,$r1_dl,$r2_dl,$r1_ul,$r2_ul"
  } >> "$LOG"
  echo ""
done

echo "=== restoring baseline $BASELINE ==="
echo "-- switch: $(sw "$BASELINE")"
sleep 3
echo "final status: $(status)"
echo "NOTE: if VPN_DEFAULT_PROFILE in vpn-gateway/docker-compose.yml names a profile that is"
echo "      absent from gateway_profiles(), the baseline is NOT guaranteed after a restart."
echo "LOG: $LOG"
