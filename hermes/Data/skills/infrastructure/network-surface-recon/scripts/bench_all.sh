#!/usr/bin/env bash
# bench_all.sh — full per-profile VPN gateway benchmark.
# For every profile: switch -> VERIFY switch applied -> warm-up -> 2 throughput runs + RTT.
# Restores the chosen baseline profile at the end, and records rows to a CSV.
#
# Rules encoded (see network-surface-recon SKILL.md §5):
#   1. A gateway_switch that returns healthy:true does NOT prove the tunnel moved.
#      Poll gateway_status until active_profile == profile AND tunnel is fresh (uptime < 5 min)
#      BEFORE any throughput measurement.
#   2. Take a warm-up probe + 2 runs — one run is not enough (TTFB/UL swing, e.g. awg_swe UL).
#   3. Rank by worst-case sustained (min of the two runs) for DL and UL.
#   4. Never trust the tunnel implementation from the exit IP alone — verify from gateway config.
#
# Usage: bash bench_all.sh [baseline_profile]   (default baseline awg_pl.conf)
set -u
MCP=http://scanner:8081/mcp
BASELINE="${1:-awg_pl.conf}"
PROFILES=(awg_de.conf awg_de2.conf awg_fr.conf awg_pl.conf awg_swe.conf)
LOG="bench-$(date +%H%M%S).csv"
echo "profile,phase,active,exit_ip,loc,rtt_ms,ttfb_ms,dl_mbps,ul_mbps" > "$LOG"

rpc() { # $1 = JSON body
  curl -sS -X POST -H "Content-Type: application/json" -H "Accept: application/json" -d "$1" "$MCP"
}
status() {
  rpc '{"jsonrpc":"2.0","method":"tools/call","id":201,"params":{"name":"gateway_status","arguments":{}}}' \
  | python3 -c "import sys,json
try:
    g=json.loads(json.load(sys.stdin)['result']['content'][0]['text'])['data']['gateway']
    print(g['active_profile']+'|'+g['exit_ip']+'|'+g['location']+'|'+str(g['rtt_ms'])+'|'+str(g['uptime_sec']))
except Exception:
    print('ERR|ERR|ERR|ERR|ERR')" 2>/dev/null
}
sw() {
  rpc "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":202,\"params\":{\"name\":\"gateway_switch\",\"arguments\":{\"profile\":\"$1\"}}}" \
  | python3 -c "import sys,json
try:
    d=json.loads(sys.stdin.read())
    g=d.get('data',{}).get('gateway',{})
    print('profile='+str(g.get('profile'))+' healthy='+str(g.get('healthy'))+' exit='+str(g.get('exit_ip'))+' rc='+str(d.get('returncode')))
except Exception:
    print('SWITCH-ERR')" 2>/dev/null
}
check() { rpc '{"jsonrpc":"2.0","method":"tools/call","id":203,"params":{"name":"gateway_check","arguments":{}}}' >/dev/null; }
spd() { # dl_bytes ul_bytes -> exit|loc|ttfb_ms|dl_mbps|ul_mbps
  rpc "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"id\":204,\"params\":{\"name\":\"speedtest\",\"arguments\":{\"download_bytes\":$1,\"upload_bytes\":$2}}}" \
  | python3 -c "import sys,json
try:
    o=json.loads(json.load(sys.stdin)['result']['content'][0]['text'])['data']
    e=o['egress']; d=o['download']; u=o['upload']
    print(e['exit_ip']+'|'+e['loc']+'|'+str(d['ttfb_ms'])+'|'+str(d['mbps'])+'|'+str(u['mbps']))
except Exception:
    print('ERR|ERR|ERR|ERR|ERR')" 2>/dev/null
}

apply_ok() { # $1=status line ; true when active==profile and tunnel fresh (uptime < 300s)
  local ap eip up
  ap=$(echo "$1" | cut -d'|' -f1); eip=$(echo "$1" | cut -d'|' -f2); up=$(echo "$1" | cut -d'|' -f5)
  [ "$ap" = "$PROFILE" ] && [ "$up" -lt 300 ]
}

for PROFILE in "${PROFILES[@]}"; do
  echo "########## $PROFILE ##########"
  echo "-- switch: $(sw "$PROFILE")"
  pre=$(status); pre_up=$(echo "$pre" | cut -d'|' -f5)
  # Wait until the switch really took effect (max 90s)
  applied=0
  for i in $(seq 1 18); do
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
  echo "$PROFILE,run1,$s,$r1"   >> "$LOG"
  echo "$PROFILE,run2,$s,$r2"   >> "$LOG"
  echo "$PROFILE,baseline,$s,$rtt,$r1_dl,$r2_dl,$r1_ul,$r2_ul" >> "$LOG"
  echo ""
done

echo "=== restoring baseline $BASELINE ==="
echo "-- switch: $(sw "$BASELINE")"
sleep 3
echo "final status: $(status)"
echo "LOG: $LOG"
