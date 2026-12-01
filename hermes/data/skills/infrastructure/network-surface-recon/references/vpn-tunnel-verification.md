# VPN Tunnel / Gateway Verification & Switching

Procedure for verifying the AmneziaWG gateway (`vpn-gateway`) state, active profile, exit IP/location, and executing gated profile switches (`scanner 1.30.0`).

## Trigger
- "проверь VPN / шлюз / контур", "switch/rotate gateway profile", "exit IP / location", "did the tunnel come up", "browser exit == gateway exit".

## Tool Naming Boundary
- User requests referencing "vpn_ctl" map to the `gateway_*` MCP tools: `gateway_status()`, `gateway_profiles()`, `gateway_switch(profile, confirm_token)`, `gateway_rotate(confirm_token)`, and `gateway_check()`.
- `gateway_switch` and `gateway_rotate` are **confirmation-gated**: obtain operator approval before requesting a single-use `CNF-...` token.
- **Сериализация с foreground-пробами:** `gateway_*` не входят в 20 внеслоевых инструментов — при активном foreground-вызове они ждут в общей очереди (замер: 5.64 с ожидания при 6.4 с foreground-вызове). Внеслоевость работает только против фонового job (`naabu`/`nmap` → `running`, отклик 0.25–0.3 с). Планировать пробы шлюза вне окна скана (`ORCHESTRATION-MAP.md` §4.2, `network-surface-recon/references/argument-contracts-and-pitfalls.md` §4).

## Procedure (Serialized Order)
1. **Baseline:** Call `gateway_status()` and `gateway_profiles()` sequentially. Record `healthy`, `active_profile`, `exit_ip`, `loc`, `rtt_ms`, `uptime_sec`, and `consecutive_failures`.
2. **Independent Egress Channel Check:** Call `browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")` (and/or `network(action="ip")`) to verify `ip=`, `loc=`, `colo=`, and `warp=on|off`.
3. **Gated Switch (only when requested or for active port-scan window):**
   - Call `gateway_switch(profile="<target_profile>")` → capture `CNF-...` token → immediately re-call `gateway_switch(profile="<target_profile>", confirm_token="CNF-...")`.
   - Confirm via `gateway_status()` + `browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")`.
4. **Mandatory Rollback:** Restore `gateway_switch(profile="<WARP-masked baseline profile>", confirm_token="CNF-...")` and confirm `warp=on` on both channels.

## Decision Points
- Switch fails or profile unhealthy: restore the WARP-masked baseline profile immediately and record `NOT TESTABLE`.
- `gateway_status.exit_ip` diverges from `cdn-cgi/trace` `ip=`: report a routing/DNS mismatch across channels rather than "tunnel down".
- Two-plane split: HTTPS/TCP timeout while `dns(target="o-o.myaddr.l.google.com", record_type="TXT")` still returns an exit IP → `tunnel-plane-down`, not "host offline".
