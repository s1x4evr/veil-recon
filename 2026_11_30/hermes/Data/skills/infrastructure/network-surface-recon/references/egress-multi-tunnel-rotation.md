# Multi-tunnel egress rotation for the scanner gateway

**Class-level reference.** Shape of the fix for the scanner's single-egress-channel SPOF
(one tunnel: `Hermes → MCP Scanner → amnezia gateway → awg → exit VPS → WARP masquerade`).
Design draft — **not yet deployable**: needs console access (`docker exec`/host `netns`/root
to the gateway container). Neither this nor the 2026-11-03 probe battery is an incident recap;
the battery is a reusable diagnostic, and this file is the shape of the future fix.

## Failure mode that motivated this
The scanner's outbound plane is a single tunnel. The 2026-11-03 observation: when this plane
breaks, **every active scan and most passive TI drop at once while the Hermes host stays online**
(API `http://scanner:8081/mcp` still 406/ok, `scanner_health` still `ok`). That split — API alive
+ HTTPS/tunnel plane dead + DNS echo still exits via Cloudflare — is the channel-down signature,
not a target property. No re-issue of the failing probe (temperature state); use the exact
control-probe battery in `references/egress-health-probe.md` before writing any verdict.

## Design shape
```
Hermes Agent (decides) → scanner MCP (calls) → egress-controller (ranked failover)
       ▲                              │
       │ control-plane HTTP API         ▼ data-plane (one active tunnel)
       └────────── scanner → tunnel → exit VPS#A/B/C → WARP masquerade ──┘
```
- **control-plane:** egress-controller exposes HTTP API (`/status`, `/switch?to=<name>`,
  `/probe`, `/set-priority`). Agent drives rotation; controller executes.
- **data-plane:** each exit VPS = independent tunnel (own key/endpoint/MTU/masquerade). One
  tunnel is `default` (active); others are `rescue` — not on the default route simultaneously.
- **security-plane (hard invariant):** no outbound contact with recon targets except through
  the scanner (VPS-IP rule forever). Rotation only changes *which* egress IP the scanner sees.
- **single active path:** at any moment exactly one tunnel carries the default route; others
  carry its own `allowed_ips` but no `0.0.0.0/0` through the default route. No two-way
  masquerade at the same time on one exit.

## Building rules
1. **Ranked failover, not load balancing.** priority (1 = active, 2..N = rescue) in
   `tunnels.yaml`. Each exit has its own probe loop; fail to the next only on N consecutive
   failures of the probe battery (tight subset: `network check` + `dns TXT o-o.myaddr`). Do
   not auto-balance across already-hopeful exits; route through the *ranked* active one.
2. **Agent self-service rotation, gate-gated.** Auto-failover is a safety net; the agent's
   deliberate switch and per-region/domain routing profile are the orchestration layer. Do
   not let the tunnel-management plane make policy decisions on targets.
3. **Data-plane / control-plane separation.** Control plane owns the decision; data-plane
   owns the wires. The agent never edits `wg set` / `ip route` itself — it POSTs to the
   controller API, and the controller executes the netns change.
4. **Health invariants (E1–E5):** probe-fact, not config-fact; VPS-IP rule unbreakable; secrets
   outside the config; failover is transactional (never switch to a tunnel that failed `N`
   probes); one active path at a time.
5. **Verification protocol before any active probe over a rerouted tunnel.** Use the exact
   `references/egress-health-probe.md` battery; cluster the new exit IP by RDAP; if the
   cluster is `162.158.0.0/15` → Cloudflare-plane exit; expect only that family; if the exit
   is down revert to the last known-good ranked tunnel immediately.

## Configuration shape (`tunnels.yaml`, mounted from `secrets/`)
```yaml
probe_interval_s: 20
failure_threshold: 2
tunnels:
  - name: exit-a   # priority 1 = active (WARP masquerade)
    type: amneziawg
    endpoint: vps-a:51820
    allowed_ips: [0.0.0.0/0, ::/0]
    priority: 1
    mtu: 1380
    secret_file: secrets/exit-a.conf
  - name: exit-b   # priority 2 = rescue
    type: amneziawg
    endpoint: vps-b:51820
    allowed_ips: [0.0.0.0/0, ::/0]
    priority: 2
    mtu: 1380
    secret_file: secrets/exit-b.conf
```
`type` is the placeholder for whatever the real gateway uses (`amneziawg`/WG/warp proxy);
the shape is what matters.

## Rollout stages
- **Stage 0:** fix the single channel (this design file); no console → `NOT TESTABLE` until
  host reachable and `wg show`/`ip route` confirms tunnel health.
- **Stage 1:** add exit #B (rescue); controller marks `#A` no-longer-default, `#B` only when
  elected.
- **Stage 2:** verify with the probe battery + RDAP cluster each tunnel, then exercise
  failover: break `#A`, watch the controller step to `#B` (~<30 s), re-run active scan
  through `#B`, then back into `#A`.
- **Stage 3:** expose `/status` + `/switch` + `/probe` + `/set-priority` to the agent;
  agent drives deliberate rotation and per-region profiles.

## Verification artifacts to generate for future sessions
1. `security-инвариансы/regression-baseline/regression-baseline.md` — liveness table per
   active tunnel, per port (fallback: per-node/per-port from the egress-health battery).
2. `references/egress-health-probe.md` — the control-probe battery (already saved and
   referenced from SKILL.md).
3. An egress-state line in every interactive verdict: `exit=<active tunnel> via probe`.

## Known blockers (state, not tool bugs)
- No console access on the gateway → the only path to `wg show`/netns is the host. Until it
  exists, tunnel implementation and failure state are `not-testable`, never rewritten.
- Probe results across the tunnel are the only source of truth for "is this tunnel up";
  config says nothing about liveness.
- A lost tunnel and a target-side absence look deceptively similar (no-response). The
  two-channel split (dead HTTPS + alive DNS echo → exit IP) is the only reliable decoder.

## Killswitch / no-leakage verdict (behavioral, confirmed via egress-echo)
**Lesson (2026-11-18 live failover test):** when the active tunnel dies, `network action=ip`
(`egress-echo`) returning `ERR` / connection-error — not a bare host IP — for the whole
failover window **is behavioral proof the killswitch holds (no fallback to host default
route) — CONFIRMED, not NOT VERIFIED.**

Chain: healthy states return the real exit-IP (`source: egress-echo`) → tunnel dies →
`egress=ERR` (not a host-region bare IP, not a CF edge) → only after N consecutive probe
failures the gateway steps to the next healthy profile and `egress-echo` returns the new
exit-IP. The absence of a *bare host IP* during the drop window is the non-leakage decoder;
`ERR` ⇒ traffic is blocked/dropped on the tunnel, never falling open to the VPS default route.

Do NOT downgrade this to `NOT VERIFIED` on the grounds the Hermes container cannot see
`iptables`/host netns. The *behavior* (no bare-IP fallback observed) is fully observable from
MCP + egress-echo; only the *individual DROP rule text* inside `vpn-amnezia` needs host
console and stays rule-level `NOT TESTABLE`. Partition behavioral vs rule-level explicitly in
verdicts. Live-observed parameters: `failure_threshold: 2` (design doc), failover latency
~90 s from first drop to profile switch (probe interval ~4 s in the test loop), reset of
`consecutive_failures` to 0 and `uptime_sec` to ~0 on the new profile confirm a fresh tunnel.

## Death-spiral (all profiles down) and recovery semantics
**Lesson (2026-11-18 sequential-kill test, profiles 01→05):** when every profile is dead the
gateway does NOT sleep on the last dead tunnel — it keeps rotating (~30 s/profile):
`05→01→02→04→05→…` always `healthy=false`, handshake_ts=0, egress `ERR`. Killswitch holds
the whole spiral (egress `ERR` without a bare host IP even in total outage) → **no-leak is
CONFIRMED in worst-case all-down too, not only single-drop.**

Recovery quirk: after a death-spiral, `gateway_profiles` leaves every profile globally
`degraded "all probes failed"` and does NOT self-refresh them back to healthy when VPNs
return — each must be re-chosen (switch→check) to rebuild its own live status. Also
`last_error` stays stale (`all probes failed`) even on a verified healthy profile — treat
`status`/`healthy` + `exit_ip` + egress-echo as live health, NEVER `last_error`.

Wrap skips degraded entries (01 was left degraded in the spiral, next pick went 02); spiral
order is not strictly linear — rotate takes current-probed-next, not a queue.

Recover a full outage: for each profile run `gateway_switch(profile)` → `gateway_check` →
confirm `gateway_profiles[profile].status=healthy` + exit changed + egress ok, then next.
Rebuilds the healthy marker bank so subsequent auto-failover does not hit stale `degraded`.