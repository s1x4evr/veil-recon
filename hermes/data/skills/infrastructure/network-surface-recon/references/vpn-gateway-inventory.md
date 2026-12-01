# VPN gateway inventory — snapshot (2026-12-01)

Authoritative sources (in this order):
1. `gateway_profiles` — full profile list, per-profile last-known exit IP / loc / cached RTT / status. This is the **only** source of profile names; never reuse names from this file or from a script.
2. `gateway_status` + `gateway_check` — live health of the **active** profile only (RTT, tunnel, handshake age).
3. `browser_fetch https://1.1.1.1/cdn-cgi/trace` — independent egress truth for the active profile (`ip`, `loc`, `colo`, `warp`).

Last refreshed: **2026-12-01 16:14 UTC** — read-only refresh (`gateway_status`, `gateway_profiles`, `network(action="ip")`, `browser_fetch` trace). No `gateway_switch`/`gateway_rotate` was performed: both are gated behind a single-use `CNF-...` token and operator consent.

> **Profiles are operator-owned and change without notice.** The previous snapshot (2026-11-29) described six numerically named profiles (`01_awg_fr`, `02_awg_de2`, `03_awg_swe`, `04_awg_pl`, `05_awg_de`, `06_awg_swe_no_WARP`); the live gateway now exposes **two** differently named ones. Any skill, script or report that hardcodes a profile name is wrong by construction — resolve the name at runtime.

## Profile map (live read, 2026-12-01 16:14 UTC)

| # | Profile | Loc | Last-known exit-IP | WARP | Status | Last RTT | RTT source |
|---:|---|---|---|---|---|---:|---|
| 1 | `awg_swe_WARP.conf` | SE | 104.28.225.221 | on (inferred from `104.28.*`) | healthy | 391.7 ms | cached (not re-probed) |
| 2 | `awg_swe_no_WARP.conf` **(active)** | SE | 193.148.59.163 | **off — CONFIRMED live** | healthy | 2282.7 ms in `gateway_profiles`, **259.7 ms** in `gateway_status` | live (`gateway_status`, tunnel age 36 s) |

`total_profiles = 2`, `consecutive_failures = 0`, `last_error = null`, tunnel `up`, endpoint `193.148.59.163:45406`.

## Evidence states

- **CONFIRMED (active `awg_swe_no_WARP.conf`):** `gateway_status` → exit `193.148.59.163`, loc SE, RTT 259.7 ms, tunnel up, `handshake_age=36 s`, `consecutive_failures=0`. Two independent channels agree: `network(action="ip")` → `{"ip": "193.148.59.163", "source": "egress-echo"}` and `cdn-cgi/trace` → `ip=193.148.59.163 loc=SE colo=ARN warp=off tls=TLSv1.3`.
- **ASSUMED (WARP for `awg_swe_WARP.conf`):** exit `104.28.225.221` falls in `104.28.0.0/16` → WARP-live probable, **not re-probed**. Per-profile `cdn-cgi/trace` requires a gated `gateway_switch` (CNF token).
- **HISTORICAL:** every per-profile `exit_ip` except the active one is from that profile's last activation. WARP rotates the address per session, so exit IP is **not** a stable attribute.
- **DISCREPANCY (RTT):** `gateway_profiles.last_rtt_ms` is a cached last-measured value and can be badly stale (2282.7 ms vs 259.7 ms live for the same profile). Rank profiles with `gateway_status`/`gateway_check`, not with the cached column.

## Open deviation — must be closed by the operator

The gateway is **currently sitting on the no-WARP profile**, which is the scan window, not the normal masking state. Two facts compound:

1. `VPN_DEFAULT_PROFILE=01_awg_fr.conf` in `vpn-gateway/docker-compose.yml` names a profile that **does not exist** in `vpn-gateway/data/profiles/` (only `awg_swe_WARP.conf`, `awg_swe_no_WARP.conf`).
2. `vpn-gateway/app/vpn_daemon.py` resolves the initial profile as: `VPN_DEFAULT_PROFILE` if present in the list → else persisted `state.active_profile` → else `profiles[0]`. A dangling `VPN_DEFAULT_PROFILE` therefore fails **silently** and the daemon restores whatever was active before.

Consequence: after a restart the gateway will not return to a WARP-masked egress; it will come back on `awg_swe_no_WARP.conf` (or `profiles[0]`). Until the operator aligns `VPN_DEFAULT_PROFILE` with the real profile names, treat "baseline restored" as **unverified** in every report and state the observed active profile explicitly from `gateway_status`.

Do not "fix" this by switching profiles from a skill: `gateway_switch`/`gateway_rotate` are gated and require an operator-issued `CNF-...` token.

## Rules

1. **WARP live ⟺ `warp=on` in trace AND `ip=` inside `104.28.*` / `162.158.*`.** Exit-IP range alone is only a *hint*, never proof. Verified only for the active profile.
2. **Scan window = the profile whose trace says `warp=off`.** Active port scans (`naabu`, `nmap`, `service_fingerprint`, `usql`) and non-HTTP checks (`network(action="check")`) run only there; WARP-class profiles produce phantom early `SYN-ACK` from edge PoPs and block `25`, `445`, direct DB ports. On the current configuration that is `awg_swe_no_WARP.conf` — but re-derive it via `gateway_profiles()` + trace every time.
3. **Always return to a WARP-masked profile after the active phase**, and verify the return with `gateway_check()` + `speedtest()` + a fresh `cdn-cgi/trace`. Record the full chain (`<warp-profile> → <no-warp-profile> → <warp-profile>`) using the names read at runtime.
4. **`gateway_rotate` may pick any profile** in the list. Always read `gateway_status` after a rotate; never assume the result.
5. Baseline switch mechanics: `gateway_switch` is gated → first call returns `confirmation_required` + `CNF-...` token, second call repeats the same profile with `confirm_token`. Token is single-use.
6. RTT on a freshly established tunnel (age <10 s) is not comparable to a warm session: compare rankings only within the same session state.
7. `vpn_ctl` is an internal module name, not an MCP tool. The published family is `gateway_status` / `gateway_profiles` / `gateway_switch` / `gateway_rotate` / `gateway_check`. Internally `gateway_profiles` maps to the `list` action; `profiles` is not a valid action.

## Refresh protocol

Refresh after: profile add/remove/rename, any `gateway_switch`/`gateway_rotate`, a `degraded` profile recovery, or when `gateway_status.exit_ip` ≠ trace `ip=`.

```
gateway_profiles()                                   # list + cached per-profile data (names!)
gateway_status()                                     # active profile health, live RTT
gateway_check()                                      # force live probe of active tunnel
network(action="ip")                                 # egress echo, independent of the browser
browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")   # independent egress truth: ip/loc/colo/warp
```

Per-profile RTT ranking needs one gated `gateway_switch` per profile — do it only in an approved maintenance window, restoring a WARP-masked profile at the end.

## Decision rule

- **Masking required:** the profile whose cached exit is in `104.28.*` / `162.158.*` — currently `awg_swe_WARP.conf`.
- **Bare L3 egress / port scans / non-HTTP protocols:** the `warp=off` profile — currently `awg_swe_no_WARP.conf`.
- **Never conclude "only one egress class exists"** from a two-profile list; re-read after any operator change.

## Changelog

- **2026-12-01 16:14 UTC:** read-only refresh. Profile set changed from six numeric names to two: `awg_swe_WARP.conf` (inactive, healthy, cached exit `104.28.225.221`) and `awg_swe_no_WARP.conf` (**active**, `warp=off` CONFIRMED by two channels, exit `193.148.59.163`, SE/ARN). Recorded the dangling `VPN_DEFAULT_PROFILE=01_awg_fr.conf` and the silent fallback chain in `vpn_daemon.py` as an open operator deviation. Removed all hardcoded profile names from the other skill references and replaced them with "no-WARP window" + runtime resolution.
- **2026-11-29 04:20 UTC:** baseline restored — `gateway_switch` → `01_awg_fr.conf` (CNF-confirmed), both channels verify exit `104.28.211.192` / FR / CDG / `warp=on`. Deviation onto `05_awg_de` closed.
- **2026-11-29 04:18 UTC:** inventory rewritten to the 6-profile numeric naming scheme. Previous snapshot used a 5-profile legacy naming and assumed all non-FR profiles were bare Amnezia egress — no longer true: `05_awg_de` was CONFIRMED WARP-live, four profiles report `104.28.*` exits. `02_awg_de2` regressed to `degraded`.
