# VPN gateway inventory — snapshot (2026-11-29)

Authoritative sources (in this order):
1. `gateway_profiles` — full profile list, per-profile last-known exit IP / loc / cached RTT / status.
2. `gateway_status` + `gateway_check` — live health of the **active** profile only (RTT, tunnel, handshake age).
3. `browser_fetch https://1.1.1.1/cdn-cgi/trace` — independent egress truth for the active profile (`ip`, `loc`, `colo`, `warp`).

Last refreshed: **2026-11-29 04:20 UTC** — after a confirmed `gateway_switch` back to baseline `01_awg_fr.conf`. Schema change vs. previous snapshot: see §Changelog.

## Profile map (live read)

| # | Profile | Loc | Last-known exit-IP | WARP | Status | Last RTT | RTT source |
|---:|---|---|---|---|---|---:|---|
| 1 | `01_awg_fr.conf` **(active, baseline)** | FR | 104.28.211.192 | on | healthy | 89.8 ms | live (`gateway_status` 04:20 UTC, tunnel age 3.5 s) |
| 2 | `05_awg_de.conf` | DE | 104.28.197.9 | on | healthy | 48.9 ms | cached (last active session 04:18 UTC) |
| 3 | `04_awg_pl.conf` | PL | 104.28.212.229 | on (inferred) | healthy | 120.7 ms | cached |
| 4 | `06_awg_swe_no_WARP.conf` | SE | 193.148.59.163 | off (by design) | healthy | 124.9 ms | cached |
| 5 | `03_awg_swe.conf` | SE | 104.28.225.221 | on (inferred) | healthy | 137.4 ms | cached |
| 6 | `02_awg_de2.conf` | DE | 104.28.197.9 | on (inferred) | **degraded** — `all probes failed ()` | 2096.9 ms (stale) | cached, untrusted |

## Evidence states

- **CONFIRMED (active `01_awg_fr`):** `gateway_switch` → `returncode=0`, profile healthy; `gateway_status` → exit `104.28.211.192`, loc FR, RTT 89.8 ms, tunnel up, endpoint `45.144.28.64:34598`, `handshake_age=3 s`, `consecutive_failures=0`; `cdn-cgi/trace` → `ip=104.28.211.192 loc=FR colo=CDG warp=on` TLS1.3. **Tunnel and browser channels agree** — switch proven on both.
- **ASSUMED (WARP for non-active profiles):** exit IPs of `05`, `03`, `04`, `02` fall in `104.28.0.0/16` → WARP-live probable, **not re-probed**. Per-profile `cdn-cgi/trace` requires a gated `gateway_switch` (CNF token).
- **HISTORICAL:** all per-profile `exit_ip` values except the active one are from that profile's last activation. WARP rotates the address per session (`01_awg_fr`: `.190` → `.186` → `.211.192` across three activations), so exit IP is **not** a stable attribute.
- **UNVERIFIED:** `02_awg_de2` `last_rtt_ms=2096.9` with `last_error="all probes failed ()"`; its `exit_ip` equals `05_awg_de`'s — cannot distinguish shared WARP pool from inherited stale value.

## Rules

1. **WARP live ⟺ `warp=on` in trace AND `ip=` inside `104.28.*` / `162.158.*`.** Exit-IP range alone is only a *hint*, never proof. Verified only for the active profile.
2. **Do not run active port scans (naabu/nmap/service_fingerprint/usql) on baseline `01_awg_fr` or on `05_awg_de`, `03_awg_swe`, `04_awg_pl`, `02_awg_de2`** — all WARP-class, phantom SYN-ACKs from edge PoPs. Scan window is `06_awg_swe_no_WARP.conf` (base egress `193.148.59.163`, SE) with mandatory return to `01_awg_fr` afterwards.
3. **Baseline = `01_awg_fr.conf`; currently satisfied** (restored 2026-11-29 04:20 UTC after a deviation onto `05_awg_de`). Any switch/rotate for scans or troubleshooting must end with a verified return to this profile.
4. **`02_awg_de2` is degraded:** exclude from rotation/failover expectations. `gateway_rotate` may still pick it — always read the active profile after a rotate.
5. Baseline switch mechanics: `gateway_switch` is gated → first call returns `confirmation_required` + `CNF-...` token, second call repeats the same profile with `confirm_token`. Token is single-use.
6. RTT on a freshly established tunnel (age <10 s) is not comparable to a warm session: compare rankings only within the same session state.

## Refresh protocol

Refresh after: profile add/remove/rename, any `gateway_switch`/`gateway_rotate`, `02_*` recovery, or when `gateway_status.exit_ip` ≠ trace `ip=`.

```
gateway_profiles()                                   # list + cached per-profile data
gateway_status()                                     # active profile health, RTT
gateway_check()                                      # force live probe of active tunnel
browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")   # independent egress truth
```

Per-profile RTT ranking needs one gated `gateway_switch` per profile — do it only in an approved maintenance window, restoring the baseline at the end.

## Decision rule

- **Masking required:** `01_awg_fr` (baseline, WARP-live FR, 89.8 ms live) or `05_awg_de` (WARP-live DE, 48.9 ms last-active).
- **Bare L3 egress / port scans / non-HTTP protocols:** `06_awg_swe_no_WARP` only (124.9 ms, SE).
- **Speed without masking:** `06_awg_swe_no_WARP` is the only confirmed non-WARP egress; `02_awg_de2` unusable.
- Slowest: `03_awg_swe` (137.4 ms, cached).

## Changelog

- **2026-11-29 04:20 UTC:** baseline restored — `gateway_switch` → `01_awg_fr.conf` (CNF-confirmed), both channels verify exit `104.28.211.192` / FR / CDG / `warp=on`. Deviation onto `05_awg_de` closed.
- **2026-11-29 04:18 UTC:** inventory rewritten to the 6-profile numeric naming scheme (`01_awg_fr`, `02_awg_de2`, `03_awg_swe`, `04_awg_pl`, `05_awg_de`, `06_awg_swe_no_WARP`). Previous snapshot used a 5-profile legacy naming and assumed all non-FR profiles were bare Amnezia egress — no longer true: `05_awg_de` was CONFIRMED WARP-live, four profiles report `104.28.*` exits. `02_awg_de2` regressed to `degraded`.