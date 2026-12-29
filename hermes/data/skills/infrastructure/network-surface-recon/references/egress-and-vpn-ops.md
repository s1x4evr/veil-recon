# Egress & VPN Operations: Health Probe, Tunnel Rotation, VPS Rule

Единый справочник выхода из контура: диагностика деградации WARP, ротация нескольких
туннелей AmneziaWG, верификация состояния туннеля и правило «сканируем с VPS».
Имена профилей НЕ хардкодятся — единственный источник истины, что `gateway_profiles()`
покажет, то и используем (см. `scanner-tool-catalog.md`).

## 1. Health Probe: диагностика деградации WARP

### 1.1 Symptoms of degraded WARP
- **`httpx` hangs indefinitely** on specific domains (no timeout, no error) while other domains work fine.
- **`browser_fetch` returns `warp=off`** in the Cloudflare trace even after a successful `gateway_switch`.
- **`speedtest` shows drastically reduced download** (< 10 Mbps vs normal 40–150 Mbps).
- **`naabu`/`nmap` report false-open ports** (e.g. ports 1–36 all "open") — WARP's L4 proxy sends early SYN-ACK from its edge.

### 1.2 Diagnostic battery (run in order, stop at first failure)
1. `gateway_check()` — confirms VPN route is active and reports the current profile.
2. `browser_fetch("https://1.1.1.1/cdn-cgi/trace")` — read `warp=` field:
   - `warp=on` or `warp=plus` → WARP active.
   - `warp=off` → WARP not active (bare AmneziaWG exit).
3. `speedtest(download=true, upload=true)` — compare against baseline for the profile.
4. `network_check("1.1.1.1", port=443, proto="tcp")` — basic TCP reachability through the tunnel.
5. `dns_lookup("example.com")` — DNS resolution through the tunnel's resolver.

### 1.3 Recovery sequence
1. `gateway_profiles()` — enumerate available profiles and their status (`healthy` / `degraded` / `failed` / `inactive` / `stale` / `untested`).
2. `gateway_switch(profile="<profile_name>")` — switch to a different profile (different exit IP / region). On failure the gateway auto-rolls back to the previous working profile; the 503 response reports `rolled_back` / `restored_profile`.
3. Re-run the diagnostic battery (steps 1–5 above).
4. If all profiles fail: `gateway_rotate()` — cycles through the remaining WARP-class candidates (the daemon never auto-falls back to no_WARP profiles).
5. If rotation fails too: `docker restart vpn-gateway` (host-side, requires operator action — not an MCP tool).

### 1.4 WARP exit IP classification
When WARP is active, the exit IP belongs to Cloudflare's edge plane (`AS13335`), not to the VPS provider.
Classify with `ip_intel` / `asn_lookup`: expect `org=CLOUDFLARENET`. Record the observed exit as
`<WARP_EXIT_IP>` in reports — it is dynamic and must not be treated as a stable identifier.
A bare (WARP-off) profile exits at the VPS provider's address instead.

## 2. Multi-Tunnel Rotation (several AmneziaWG profiles)

### 2.1 When to rotate
- One profile's exit IP is rate-limited or blocked by the target (429, CAPTCHA wall, IP ban).
- One profile shows degraded throughput (see §1) while others are healthy.
- Quota-aware pacing: spread requests across exits to lower per-IP block probability.

### 2.2 Rotation procedure
1. `gateway_profiles()` — list all profiles with `active`, `status`, `exit_ip`, `location`, `last_rtt_ms`.
2. Pick the next profile by `location` and `last_rtt_ms` (prefer lowest RTT in a region appropriate for the target).
3. `gateway_switch(profile="<next_profile>")` — requires a confirmation token (`token=<CNF-...>`).
4. Verify the new exit: `browser_fetch("https://1.1.1.1/cdn-cgi/trace")` → check `warp=` and `ip=`.
5. Resume the task on the new exit; re-run any request that failed on the old one.

### 2.3 Quota and pacing notes
- `gateway_switch` is gated: request the token first, then pass it in the same call.
- After switching, re-check `api_limits()` — per-service quotas are global, but per-target pacing budgets should be reset mentally per exit.
- Do not rotate more than necessary: each switch costs a confirmation round-trip and re-verification.

## 3. Verifying VPN Tunnel State (WARP on/off)

### 3.1 Authoritative check
```text
browser_fetch("https://1.1.1.1/cdn-cgi/trace")
```
Parse the `warp=` line:
- `warp=on` / `warp=plus` → traffic exits through Cloudflare WARP.
- `warp=off` → bare AmneziaWG tunnel; exit IP belongs to the VPS provider.

### 3.2 Cross-checks
- `gateway_check()` — reports the active profile and confirms the VPN route is present.
- `gateway_status()` — profile metadata including `exit_ip`; a WARP-on profile's `exit_ip` falls in Cloudflare ranges (`AS13335`), a WARP-off profile's does not.
- `ip_intel` on the observed exit IP — `org=CLOUDFLARENET` confirms WARP; a hosting provider confirms bare tunnel.

### 3.3 Why it matters
- **Port scans under WARP are unreliable:** WARP acts as a transparent L4 TCP proxy and returns early SYN-ACK from its edge → false-open ports. Use a `warp=off` profile (per `gateway_profiles()`) for `naabu`/`nmap`/`service_fingerprint` and non-HTTP protocols.
- **Web fingerprinting under bare tunnel leaks the VPS IP** to the target. Use a WARP-on profile for HTTP probing of sensitive targets.
- Always return the gateway to its default profile after an active-scan window.

## 4. VPS Rule: Active Scanning Only from the VPS

**Rule:** all active scanning (port scans, banner grabs, vulnerability probes) must originate from the VPS egress (`vpn-gateway` → `scanner`), never from the operator's local machine or residential IP.

### 4.1 Why
- Keeps the operator's home/office IP out of target IDS/WAF logs.
- Provides a stable, documented egress for reproducible results.
- The VPS egress is already governed by the scanner's fail-closed VPN check (`wrappers/executor.py` refuses tools when the expected tunnel route is absent).

### 4.2 Enforcement
- The `scanner` container's default route must point at `EXPECTED_VPN_GATEWAY`; if the tunnel is down, gated tools fail closed — this is the enforcement mechanism, not a policy note.
- Verify before any active scan: `gateway_check()` must report the tunnel interface as active.
- The VPS public address (`<VPS_IP>`) is the bare-tunnel exit; it must never appear in skill docs or reports as a literal — use the placeholder.

### 4.3 Exceptions
- Purely passive OSINT (DNS, certificate transparency, public APIs) may run from anywhere — no packets touch the target.
- Legitimate test targets (`scanme.nmap.org`, `1.1.1.1`, `badssl.com`) may be scanned without the WARP-off window, but still from the VPS for consistency.

## Gotchas
- `warp=off` in the trace right after a switch usually means the tunnel reconnected without WARP — `gateway_switch()` back to the same profile (validate → re-probe), and if that fails `gateway_rotate()` to a different WARP profile; then re-verify via `gateway_status()` (`warp_status` field).
- A Cloudflare-range exit IP alone does not prove WARP: a bare profile whose VPS is hosted at a Cloudflare-adjacent provider can confuse naive checks — confirm with the `warp=` field.
- Rotating exits mid-scan changes geo signals (`ipinfo location`); note the exit used for every finding so results stay comparable.
