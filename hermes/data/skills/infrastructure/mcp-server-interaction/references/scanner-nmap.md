# Driving the `scanner` `nmap` Tool (fix×8)

## 1. Egress Prerequisite (no-WARP window)
Before running **any** `nmap` profile:
1. Inform the operator of the target IP, profile, and the temporary switch to the **no-WARP egress profile**. Resolve its name at runtime — `gateway_profiles()` is the only source of truth; profile names are operator-owned and change without notice (see `../../network-surface-recon/references/vpn-gateway-inventory.md`).
2. Call `gateway_switch(profile="<no-WARP profile from gateway_profiles()>")`, verify via `gateway_status` and `browser_fetch("https://1.1.1.1/cdn-cgi/trace")` (`warp=off`).
3. Run `nmap` and poll `nmap_status(job_id=...)` until `"finished"` or `"error"`.
4. Always restore `gateway_switch(profile="<WARP-masked baseline profile>")` afterwards and verify `warp=on`. If `VPN_DEFAULT_PROFILE` in `vpn-gateway/docker-compose.yml` names a profile that is absent from `gateway_profiles()`, the baseline is **not** guaranteed after a restart — say so in the report instead of claiming "baseline restored".

## 2. MCP Argument Schema
`nmap` uses **named parameters** (not `args=[...]`):
- `profile` (required): profile name from the allowlist below.
- `target` (required): hostname or public IP (validated and pinned to a public IP literal).
- `ports` (optional/required by profile): comma-separated ports (`"80,443,8443"`, max 65535 ports; ranges like `80-90` are rejected in `nmap` — use `naabu` for port ranges).
- `mode` (optional): required only for `ids-audit` (`connect`, `syn`, `fin`, `null`, `xmas`, `all`).
- `confirm_token` (optional): single-use `CNF-...` token for gated profiles.

## 3. Profile Allowlist & Policy Limits
Policy (`configs/policy.yaml`): default `timeout: 30`, `max_timeout: 1800` (30 minutes). All profiles include `-Pn` (ICMP-blocked hosts are still scanned).

| Profile | Ports Required | Gated (`CNF-...`) | Underlying Flags |
|---|---|---|---|
| `quick` | No | No | `-sT -Pn --top-ports 1000` |
| `services` | Yes | No (>100 ports gates) | `-sT -sV --version-intensity 5 -Pn -p <ports>` |
| `default` | Yes | No (>100 ports gates) | `-sT -sV -sC -Pn --host-timeout 180s -p <ports>` |
| `safe` | Yes | No (>100 ports gates) | `-sT -sV --script safe -Pn --host-timeout 180s -p <ports>` |
| `http` | Yes | No (>100 ports gates) | `-sT -sV --script http-title,http-headers,http-methods,ssl-cert -Pn --host-timeout 180s -p <ports>` |
| `mail` | Yes | No (>100 ports gates) | `-sT -sV --script smtp-commands,smtp-ntlm-info,ssl-cert -Pn --host-timeout 180s -p <ports>` |
| `ftp` | Yes | No | `-sT -sV --script ftp-anon,ftp-bounce,ftp-syst -Pn --host-timeout 120s -p <ports>` |
| `os` | No | **Yes** | `-O -Pn` |
| `aggressive` | Yes | **Yes** | `-A -Pn --host-timeout 300s -p <ports>` |
| `vuln` | Yes | **Yes** | `-sT -sV --script vuln -Pn --host-timeout 300s -p <ports>` |
| `vulners` | Yes | **Yes** | `-sT -sV --script vulners -Pn --host-timeout 300s -p <ports>` |
| `full-ports` | No | **Yes** | `-sT -p- -Pn --min-rate 1000 --max-retries 2` |
| `ids-audit` | Yes + `mode` | **Yes** | `-sT/-sS/-sF/-sN/-sX -Pn -p <ports>` |

Every command above is prefixed with the base flags `--privileged --noninteractive` (`tools/nmap.py: BASE_NMAP_FLAGS`). `--privileged` is what makes raw profiles (`-sS/-sN/-sF/-sX/-O/-A`) work for the unprivileged `scanner` user that holds only **ambient** `CAP_NET_RAW` — without it nmap aborts with `You requested a scan type which requires root privileges`. Live state: `uid=1001`, `CapEff = CapAmb = 0x2000` (only `CAP_NET_RAW`), `no-new-privileges:true`, so `setcap`/`setuid` escalation is impossible. Do not hardcode the uid in reports — the image creates the user without `-u`, read it as `id -u scanner` inside the container. The stale comments in `scanner/docker-compose.yml` (`cap_add`, SC-08) and `scanner/start-scanner.sh` still claim raw profiles are unavailable under this user; that predates Batch 3A and is contradicted by `BASE_NMAP_FLAGS` plus live `-sS`/`-O`/`-sF`/`-sN`/`-sX` runs (`rc=0`, `OS detection performed`). `--noninteractive` prevents nmap from stopping on script/error prompts inside the headless worker.

The former `vulscan` profile is **removed** (Batch 3A): the `vulscan` NSE script set is not installed in the image (`vulners.nse` is), so the profile always failed with `ERROR: The NSE library directory "scripts/vulscan" was not found`. Use `vulners` or `vuln` instead.

## 4. Confirmation Flow (`CNF-...`)
1. Obtain explicit operator consent **before** calling a gated profile.
2. Call `nmap(profile="vuln", target="...", ports="443")` -> returns `ValidationError` / message containing `--confirm-token CNF-XXXXXXXX`.
3. Immediately call `nmap(profile="vuln", target="...", ports="443", confirm_token="CNF-XXXXXXXX")` -> returns `job_id`.
4. Poll `nmap_status(job_id="<job_id>")` with `time.sleep(5)` until `status in ("finished", "error")`.

## 5. OPSEC & Interpretation Rules
- **Never** fall back to probing external targets from the Hermes host shell (`execute_code` / `terminal`); all external packets must originate from the `scanner` container.
- A `filtered` result on a stateful firewall does not prove a port is closed; cross-check with `network(action="check", host=..., port=...)`.
- Empty version strings on MTA banners (`postfix/smtpd`, `dovecot/auth`) reflect standard banner hiding, not a vulnerability or proof of patching (`NOT TESTABLE` without internal package inspection).
