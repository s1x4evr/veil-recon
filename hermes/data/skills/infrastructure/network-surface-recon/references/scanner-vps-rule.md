# Scanner MCP: VPS-IP Isolation & Secret Storage Rules

## 1. Hard OPSEC Rule (Zero VPS-IP Exposure)
All network contact with external recon/audit targets MUST go through the `scanner` MCP container (`http://scanner:8081/mcp`). The IP address of the Hermes host VPS (`150.241.70.230`) must never appear in target web logs, WAF/anti-bot fingerprints, DNS query logs, or postbacks.

- **Never** run `curl`, `wget`, `dig`, `nmap`, or raw sockets toward target domains/IPs from the Hermes host `terminal` / `execute_code`.
- Host `terminal` calls are allowed **only** for:
  1. Own-node administration (`docker`, `ip route`, `wg show`, `journalctl`);
  2. Offline analysis of local logs/PCAPs;
  3. Trusted neutral registries (`RDAP`, `VirusTotal`, `Shodan`) **only** when the scanner's outbound VPN tunnel is confirmed down (`references/egress-health-probe.md`).

## 2. Egress Routing Modes (`scanner 1.30.0 / fix×8`)
Profile names are **operator-owned and must never be hardcoded** — read the live set from `gateway_profiles()` and classify by egress behavior (`references/vpn-gateway-inventory.md`).
- **Default masked mode (WARP-class profile):** Traffic exits via AmneziaWG + Cloudflare WARP (`warp=on`, `AS13335`, `exit_ip` in `104.28.*` / `162.158.*`). Echo services like `ifconfig.me` may prepend their own load-balancer hop to `X-Forwarded-For` — report only the actual WARP edge IP.
- **Active port-scan / raw-TCP mode (no-WARP-class profile):** Bare L3 AmneziaWG exit (`warp=off`, non-Cloudflare `exit_ip`, country per profile) used strictly inside a temporary window for `naabu`, `nmap`, `usql`, and non-HTTP probes, followed by mandatory restoration of the baseline WARP-class profile. Identify the class by `warp=off` in `gateway_check()` / the `cdn-cgi/trace` probe, not by name.

## 3. Secret Storage & Artifact Paths
- API keys (`VIRUSTOTAL_API_KEY`, `CENSYS_API_TOKEN`, `ABUSEIPDB_API_KEY`, `ABUSE_CH_API_KEY`, `URLSCAN_API_KEY`, `OTX_API_KEY`) reside **only** in `.env` (`0600`); the `External Threat Intelligence API Keys` block of `scanner/docker-compose.yml` interpolates exactly these six names (`${NAME:-}`) into the `scanner` container environment, so any other spelling (such as `ABUSECH_AUTH_KEY`) is silently dropped. Separately, `VPN_API_TOKEN` uses `${VPN_API_TOKEN:?...}` — compose **refuses to start** without it (SC-10, same semantics in `vpn-gateway/docker-compose.yml`). `abuse_ch` reads `ABUSE_CH_API_KEY` (`tools/abuse_ch.py`) and sends `Auth-Key`/`API-KEY` only when non-empty; ThreatFox/URLhaus/MalwareBazaar are queried without authentication if unset, so a missing key never raises and surfaces only as `found: false` plus an `error` field. By contrast, `abuseipdb_check` raises `ABUSEIPDB_API_KEY environment variable is missing.` when unset (`tools/abuseipdb_check.py`). Never copy keys into skill files or chat.
- Shared data directory `./data` is mounted as `/opt/data` inside `scanner` (`jobs/`, `locks/`, `logs/`, `emails/`, `assets.db` reside under `/opt/data/scanner`). The exchange subdirectory `/opt/data/uploads` is **not** part of that bind: it is the external named volume `osint-uploads` (created by `bootstrap-networks.sh`, mode `1777`) mounted identically in `hermes` and `scanner` (HM-05). Files for `exiftool`/`gitleaks` MUST be placed inside that shared volume (`/opt/data/uploads/...` from either container); the tools' code-enforced allowlists are `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` (`exiftool`) and `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` (`gitleaks`). Any other subdirectory under `/opt/data` (such as `/opt/data/audit/...`) or `/tmp` is rejected with `Path escapes allowed directories`.
