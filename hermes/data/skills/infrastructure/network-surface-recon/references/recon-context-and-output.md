# Threat Intel Enrichment, Cluster Linking & Output Guards (`scanner 1.30.0`)

## 1. Native Threat Intelligence Tools (`scanner` MCP)
Use the native MCP tools directly (no need for host terminal scripts for standard TI lookups):
- **`virustotal(target="<ip|domain|hash>", full=False)`** — v3 detections, ASN/owner, and categories (respect ~15s free-tier rate limit; check `api_limits()` first).
- **`abuse_ch(target="<ip|domain|url|hash>", service="auto")`** — queries **ThreatFox** (C2 IoCs), **URLhaus** (malicious URLs), and **MalwareBazaar** (file hashes) directly via authenticated API. Inspect `status` (`"success"` vs `"partial"`) and `sources_queried`.
- **`abuseipdb_check(target="<ip>")`** — abuse confidence score and report count.
- **`otx(target="<ip|domain>", section="auto")`** — AlienVault OTX threat pulses and `top_tags`.
- **`urlscan(query_or_url="...", action="search"|"submit")`** — historical scans (`search`) or sandbox detonation (`submit` — only with explicit authorization for sensitive targets).
- **`crtsh(domain="<domain>")` & `shodan_ctl(domain="<domain>")`** — Certificate Transparency subdomain discovery (`crtsh` queries `crt.sh`; `shodan_ctl` queries Shodan CTL).
- **`dns(target="<ip>", record_type="PTR")`** — native reverse DNS lookup.

## 2. Cluster Linking Signals
Strong attribution relies on the convergence of ≥2 independent infrastructure markers:
- **TLS / JARM Convergence:** Identical `jarm(host=..., port=443)` hash or custom TLS certificate (`Subject`/`Issuer`/`Serial`) across multiple IPs/ASNs.
- **Analytics & Template Anchors:** Identical tracking IDs (`html_artifacts`: Yandex.Metrika `ym(...)`, GA4, GTM) or `favicon_hash` across distinct domains.
- **Hosting & Registration Cohort:** Shared origin `ASN`, identical NS pairs, and synchronized registration dates.

## 3. Interpreting Quiescent / Clean IPs
- When an IP shows `0` detections in `virustotal` / `abuseipdb_check` / `abuse_ch`, no `PTR`, and all probed ports `filtered` on `06_awg_swe_no_WARP.conf`, classify it as a **quiescent / filtered endpoint** (`no active malicious surface observed`).
- Absence in passive feeds means **unreported**, not **proven benign**.

## 4. Egress Verification & Privacy Rules
- **`network(action="ip")`** returns the `scanner` container's live public egress IP (`egress-echo`).
- Cross-check two channels when verifying egress or WARP status:
  1. `gateway_status()` + `network(action="ip")`
  2. `browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")` (`ip=`, `warp=on|off`, `colo=`)
- **Self-injected LB hops in `X-Forwarded-For`:** Echo services (e.g., `ifconfig.me`) may prepend their own load-balancer IP to `X-Forwarded-For`. Treat only the actual egress IP (`warp=on` Cloudflare edge or active exit VPS) as the scanner's source address.
- **Bounded Output:** Keep chat answers concise (Verdict → Evidence path → Next single step) and write full tables/IoCs into the structured deliverable file.

