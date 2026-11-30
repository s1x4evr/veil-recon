# Active-Scanning Techniques (WAF, TLS, Anti-Bot, Panels, FTP, Non-Standard Ports, RDP)

Load on active-probe tasks during Phase 2–3 of `network-surface-recon`. Remember: execute all active port scans (`naabu`, `nmap`) and non-HTTP probes inside the `06_awg_swe_no_WARP.conf` egress window.

## 1. WAF / Source-IP Throttling
Hosts behind a WAF (e.g., `Server: nextgen_0.5`, Cloudflare, UserGate) often throttle **by source IP reputation**, not just `User-Agent`:
- When the scanner's WARP IP (`AS13335`) receives `403`/`429` or `filtered`, switch to `06_awg_swe_no_WARP.conf` (or rotate via `gateway_rotate`) and re-test.
- Never fall back to probing targets directly from the Hermes host shell (`VPS IP rule`).

## 2. Identifying the WAF Product via TLS Certificate Fingerprint
On a TLS front, the serving certificate often leaks the edge/WAF vendor when passthrough TLS is not configured:
- Inspect with `nmap(profile="http", target="<ip>", ports="<port>")` (`ssl-cert` script) or `testssl(target="<host>", port=<port>)`.
- **UserGate NGFW:** certificate `CN=auth.<ad-domain>` (or internal hostname) issued by UserGate's `"utmcore"` CA (`C=RU`), often paired with `Server: nextgen_0.5` and a decorative long-lived RSA-1024 key.
- Public CA (Let's Encrypt / DigiCert) indicates externally managed or passthrough TLS.

## 3. Weak TLS Keys (RSA-1024) — `curl` vs `browser_fetch`
Endpoints serving RSA-1024 or legacy keys fail in `curl` with `curl: (60) SSL certificate problem: EE certificate key too weak`:
- This is a cryptographic weakness (`WSTG-CRYP`), not an offline server.
- Use **`browser_fetch(url="...")`** for content inspection and **`testssl`** for full cipher/protocol auditing.

## 4. Sealed Web Surface (Uniform HTTP 500 on Exchange Behind WAF)
When probing a suspected Exchange front (`/`, `/owa/`, `/autodiscover/autodiscover.xml`, `/ews/exchange.asmx`, `/ecp/`), uniform **HTTP 500** responses across all application paths indicate a **sealed web surface** (WAF blocking upstream routing):
- Without reachable OWA/EWS/ECP/Autodiscover, ProxyLogon/ProxyShell/ProxyNotShell vectors are not externally reachable (`reachability: BLOCKED`).
- Contrast with an HTTP 500 on a single endpoint, which indicates an application-level fault.

## 5. Anti-Bot / Human-Verification Challenges
When a host returns a small HTML shell (`200`, ~2–12 KB) instead of application content, inspect with `browser_fetch` or `curl` with browser headers (`User-Agent`, `Accept-Language`, `Referer`, `Sec-Fetch-*`):
- See `references/antibot-kloud-challenge.md` for challenge fingerprinting ("Антибот Клауд", Cloudflare Turnstile).
- Distinguish active anti-bot protection from dead/misconfigured challenges (`Account not found`, `Subscription expired`, `This domain is blacklisted` — blocks all visitors).
- Record the anti-bot shield as an OSINT signal; **do not** attempt automated CAPTCHA solving or bypass.

## 6. Hosting-Panel Fingerprinting via `Host` Header
On shared/VPS hosts, sending distinct `Host:` headers (`curl(url="http://<ip>", headers=["Host: mail.<domain>"])` or `httpx`) reveals default vhosts and control panels:
- `<title>FASTPANEL</title>` (or port `8888`/`7777`) → FASTPANEL management interface exposed on the Origin IP.

## 7. Certificate Transparency Sources (`crtsh` & Fallbacks)
`crt.sh` frequently returns `502 Bad Gateway` under load — do not retry-loop it:
- Switch immediately to `shodan_ctl(domain="<domain>")` and `subfinder(args=["<domain>"])` (which aggregates multiple passive CT/DNS sources).
- Wildcard (`*.domain`) and historical CT entries must be cross-checked with `bulk_dns` before being reported as live hosts.

## 8. Bare-Server Fingerprinting (`nginx` Stub vs Go `net/http`)
- **`Welcome to nginx!` (615 bytes, HTTP 200 on port 80):** unconfigured default web stub, not a deployed application.
- **`404 page not found` (19 bytes, `text/plain; charset=utf-8`, `X-Content-Type-Options: nosniff`):** bare Go `http.ServeMux` listener on non-standard routes. Fingerprint with `nmap(profile="http", target="<ip>", ports="<port>")` before running high-cost directory brute-forcing.

## 9. FTP (`21/tcp`) Probing — Go-FTP Listing Hang Trap
- Generic NSE `ftp-list` scripts can stall on minimal Go FTP servers that lack PASV/EPRT data channels.
- Use the dedicated **`ftp` profile**: `nmap(profile="ftp", target="<ip>", ports="21")` (runs `ftp-anon`, `ftp-bounce`, `ftp-syst` with a 120s host timeout).
- `FTP code 230` confirms anonymous access; `425 Data connection failed` explains why directory listing is unavailable.

## 10. Non-Standard Ports & Obfuscated RDP
- `naabu` custom ranges (`"8000-9000"`, `"full"`) discover services missed by Top-1000 scans.
- If `httpx` reports `malformed HTTP status code "...Ubuntu-..."` or `curl` reports `Received HTTP/0.9`, the port runs a non-HTTP protocol (e.g., SSH on port `8924`). Identify with `service_fingerprint` or `nmap(profile="services", ...)`.
- **Obfuscated RDP on high ports:** `services` may mislabel high-port RDP as `ssl/vce?`. Run `nmap(profile="default", target="<ip>", ports="<port>")` to execute `rdp-ntlm-info` and `ssl-cert`:
  - `Product_Version` leaks exact Windows build (`10.0.17763` = Server 2019; `6.1.7601` = Server 2008 R2). Different builds on different ports of the same public IP prove **multiple backend Windows hosts behind one NAT**.
  - Self-signed RDP certificates routinely leak internal hostnames and Active Directory domains (`CN=vserv-term.upz.local`).
