# Origin IP Pivoting & Anti-Bot / WAF Analysis (`scanner` MCP)

## 1. Operational Invariant
When a target domain is fronted by a WAF, CDN, or behavioral challenge (Cloudflare Turnstile, AntiBot Cloud, DDoS-Guard, Qrator):
- **Do not** attempt automated CAPTCHA solving or WAF bypass.
- Use **infrastructure pivoting (Origin IP Discovery)** through `scanner` MCP tools, or escalate via **Human-in-the-Loop** when visual confirmation of a protected page is required.
- **Never** run direct `curl`/`httpx` commands against target IPs from the Hermes host shell (`VPS IP rule`).

## 2. Origin IP Discovery Workflow

```text
[ Target Domain behind WAF / AntiBot ]
               │
               ├── 1. CT Logs & SANs (`crtsh`, `shodan_ctl`, `subfinder`) ─► Unproxied technical subdomains
               ├── 2. Passive DNS History (`virustotal`, `robtex_ip`) ─────► Pre-WAF A-records
               ├── 3. Fingerprint Search (`favicon_hash`, `censys_search`) ► Matching Origin IP via hash/cert
               └── 4. Mail Records (`dns` MX / TXT SPF) ───────────────────► Direct hosting IPv4 (`ip4:`)
                                                                                 │
                                                                                 ▼
                                                                   [ Candidate Origin IP ]
                                                                                 ▼
                                                      [ Validate via `Host:` header in `scanner` ]
```

1. **CT Logs & Subdomains:** Query `crtsh(domain="<target>")`, `shodan_ctl(domain="<target>")`, `theharvester(domain="<target>", source="passive_surface", limit=300)`, and `subfinder(args=["<target>"])`. Resolve technical subdomains (`direct.`, `origin.`, `cpanel.`, `dev.`, `mail.`) via `bulk_dns(domains=[...])` to find A-records outside CDN ranges.
2. **Passive DNS & ASN:** Inspect `virustotal(target="<target>", full=True)` and `bgpview(target="<ip>")` to spot historical pre-CDN IPs and sibling blocks in the same ASN.
3. **Favicon & Certificate Pivoting:** Check quota with `api_limits(args=[])`, compute `favicon_hash(target="https://<target>")`, and pivot via `censys_search` (1 credit per query; TTL cache 24h):
   - By favicon MD5: `censys_search(query="services.http.response.favicons.md5_hash:<md5>")`
   - By TLS certificate CN/SAN: `censys_search(query="services.tls.certificates.leaf.subject.common_name:<target>")`
4. **Mail Surface (`MX` / `SPF`):** Query `dns(target="<target>", record_type="MX")` and `dns(target="<target>", record_type="TXT")`. An `ip4:` mechanism in SPF or an `MX` host on a non-CDN ASN frequently shares infrastructure with the web origin.

## 3. Validating a Candidate Origin IP (via `scanner` MCP)

Send a direct request to the candidate IP with the original `Host:` header through the isolated `scanner` container:

```text
curl(url="https://<CANDIDATE_IP>/", head_only=True, headers=["Host: <target_domain>"])
httpx(target="<CANDIDATE_IP>", ports="80,443", headers=["Host: <target_domain>"])
```

*(Note: `curl` and `httpx` pin the validated public IP literal and pass the custom `Host` header without leaking the Hermes host IP.)*

**Confirmation Criteria:**
- Target application response (`200`/`301`/`302` with expected `Title` or `Content-Length`) instead of a CDN/anti-bot interstitial.
- Backend `Server` banner (`nginx`, `Apache`) rather than CDN edge headers (`cf-ray`, `ddos-guard`).

## 4. Challenge Page Recon & Human-in-the-Loop Escalation
- If the origin remains unexposed, inspect the challenge HTML via `browser_fetch(url="https://<target>")` or `html_artifacts(url="https://<target>")` to extract analytics IDs (`ym(...)`, `GTM-`), anti-bot product markers, and postback endpoints.
- When operator interaction is strictly required for incident documentation, emit:
  > `ACTION REQUIRED (HUMAN-IN-THE-LOOP): Interactive verification needed via isolated browser for <URL> to capture final DOM/screenshot.`

## 5. Multi-Layer Campaign Hosting
- Campaigns often deploy identical templates/trackers across a secondary proxy/reseller layer (different ASN/registrar) backed by a primary Origin VPS. Keep Layer 1 (Origin VPS) and Layer 2 (CDN/proxy front) distinct in attribution graphs, linking them via shared `tracking-id`, `favicon_hash`, or TLS chain, and include both layers in takedown packages.
