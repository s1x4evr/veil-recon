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

## 6. JS Anti-Bot Challenge Products (worked classification: "Антибот Клауд")

Source of truth for classifying anti-bot JS challenges during recon. The worked session used a documentation-range host (`example.org` → `192.0.2.10`).

### 6.1 Reaching the challenge page

A bare request returns a small deny-page (~2 KB, `<title><our-ip> <date>`, `Sorry, your request has been denied.`). With realistic browser headers the server returns the full JS challenge (~11 KB). Through MCP `curl` pass ≤ 10 headers, e.g.:

```text
curl(url="https://<target>", headers=["User-Agent: Mozilla/5.0 ... Chrome/126.0.0.0 Safari/537.36", "Accept-Language: <locale>", "Referer: https://<search-engine>/", "Upgrade-Insecure-Requests: 1", "Sec-Fetch-Dest: document", "Sec-Fetch-Mode: navigate", "Sec-Fetch-Site: cross-site", "Sec-Fetch-User: ?1"])
```

A cookie jar (`-c`) is not supported by the wrapper — for cookie/JS flows use `browser_fetch`.

### 6.2 Product fingerprints

- Postback endpoint `/<random>/index.php` and a loader `/<random>/static/peel.js?bannerid=N`.
- Footer privacy link to that `index.php` naming the product.
- Color-grid CAPTCHA: many `<em>` swatches with random class names and a "click the matching color" prompt.
- Obfuscated class names, an `adb` (adblock) flag, server-side fingerprint params.

### 6.3 JS challenge flow (server-authoritative)

1. First GET → HTML shell sets a tracking cookie, loads the loader JS.
2. JS builds a `data` string (`useragent`, `test`, `h1`, `date`, `country`, `ip`, `v`, `cid`, `ref`, `accept`, …) and POSTs it to `index.php` as `application/x-www-form-urlencoded`.
3. Success: JSON `{"cookie":"..."}` → JS sets the pass cookie, then redirects to `/?utm_referrer=<ref>`.
4. Failure/bot: response carries `error`.

**Stop-list errors == dead/misconfigured anti-bot (not a real captcha):** `Account not found`, `Subscription expired`, `This domain is blacklisted`, `No subscription found for this domain`, `Your request has been denied`, plus client-side `Cookies disabled` / `Wrong Click`. If the postback returns one of these, the domain is not subscribed / is blacklisted and **every legitimate visitor is blocked too** — there is no reachable hidden content behind it. Report as dead config.

### 6.4 Honest bypass assessment

- The pass cookie is generated server-side; it cannot be forged or predicted.
- Faking the fingerprint or replaying the POST by hand is rejected (country/IP/browser fingerprint).
- A real headless browser *could* execute the JS, but that is an emulation exercise, not a bypass, and it still cannot beat a server-side deny.
- Net: seeing the challenge page is OSINT value in itself (reveals the product + postback endpoint).

### 6.5 Anti-recon purpose

On malicious hosts such anti-bot layers are **counter-intelligence against agents**: they block automated analysis from seeing the harvest form/schema, stall indexers and detection vendors so the domain outlives blocklists, and hide which PII the form collects and where data POSTs. Signs of a conscious anti-recon shield (not dead config): aggressive JS challenge on a host that is itself suspicious. This does NOT grant a license to bypass — the read-only rule stands: **record the shield as an OSINT signal (malicious-host marker), do NOT attempt to pass the captcha**. Same boundary as an exposed DB port: "port/host is reachable" ≠ "right to read". Anti-bot presence + hostname-cluster + shared ASN + migration-chain strengthen the verdict without any bypass.

## 7. `favicon_hash` — Fingerprinting Origin IPs & Web Fronts

Tool: `favicon_hash(target="<url_or_host>")` (or `args=["<target>"]`).

### Capabilities & behavior

- Resolves the target with SSRF validation and IP-pinning, sends proper TLS SNI and `Host` headers, follows safe `http -> https` redirects on validated hosts, and accepts self-signed certificates.
- Computes both **Shodan MurmurHash3** (`http.favicon.hash:<hash>`) and **Censys/FOFA MD5** (`services.http.response.favicons.md5_hash: "<md5>"`).
- Works both against bare Origin IPs (`http://192.0.2.10`) and virtual hosts / CDN-fronted domains (`https://target.example`).

### Triage & attribution rules

1. **Check `content_type` in the response:** if it is `text/html` instead of `image/*`, the server returned a default parking/error page (e.g. a hosting-panel fallback stub with its own stable hash/MD5) rather than a site icon. Label it as a **panel/server stub fingerprint**, not the application's favicon.
2. **Cluster & origin pivoting:** query `shodan_ctl` / `censys_search` with the returned MurmurHash3 or MD5 hash to locate sibling hosts sharing the exact same panel or web template. Always corroborate co-hosting or shared ownership with `rapiddns`, TLS certificates (`httpx`), or analytics IDs (`html_artifacts`) before asserting cluster attribution.
