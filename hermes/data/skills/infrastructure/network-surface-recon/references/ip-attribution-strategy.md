# IP/Domain Attribution Strategy

This document outlines a robust workflow for attributing IP addresses and domains, especially when standard ASN/GeoIP information is insufficient or misleading. It emphasizes leveraging multiple data sources, with a particular focus on TLS certificate details.

## When to Use

This strategy is critical when:
*   ASN/GeoIP data is generic (e.g., large cloud providers, CDNs like Alibaba, Cloudflare).
*   An IP address or domain is associated with an unusual or conflicting entity.
*   Investigating potential infrastructure clusters or campaigns where multiple hosts might share underlying services.
*   Identifying the true software vendor or service provider behind an IP.

## Workflow Steps

1.  **Initial Reconnaissance & Passive Data Gathering:**
    *   **DNS Resolution:** Use `dnsx` (or `doh_dns` for TXT/SPF/DMARC) to gather all DNS records (A, AAAA, CNAME, MX, TXT, NS) for the domain and its potential subdomains. Use `crtsh` for wildcard certificate history and `rapiddns` for passive subdomain enumeration. Check `whois`/`rdap` for domain registration details (registrar, creation/expiry dates, NS records).
    *   **IP Triage:** For IPs, use `bgpview` (or `whois` via RIPE/APNIC) to get ASN, CIDR, owner, and historical allocation data. Use `hackertarget_reverse` and `rapiddns` to find co-hosted domains or reverse DNS records.
    *   **Threat Intelligence:** Query `virustotal`, `otx`, `abuseipdb_check`, and `urlscan` for known malicious indicators, IOCs, or related findings.
    *   **Passive Port Indexing:** Use `shodan_ip` for indexed ports and banners (note: this data is historical and may not reflect current liveness).

2.  **Active Probing (Lightweight & Non-Intrusive):**
    *   **HTTP/HTTPS Services:** Use `httpx` to probe common web ports (80, 443, 8080, 8443). This is crucial for obtaining TLS certificate details and server banners. Prefer `curl -I` for headers or `browser_fetch` if JavaScript or complex redirects are involved.
    *   **Port Discovery:** If necessary, use `naabu` (e.g., `standard` profile or specific common ports) to discover open ports beyond HTTP/S. Follow up with `service_fingerprint` for banners/versions.

3.  **TLS Certificate Analysis (Critical Step for Attribution):**
    *   **Extract Details:** From `httpx` output, extract:
        *   `Subject CN` (Common Name)
        *   `Subject AN` (Subject Alternative Names - wildcard or specific subdomains)
        *   `Issuer CN` / `Issuer DN` (Certificate Authority)
        *   `Serial Number`
        *   `Not Before` / `Not After` (Validity period)
        *   `Wildcard Certificate` status
    *   **Interpretation:**
        *   **CN/AN:** Look for specific product names, internal hostnames (e.g., `*.vendor-product.com`, `log01.us.ext.opera.com`), or internal service names.
        *   **Issuer:** Identify trusted CAs (DigiCert, Let's Encrypt) or potentially internal/self-signed certificates. Self-signed certs, especially if identical across different IPs/ASNs, are strong indicators of a managed infrastructure.
        *   **Validity/Serial:** Can sometimes help correlate certificates if they are part of a managed rollout.
        *   **Wildcard Status:** Indicates coverage for multiple subdomains.

4.  **Cross-referencing and Correlation:**
    *   **Correlate IPs/Domains:** Group hosts that share:
        *   Identical or similar TLS certificate details (CN, Issuer, Serial).
        *   Identical server banners (e.g., `Byte-nginx` with specific responses).
        *   Identical hosting infrastructure (same ASN, CIDR block, or inferred provider from TLS).
        *   Common tracking IDs (e.g., Yandex.Metrika counter IDs).
    *   **Verify ASN/Registry Data:** Cross-check `bgpview`/`whois` data with TLS findings. Discrepancies (e.g., ASN points to one entity, TLS points to another) require careful investigation and explicit notes about the conflict.
    *   **Traffic Analysis (if available):** If log data with traffic volumes (incoming/outgoing bytes) is available, analyze it for dominant patterns (e.g., upload-heavy traffic might indicate data exfiltration or service hosting).

5.  **Categorization and Verdict:**
    *   **Assign Categories:** Based on the collected evidence, assign categories (e.g., Known Vendor Software, Legitimate Service, CDN, Internal Service, Ambiguous Infrastructure, Potentially Malicious).
    *   **Formulate Verdicts:** Classify findings per the taxonomy in `service-attribution-and-triage.md` §4 (CONFIRMED, UNVERIFIED/EXPOSURE, HARDENING DEFECT, NOT TESTABLE).
    *   **Document Ambiguities:** Explicitly state any conflicts, ambiguities, or missing data that prevent a definitive conclusion.

## Handling Specific Scenarios

*   **Self-Signed Certificates:** Identical self-signed certificates across different IPs/ASNs often indicate a single, internally managed infrastructure, despite jurisdictional or ASN differences. This is a strong clue for cluster attribution.
*   **Generic Cloud/CDN IPs:** When IPs resolve to large cloud providers (AWS, Alibaba, Azure) or CDNs (Cloudflare), TLS certificate details become paramount for identifying the actual service or content provider running on that infrastructure.
*   **Misleading ASN Data:** The `bgpview`/`whois` data can sometimes be outdated or point to a network provider rather than the end-user entity. TLS data often provides a more direct link to the service owner.
*   **Traffic Patterns:** High outgoing traffic from an IP associated with a generic ASN might suggest a hosting or data-serving function, while high incoming might indicate a command-and-control or data-collection point, but these are hypotheses requiring confirmation.

## Deliverable Format

Maintain the user's preference for detailed, structured reports that separate findings by level (info-disclosure, reachability, credential-access, host-compromise), state verdicts clearly (CONFIRMED, POTENTIAL, NOT TESTABLE), provide raw evidence quotes, and clearly label compromises (`HISTORICAL`, `UNVERIFIED`).

## Threat Intel Enrichment, Cluster Linking & Output Guards

### Native threat-intelligence tools

Use the native MCP tools directly (no host-terminal scripts for standard TI lookups):

- **`virustotal(target="<ip|domain|hash>", full=False)`** — v3 detections, ASN/owner, and categories (respect ~15s free-tier rate limit; check `api_limits()` first).
- **`abuse_ch(target="<ip|domain|url|hash>", service="auto")`** — queries **ThreatFox** (C2 IoCs), **URLhaus** (malicious URLs), and **MalwareBazaar** (file hashes) directly via authenticated API. Inspect `status` (`"success"` vs `"partial"`) and `sources_queried`.
- **`abuseipdb_check(target="<ip>")`** — abuse confidence score and report count.
- **`otx(target="<ip|domain>", section="auto")`** — AlienVault OTX threat pulses and `top_tags`.
- **`urlscan(query_or_url="...", action="search"|"submit")`** — historical scans (`search`) or sandbox detonation (`submit` — only with explicit authorization for sensitive targets).
- **`crtsh(domain="<domain>")` & `shodan_ctl(domain="<domain>")`** — Certificate Transparency subdomain discovery (`crtsh` queries `crt.sh`; `shodan_ctl` queries Shodan CTL).
- **`dns(target="<ip>", record_type="PTR")`** — native reverse DNS lookup.

### Cluster linking signals

Strong attribution relies on the convergence of ≥2 independent infrastructure markers:

- **TLS / JARM convergence:** identical `jarm(host=..., port=443)` hash or custom TLS certificate (`Subject`/`Issuer`/`Serial`) across multiple IPs/ASNs.
- **Analytics & template anchors:** identical tracking IDs (`html_artifacts`: Yandex.Metrika `ym(...)`, GA4, GTM) or `favicon_hash` across distinct domains.
- **Hosting & registration cohort:** shared origin `ASN`, identical NS pairs, synchronized registration dates.

### Interpreting quiescent / clean IPs

- When an IP shows `0` detections in `virustotal` / `abuseipdb_check` / `abuse_ch`, no `PTR`, and all probed ports `filtered` on the no-WARP profile, classify it as a **quiescent / filtered endpoint** (`no active malicious surface observed`).
- Absence in passive feeds means **unreported**, not **proven benign**.

### Egress verification & privacy rules

- **`network(action="ip")`** returns the `scanner` container's live public egress IP (`egress-echo`).
- Cross-check two channels when verifying egress or WARP status: (1) `gateway_status()` + `network(action="ip")`; (2) `browser_fetch(url="https://1.1.1.1/cdn-cgi/trace")` (`ip=`, `warp=on|off`, `colo=`).
- **Self-injected LB hops in `X-Forwarded-For`:** echo services (e.g., `ifconfig.me`) may prepend their own load-balancer IP. Treat only the actual egress IP (`warp=on` Cloudflare edge or active exit VPS) as the scanner's source address.
- **Bounded output:** keep chat answers concise (Verdict → Evidence path → Next single step); write full tables/IoCs into the structured deliverable file.

## Historical Intelligence — the Time Dimension

### Rule

Shodan, Censys, old banners, CVE databases, resolver/feed caches are **point-in-time records**, not current-state measurements. A record for a port, version, or CVE that was seen historically is not a claim about the present. Treat passive data as the hypothesis-generation layer only.

### Decision procedure

1. Classify the record: `HISTORICAL` (passive, not re-probed) vs `ACTIVE` (live probe today).
2. Never write a current-state port/CVE/verdict from a passive record alone. Requirement: an active probe (`naabu`, `nmap services`, `service_fingerprint`, `httpx`, `curl -I`, `network check`) or ≥2 independent sources in the current epoch.
3. If a historically open port is silent today, run active probes now. The finding is a **regression** (e.g. «IPMI 623 не отвечает с <date>»), not «closed»/«secure»/«no exposure». Flag for scheduled re-check.
4. `no-response` from active probes = **NOT TESTABLE** until two independent active probes agree on silence; never claim «closed» on one silent probe.
5. Label every finding with one of: `HISTORICAL`, `UNVERIFIED`, `CONFIRMED`, `NOT TESTABLE`.

### Worked archetypes

- **IPMI/623 on a mail host (`192.0.2.50`, `mail.example.org`):** passive InternetDB historically reported the port (IPMI/ASF OOB, BMC). Current epoch: `nmap services` TCP filtered (incl. 623), `naabu` UDP/623 no-response. Verdict: `HISTORICAL` → regression flag; active probes say closed now. Not a finding about the asset, but a regression to monitor (BMC exposure history).
- **Shared hosting node (`192.0.2.77`, generic hosting provider):** ~88 co-hosted domains. All TCP ports (21,22,80,443,4443,9090,9191,32222) proved to be the provider's surface — the audited vhost answers with a provider placeholder (503 «сайт отключен»), mismatched provider-wildcard certificate, 400 «No required SSL certificate was sent». Verdict: those ports are **provider infrastructure**, not the audited client's services. Attribution to the audited target is possible only via per-vhost proof (SNI/cert/`Host`/cookie).

### When to load

Load when interpreting any port/CVE/verdict that came from Shodan/Censys/banner history/feed caches rather than a live probe of the current epoch — the IPMI and shared-hosting archetypes above are the canonical cases.
