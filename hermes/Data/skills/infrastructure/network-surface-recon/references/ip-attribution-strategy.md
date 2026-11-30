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

2.  **Active Probing (Lightweight & Non-Intrusive):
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
        *   **CN/AN:** Look for specific product names, internal hostnames (e.g., `*.wps365.com`, `log01.us.ext.opera.com`), or internal service names.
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
    *   **Formulate Verdicts:** Classify findings based on the `recon-triage-protocol.md` (CONFIRMED, POTENTIAL, UNVERIFIED, NOT TESTABLE).
    *   **Document Ambiguities:** Explicitly state any conflicts, ambiguities, or missing data that prevent a definitive conclusion.

## Handling Specific Scenarios

*   **Self-Signed Certificates:** Identical self-signed certificates across different IPs/ASNs often indicate a single, internally managed infrastructure, despite jurisdictional or ASN differences. This is a strong clue for cluster attribution.
*   **Generic Cloud/CDN IPs:** When IPs resolve to large cloud providers (AWS, Alibaba, Azure) or CDNs (Cloudflare), TLS certificate details become paramount for identifying the actual service or content provider running on that infrastructure.
*   **Misleading ASN Data:** The `bgpview`/`whois` data can sometimes be outdated or point to a network provider rather than the end-user entity. TLS data often provides a more direct link to the service owner.
*   **Traffic Patterns:** High outgoing traffic from an IP associated with a generic ASN might suggest a hosting or data-serving function, while high incoming might indicate a command-and-control or data-collection point, but these are hypotheses requiring confirmation.

## Deliverable Format

Maintain the user's preference for detailed, structured reports that separate findings by level (info-disclosure, reachability, credential-access, host-compromise), state verdicts clearly (CONFIRMED, POTENTIAL, NOT TESTABLE), provide raw evidence quotes, and clearly label compromises (`HISTORICAL`, `UNVERIFIED`).
