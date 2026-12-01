# Hosting-Migration Chains & VirusTotal Attribution Patterns

Patterns for analyzing suspicious/phishing infrastructure via `scanner` MCP (`v1.30.0`).

## 1. PTR vs. Live A-Record Trap
- A reverse-DNS `PTR` pointing to `<domain>` does **not** prove the IP currently hosts that domain; hosting pools frequently retain stale `PTR` records from previous tenants.
- Always verify both directions via `scanner` MCP:
  - `dns(target="<domain>", record_type="A")` and `dns(target="mail.<domain>", record_type="A")`
  - `dns(target="<ip>", record_type="PTR")` (natively supported in `scanner 1.30.0`)
- If the live A-record points elsewhere, classify the `PTR` IP as `HISTORICAL` / secondary and pivot active checks to the live A-record.

## 2. Infrastructure Ownership & Migration Mapping
- Correlate `bgpview(target="<ip>")`, `rdap(target="<ip>")`, and `virustotal(target="<ip>", full=True)` across current and historical IPs:
  - **Intra-AS rotation:** Old flagged IP and new clean IP under the same `ASN` / `as_owner` indicates the operator migrated inside the same provider to evade blocklists.
  - **Cross-AS / cross-country hops:** Moving across jurisdictions/ASNs indicates active takedown evasion.
- **WHOIS vs. ASN Mismatch:** When `rdap`/`whois` registrant details conflict with the routing `ASN` / `as_owner` on a recently allocated `/24` subnet, record both sides explicitly as an anti-attribution signal.

## 3. VirusTotal Interpretation Rules
- **Always check both domain and IP:** A newly registered domain often shows `0` detections while its hosting IP already carries multiple malicious detections.
- Filter `last_analysis_results` to substantive verdicts (exclude `clean` and `unrated`).
- Treat `self-signed` certificates combined with a fresh `0`-detection IP in a high-abuse ASN as `SUSPICIOUS` / `UNVERIFIED`, never `CLEAN`.
- Use `virustotal(target="<ip_or_domain>", full=True)` directly through `scanner` MCP (respecting the ~15s free-tier rate limit; check `api_limits(args=[])` first).

## 4. Anonymous FTP on Flagged Infrastructure
- `ftp-anon` (`FTP code 230`) confirmed via `nmap(profile="ftp", target="<ip>", ports="21")` (inside the no-WARP egress window — profile resolved at runtime via `gateway_profiles()`) on a VT-flagged IP indicates a **payload-staging / drop server**.

## 5. Operator Email & Breach Pivoting (`email_harvest` → `email_breach_check`)
- Extract exposed contact or support addresses from phishing/clone pages via `email_harvest(url="https://<domain>")`.
- For non-generic addresses (reused across clones or matching registrant patterns), verify historical leak exposure via `email_breach_check(email="<address>")` (backend `XposedOrNot`; space calls ≥60s to avoid rate limiting).
- Only a non-empty `breaches` array counts as `CONFIRMED` leak exposure (`breached: true` with `breaches: []` is an aggregator artifact). Defang all addresses in reports (`user[at]domain[.]example`).
