---
name: per-node-audit-report
description: Per-node consolidated report deliverable for passive-first infrastructure audits
version: 1.0.0
author: Hermes Agent
license: MIT
tags: [recon, audit, report]
---

# Per-node audit report template

Use for the consolidated deliverable of a per-node study (passive first, active last). Sections:

## 1. Target identification
- Node IP · resolved hostname(s) · ASN / AS-name / provider / CIDR / city
- Role (web, mail, DNS, VPN, Jitsi, SIP, management) · allocation (pool/block)

## 2. Passive infrastructure
- RDAP / whois summary (owner, admin, abuse contact)
- Passive DNS: co-resident domains, DNS roles (A/MX/CNAME)
- TLS cert: issuer, validity, evidence (subject CN)
- Mail/DNS security: SPF, DMARC, MX

## 3. Reputation & threat intel
- VT (malicious/suspicious/undetected counts, history)
- AbuseIPDB score · Robtex pDNS · OTX pulses (if any)
- Verdict: CLEAN / SUSPICIOUS / MALICIOUS / NOT TESTABLE (per level)

## 4. Active verification (own official services only)
- Ports open (naabu) · service banners (service_fingerprint)
- HTTP/S: title, webserver, status, headers; TLS 1.3?; cert validity
- Media services (Jitsi, TeleMost, SIP/UDP) with exact ports
- Verdict per service: CONFIRMED / POTENTIAL / NOT TESTABLE

## 5. Verdicts by evidence level
- info-disclosure · reachability · credential-access · host-compromise
- Each: confirmed evidence (quote) / blocked / potential / not-testable (reason)

## 6. NOT TESTABLE handling
- What was tried, why it failed, what it does NOT prove; no softening.

## 7. Recommendations
- Prioritized (low/medium/high) with concrete actions.

## 8. Defanged IOCs
- List of defanged addresses/domains/URLs used in the report.
