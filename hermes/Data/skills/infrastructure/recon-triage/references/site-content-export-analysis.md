---
version: "1.0.0"
author: "Hermes Agent"
license: "MIT"
metadata:
  hermes:
    tags: [osint, recon, attribution, ioc, detector-log]
    related_skills: [recon-triage, network-surface-recon]
---

# Site Content Export Analysis (Detector-Log → IoC)

## When to Use

- Use when a target's web stack emits a file like `export.csv`: `Group;file;class;priority;sid;message;src_ip;src_port;dst_ip;dst_port`.
- Use AFTER DNS/WHOIS/ASN (the export only shows what already happened — it is evidence, not discovery).
- Use for the attribution half of the workflow; combine with `web-artifacts-fingerprinting.md` (HTML/counter cross-check) before closing attribution.



Topical reference for converting a site-content/export of a network-monitoring (Suricata/SIEM-style)
DNS/HTTP detection log into usable IoC and campaign attribution. Load when a target's web stack
emits a structured CSV export of detections and you must turn it into fingerprints for the
attribution pipeline.

> Companion to `web-artifacts-fingerprinting.md` (\u00a71 counters, \u00a75 hybrid CMS). The detector log is
> a higher-fidelity evidence source than raw HTML for **infrastructure-level** attribution (which IPs
> are active, what categories of traffic are present). Use it to cross-check the HTML-based org
> chain, never as a sole CMS verdict.

## 1. Format recognition
- Columns (semicolon-separated): `Group;file;class;priority;sid;message;src_ip;src_port;dst_ip;dst_port`
- Encoding: often **windows-1251** (Russian deployments) or UTF-8 with **CRLF**.
  Decode as windows-1251; normalize `\r\n`\u2192`\n`; treat decode failures as bytes.
- `message` = free-text detector alert; `sid` = rule ID; `class`/`priority` = metadata.

## 2. Parsing rules
1. Skip header and blank lines.
2. Split each line by `;` (unescape `\;` inside quoted fields first).
3. Group by `src_ip`; count events per `class` and per `(src_ip, sid, message)`.

## 3. Category taxonomy (attribution weight)
| Class | Meaning | Weight |
|---|---|---|
| `A Network Trojan was detected` | DNS C2/command activity, APT-named | \u26d1 HIGH |
| `Облачные файловые сервисы` / cloud-storage | Cloud storage DNS lookups | \u25aa MEDIUM |
| `Социальные сети` / social-network | Social-domain lookups; noise | \u25aa MEDIUM |
| docs/mail/proxy/etc. | — | \u25cf LOW |

Higher C2/Trojan share = more live adversary surface on that src_ip.

## 4. Correlation with infrastructure
For each distinct `src_ip`:
1. `bgpview <ip>` \u2192 ASN/country/CIDR;
2. `rapiddns(args=[ip])` \u2192 co-hosted domains (passive PTR/owner);
3. `hackertarget_reverse(args=[ip])` \u2192 neighbours (backup only; free tier caps 50/day);
4. If src_ip sits in the campaign's ASN/CIDR \u2192 same infrastructure segment;
5. Cross-check Shodan (ports) + VT (reputation).

## 5. IoC extraction
From `message` and `sid` (defanged before use):
- **DNS domains**: `timeget[.]online`, `ticketsbrand[.]com`, regex `[a-z0-9.-]+\.[a-z]{2,5}` \u2192 `domain[.]tld`.
  Capture APT/agency naming in messages too (campaign fingerprint).
- **AV/AV tags**: `Kaspersky: malware` \u2192 **CONFIRMED** IoC.
- **Counters/pixels**: Yandex counter (`ym(<id>, 'init', ...)`), GA/GTM \u2192 operator anchor
  (see `web-artifacts-fingerprinting.md` \u00a71).
- **Hosts/imphosts**: `src_ip \u2192 domain` mappings \u2192 attack flow.

## 6. Verdict classification
| Level | Criteria |
|---|---|
| **CONFIRMED** | AV/AV tag (Kaspersky:malware) or unique JARM/TLS C2 fingerprint + verified C2 comms. |
| **SUSPICIOUS** | APT/agency naming in message, C2-DNS pattern, no AV tag. |
| **UNVERIFIED** | Single observation; aggregator-only result. Re-query direct before finalizing. |
| **NOT TESTABLE** | Tool error 3+\* same target; do not soften, do not guess. |

## 7. Pitfalls
- **`enrich_ip` facade trap**: enrich_ip may return CLEAN/0 while direct `virustotal(args=[<ip>])`
  shows 1-2 vendor detections. Always run direct VT + `rapiddns(args=[<ip>])` before classifying SECURE.
- **Shared hosting noise**: 100+ co-hosted sites (Beget/Selectel) = shared IP; don't attribute
  a specific campaign to it based on one co-hosted domain.
- **Cryptic antivirus/blocked**: DNS-only traffic to a C2 name on a shared IP \u2260 unique C2.
- **Encoding**: wrong decode (UTF-8 vs windows-1251) scrambles messages; keep bytes and decode at the end.
- **Deduplication**: scanners repeat the same `sid` many times per second. Count unique
  `(src_ip, sid, message)` tuples, not raw rows.
