---
name: security-reporting
description: Standardized security deliverables, EASM/pentest audit reports, DFIR incident reports, malware/C2 cards, MITRE ATT&CK tables, per-node inventories, and takedown packs.
version: 1.0.2
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [reporting, pentest, easm, dfir, cti, mitre-attack, malware-card, takedown]
---

# Security Reporting & Deliverables Standard

## 1. Purpose
Use this skill whenever compiling final deliverables, formal reports, malware/C2 profile cards, per-node infrastructure inventories, abuse/takedown packages, or security-audit invariant baselines from findings gathered via `network-surface-recon`, `recon-triage`, or `security-audit`.

## 2. Template Routing Matrix

Маршрутизация между скиллами (кто собирает факты, кому передаётся эскалация) и единые шкалы уровней/статусов: `../ORCHESTRATION-MAP.md` (§2 матрица, §3 Handoffs, §5 шкалы).

| Task / Trigger | Deliverable Template | Required Sections & Attachments |
|---|---|---|
| External audit / EASM / perimeter pentest (`audit target`) | `references/report-template-audit.md` | Executive Summary, Per-Node/Per-Port Coverage Table, Findings by Orthogonal Level (`CVSS` + `EPSS` + `KEV`), Mail/HTTP Hardening, Remediation Plan, Defanged IoCs |
| Multi-node IP pool / segment study (`отчёт по IP / пулу`) | `references/per-node-audit-report.md` | Target Identification, Passive Infra, Reputation, Active Verification (own services), Verdicts by Level, `NOT TESTABLE` Gaps, Recommendations, Defanged IoCs |
| Incident / C2 / phishing investigation (`investigate ioc`) | `references/report-template-incident.md` | IoC Card, Pivoting & Infra Graph, Active/TLS Fingerprint, Attribution & MITRE ATT&CK Table, Containment & SIEM/EDR Hunting, Optional RU/EN Takedown Pack |
| Malware / C2 family dossier (`карточка ВПО / C2`) | `references/card-malware-c2.md` | Family & Aliases, Delivery & Execution Chain, Network/TLS/JARM Signatures, MITRE ATT&CK Matrix, Defanged IoC Roster, Detection & Mitigation |
| Takedown / Abuse escalation (`пакет жалоб`) | `../recon-triage/references/rosreester-egrn-abuse-package.md` *(reference format)* | Bilingual (`RU` + `EN`) notices tailored per recipient role: Hosting ASN, Domain Registrar, CDN/WAF, Analytics Provider, CERT |
| Internal deployment security audit (`итоговый отчёт + чек-лист`) | `../network-surface-recon/references/security-audit-methodology.md` | Unified Invariant Report (`audit-report-<name>.md`) + Exported Checklist (`ib-checklist-<name>.md`) |

## 3. Universal Deliverable Invariants (Mandatory)

1. **Four Orthogonal Risk Levels (Never Collapse):**
   - `information-disclosure` (`L1`) ≠ `network-reachability` (`L2`) ≠ `credential-access` (`L3`) ≠ `host-compromise` (`L4`).
   - State explicitly which level each finding reaches; if a level has no findings, record `"No findings observed"` rather than omitting it.
2. **Eight Standardized Evidence Labels (Aligned with `../ORCHESTRATION-MAP.md` §5):**
   - **`CONFIRMED`** — backed by raw active probe output (banner, HTTP header, DNS record) or ≥2 independent authoritative sources.
   - **`SUSPICIOUS`** — multiple converging threat-intel or behavioral signals without payload/sample capture.
   - **`POTENTIAL`** — vendor advisory + corroborating signal pending direct exploitability verification.
   - **`ASSUMED`** — mapped from software version without verifying target config/modules or OS distro backports (`USN`/`DSA`).
   - **`HISTORICAL`** — passive cache record (`shodan_ip`, `censys_view`, historical DNS, or `"cached": true`) not re-verified live.
   - **`UNVERIFIED`** — single-source or incomplete signal requiring follow-up.
   - **`PARTIAL`** — incomplete coverage due to worker timeout (`status: "partial"`), paywall, or truncated output; state the uncovered scope explicitly.
   - **`NOT TESTABLE`** — closed/filtered environment, UDP silence, missing capture layer, or ≥3 identical tool errors on one target.
3. **Mandatory Port Coverage Declaration (For Active Scans):**
   - Every active port audit table MUST classify each scanned port as: `open — banner captured` (with raw quote) | `open — no banner` | `filtered` | `closed` | `not-tested`.
   - Record the scanner egress chain used during active probing (e.g., `WARP-profile → no-WARP-profile → WARP-profile`; profile names are operator-owned and resolved at runtime via `gateway_profiles()` — record the actual names from the session, never hardcoded templates).
4. **Strict IoC Defanging & Operator Isolation:**
   - Defang every target IP, domain, URL, and email (`198.51.100[.]24`, `hxxps://evil[.]example`, `admin[at]evil[.]example`).
   - Never include Hermes host IPs, gateway exit IPs, or internal container names as target findings.
5. **Chat vs. File Output Discipline:**
   - In chat: present **Verdict first → Evidence chain (`tool → raw fact → conclusion`) → Single next step** (or saved deliverable path). Never dump raw tool transcripts.
