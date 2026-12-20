---
name: recon-triage
description: Incident response (DFIR), cyber threat intelligence (CTI), IoC investigation, malware/C2 profiling, MITRE ATT&CK mapping, and offline log/PCAP forensics via Scanner MCP & local host tools.
version: 2.2.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [dfir, cti, ioc, mitre-attack, malware, c2, pcap, forensics, scanner-mcp]
---

# Incident Response, Threat Intelligence & IoC Triage (DFIR / CTI)

## 1. Scope & Standards Alignment
Use this skill for:
- Investigating suspicious indicators of compromise (`investigate ioc <ip|domain|url|hash>`);
- Reputation, compromise, and breach triage (`INTEL` / `QUICK`);
- Clustering adversary infrastructure (C2 servers, phishing farms, redirect hubs) and profiling malware/C2 families;
- Mapping observed adversary behaviors to **MITRE ATT&CK** (Enterprise + PRE);
- Offline forensic analysis of SIEM/IDS detector logs (Suricata CSV) and operator-supplied network traffic dumps (Wireshark/tcpdump/PCAP);
- Tracking product CVE exploitation waves (`CVE wave` intelligence).

*(For external attack surface inventory, port/service enumeration, web/TLS hardening, and authorized perimeter pentesting, route to `network-surface-recon`. For all final report templates, malware cards, and takedown formatting, load `security-reporting`.)*
**Orchestration map:** `../ORCHESTRATION-MAP.md` — маршрутизация запросов, межкилловые переходы (Handoffs) и единые шкалы уровней/статусов.

Methodology aligns with:
- **NIST SP 800-61r3:** Detection & Analysis → Containment, Eradication & Recovery → Post-Incident Activity.
- **Diamond Model of Intrusion Analysis:** Correlating *Adversary — Infrastructure — Capability — Victim* across independent telemetry legs.
- **MITRE ATT&CK Framework:** Evidence-backed mapping of Tactics (`TAxxxx`) and Techniques (`Txxxx.xxx`), avoiding attribution by single commodity tools (`references/mitre-attack-mapping.md`, `references/apt-infrastructure-and-ttps.md`).

## 2. Hard Operational & OPSEC Invariants

1. **Passive-First & Zero-Tipping-Off Posture:**
   - Query zero-touch Threat Intel (`virustotal`, `abuseipdb_check`, `abuse_ch`, `otx`, `shodan_ip`, `bgpview`, `rdap`, `whois`, `crtsh`, `shodan_ctl`, `rapiddns`, `robtex_ip`, `urlscan(action="search")`) **before** sending any packet to suspicious infrastructure.
   - **Never** run directory/parameter brute-forcing (`gobuster`, `ffuf`, `katana`) or aggressive `nmap` profiles against live C2/phishing hosts (triggers adversary alert and infrastructure rotation).
   - Gentle active fingerprinting (`httpx`, `curl`, `jarm`, `favicon_hash`, `html_artifacts`, `browser_fetch`) is permitted only after passive exhaustion; if `naabu`/`service_fingerprint` is strictly required on a single suspect IP, execute inside the no-WARP egress window (`../network-surface-recon/SKILL.md` §2.3, `references/scan-profile-selection.md`).
2. **Strict VPS Isolation & Single-Threaded Scanner:**
   - All network contacts with external IoCs MUST run through `scanner` MCP (`http://scanner:8081/mcp`), never from the Hermes host shell.
   - Serialize all `scanner` MCP calls strictly one at a time. Never include operator VPS/gateway IPs in findings.
3. **Aggregator Facade Rule (`enrich_ip` / `enrich_domain`):**
   - `enrich_ip` and `enrich_domain` are **first-epoch triage facades only**. Always inspect `sources_status` and `history.status`.
   - A `CLEAN` / `0` score from `enrich_ip` is **never** a final verdict on a suspicious ASN or investigated block — re-verify with direct `virustotal(target="<ip>")` + `rapiddns(target="<ip>")`.
   - `bulk_ip(ips=[...])` (up to 50 IPs) always returns `"vt_checked": false`; escalate suspicious hits to individual `virustotal` calls.
4. **Quota & Rate-Limit Hygiene:**
   - Check `api_limits(args=[])` before calling paid/quota-limited endpoints (`censys_view`, `censys_search`, `virustotal`, `urlscan`).
   - Respect `virustotal` (~15s spacing on free tier) and `email_breach_check` (~60s spacing to avoid XposedOrNot throttling; `breached: true` with `breaches: []` is an aggregator artifact, not a confirmed leak).
5. **IoC Defanging & Evidence Discipline:**
   - Render **every** malicious/suspicious IP, domain, URL, and email defanged in drafts and reports: `198.51.100[.]24`, `hxxps://evil[.]example/gate`, `admin[at]evil[.]example` (`references/ioc-validation-and-defanging.md`).
   - Convert Cyrillic/IDN domains to punycode (`xn--...`) before tool calls; verify `NXDOMAIN` via ≥2 independent resolvers before marking `VERIFIED NXDOMAIN`.
   - **Output format in chat:** Verdict first → Evidence chain (`tool → raw fact → conclusion`) → Exactly one next command. Separate facts from interpretation on distinct lines.

## 3. Mode & Scenario Routing

| Trigger / Command | Mode / Workflow | Primary Tools & References |
|---|---|---|
| `investigate ioc <ip\|domain\|url\|hash>` | **Profile 2: DFIR / IoC Investigation** | `get_runbook(name="ip-triage")`, Scenario A (`references/profile-2-dfir-ioc.md`, `references/c2-fingerprints-and-jarm.md`, `../security-reporting/references/report-template-incident.md`) |
| «быстро», «экспресс», «глянь», «check» | **QUICK (Zero-Touch Triage)** | `bgpview`, `shodan_ip`, `virustotal`, `abuse_ch`, `dns`/`doh_dns` (~5–15s, 0 packets to target) |
| «репутация», «токсичность», «утечки» | **INTEL (Reputation & Breaches)** | `virustotal`, `abuseipdb_check`, `abuse_ch`, `otx`, `robtex_ip`, `email_harvest` + `email_breach_check` |
| «карточка ВПО», «профиль C2», «MITRE» | **Malware / C2 Card & ATT&CK** | Scenario B (`references/c2-fingerprints-and-jarm.md`, `references/apt-infrastructure-and-ttps.md`, `references/mitre-attack-mapping.md`, `../security-reporting/references/card-malware-c2.md`) |
| «волна CVE», «как эксплуатируют <product>» | **CVE Wave Intelligence** | Scenario C (`cve_enrich`, `shodan_cve`, `enrich_cve`, vendor advisories, BDU FSTEC, `../network-surface-recon/references/vulnerability-intelligence.md`) |
| CSV/лог детектора (`Group;file;class;sid...`) | **Detector Log Analysis** | Scenario D (`references/site-content-export-analysis.md`) |
| Дамп трафика (`Wireshark` / `tcpdump` / `.pcap` / `.zip`) | **Offline Traffic / PCAP Forensics** | Scenario E (`references/traffic-dump-analysis.md`) |
| «изучи пул IP», «отчёт по узлам» | **Per-Node Consolidated Audit** | Scenario F (`../security-reporting/references/per-node-audit-report.md`) |
| «проверь RSS/ленту», «рабочий фид» | **Media Feed Verification** | Scenario G (`references/media-source-monitoring.md`) |

## 4. Core Investigation Workflows

### Scenario A — Profile 2: `investigate ioc <ip|domain|url|hash>`
1. **Runbook, Scope & Non-Target Guard:** Load `get_runbook(name="ip-triage")` and check `api_limits(args=[])`. Exclude RFC1918, loopback, link-local, and shared CDN/Anycast edge nodes from sole attribution (`references/ioc-validation-and-defanging.md`).
2. **Passive Reputation & Feeds:**
   - IP: `enrich_ip(ip="<ip>")` (inspect `sources_status`) → direct `virustotal(target="<ip>", full=True)` + `abuseipdb_check(target="<ip>")` + `abuse_ch(target="<ip>")` + `otx(target="<ip>")`.
   - Domain/URL/Hash: `virustotal(target="<ioc>", full=True)`, `abuse_ch(target="<ioc>")`, `otx(target="<ioc>")`, `urlscan(query_or_url="page.domain:<domain>", action="search")`.
3. **Infrastructure & Cluster Pivoting:**
   - `bgpview(target="<ip>")`, `rdap(target="<ioc>")`, `whois(target="<domain>")` (for `.ru`/`.рф`/`.su`).
   - `rapiddns(target="<ip>")` (primary co-hosted lookup) + `hackertarget_reverse(target="<ip>")` (backup, 50/day limit) + `robtex_ip(target="<ip>")` + `crtsh(domain="<domain>")`.
   - **Two-Level & Hub-and-Spoke Attribution:** Separate redirect hubs (e.g., Caddy 308 farms) from destination Origin IPs, and separate web funnels from mail/backend nodes (`references/phishing-migration-vt.md`).
4. **Gentle Active Fingerprinting (Only if needed & safe):**
   - `curl(url="<url>", head_only=True)`, `httpx(target="<host>", ports="80,443,8080,8443")`, `jarm(host="<host>", port=443)`, `favicon_hash(target="<url>")`, `html_artifacts(url="<url>")`, `browser_fetch(url="<url>")` (extract analytics IDs `ym(...)`, `GA4`, `GTM`, Telegram webhooks, payment merchants via `../network-surface-recon/references/web-artifacts-fingerprinting.md`).
   - If behind behavioral Anti-Bot challenge, do **not** bypass; escalate via Human-in-the-Loop if visual capture is essential (`../network-surface-recon/references/origin-ip-pivoting-and-antibot.md`).
5. **Verdict & Deliverable:** Classify using the 8 standardized evidence labels (`CONFIRMED` / `SUSPICIOUS` / `POTENTIAL` / `ASSUMED` / `HISTORICAL` / `UNVERIFIED` / `PARTIAL` / `NOT TESTABLE`), map to MITRE ATT&CK, and generate the incident report (`../security-reporting/references/report-template-incident.md`) + RU/EN Takedown Pack if `CONFIRMED`.

### Scenario B — Malware / C2 Profiling & MITRE ATT&CK Card
When asked to compile a malware/C2 profile card or map an incident to MITRE ATT&CK:
1. Correlate binary/hash telemetry (`virustotal`, `abuse_ch` MalwareBazaar/ThreatFox, `otx` `top_tags`) with network C2 signatures (`jarm`, TLS `Subject`/`Issuer`/`Serial`, HTTP 404/header anomalies, default ports in `references/c2-fingerprints-and-jarm.md`).
2. Apply **Attribution Guardrails** (`references/apt-infrastructure-and-ttps.md` §6):
   - Never attribute to a nation-state APT solely from commodity tools (Cobalt Strike, Sliver, Chisel, Let's Encrypt, commercial RMM).
   - Assign confidence (`LOW` / `MEDIUM` / `HIGH`) or label `"Unattributed Campaign / TTP Match Only"`.
3. Build a structured **MITRE ATT&CK Table** (`Tactic ID & Name | Technique ID & Name | Observed Artifact / Raw Evidence | Confidence`) and format the dossier via `../security-reporting/references/card-malware-c2.md`.

### Scenario C — Vulnerability & CVE Wave Intelligence
1. Pin exact target software branch/build from raw artifacts (`server` header, `/about/version`, `X-Powered-By`, internal `dpkg -l`). Treat `shodan_ip` versions as `HISTORICAL` and hidden banners as `UNVERIFIED`.
2. Enrich CVEs via `enrich_cve(cve_ids=[...])` / `shodan_cve(cve_id=...)` / `cve_enrich(cve_id=...)` + vendor PSA/DSA + BDU FSTEC (`../network-surface-recon/references/vulnerability-intelligence.md`). Для быстрого сопоставления «сервис+версия / CVE → публичные эксплойты» используйте `exploit_search(query=..., cve=..., platform=..., exploit_type="remote|webapps|local|dos", limit=...)` (Batch 13A: офлайн-индекс Exploit-DB, `NO_SLOT`, без сети) — результат приоритизирует проверку, но не доказывает эксплуатируемость.
3. **Construct Applicability Gate:** Check whether the vulnerable module/directive (`dav_module`, nested `rewrite`, TLS upstream `proxy_pass`, `proxy_v2`/`grpc`) is actually enabled in the target configuration. Absent construct = CVE not applicable (`ASSUMED` if config uninspected).
4. Require **≥2 independent sources** before claiming active in-the-wild exploitation (`CISA KEV` alone proves patch/advisory status, not active exploitation of the target).

### Scenario D — Detector Log Analysis (Suricata / SIEM CSV Export)
Full protocol: `references/site-content-export-analysis.md`.
1. Decode as `windows-1251` (common in RU deployments; fall back to raw bytes on decode errors) and normalize line endings.
2. Parse `;`-delimited records, group by `src_ip`, count events per `class`, and deduplicate by `(src_ip, sid, message)`.
3. Enrich source/destination IPs via `bulk_ip` / `bgpview` and `rapiddns` (`>100` co-hosted domains = shared hosting noise, not direct campaign membership).
4. Extract defanged domains/URLs, cross-check with HTML artifacts (`../network-surface-recon/references/web-artifacts-fingerprinting.md`), and classify IoCs.

### Scenario E — Offline Traffic / PCAP Dump Forensics (Operator-Supplied Files)
Full protocol: `references/traffic-dump-analysis.md`. *(Hermes Agent does not capture traffic live; it analyzes PCAP/text dumps provided by the operator.)*
1. **Ingest & Integrity:** Запишите точный размер байт и `SHA-256`; перед regex-парсингом декодируйте `latin1`. **IDS/CLI-инструменты локально не запускаются:** `suricata`, `tcpdump`, `7z` отсутствуют во всех образах контура, а `tshark` есть только внутри `scanner` и доступен исключительно через MCP-инструмент `pcap_triage` (шаг 2) — локальных прогонов `suricata -r`/`tshark` в этом сценарии нет; для Hermes-локальных текстовых экспорттов используйте чистые Python-рецепты (`references/traffic-dump-analysis.md`).
2. **Первичный триаж дампа — `pcap_triage` (Batch 13A; образ `scanner`, TShark 4.2.2):** положите дамп в общий volume `osint-uploads` (на обеих сторонах `/opt/data/uploads/...`) и вызовите `pcap_triage(capture_path="/opt/data/uploads/<file>")`. Жёсткий контракт: единственный корень `/opt/data/uploads`, симлинки отклоняются, расширения строго `.pcap`/`.pcapng`/`.cap`, потолок 50 МБ; каждая `tshark`-стадия фиксируется в ошибке своим `stage`. Ответ содержит `packet_count`, `protocols`, `top_conversations`, `dns_queries`, `http_requests`, `tls_sni`, `external_ips` (внешние IP передавайте в `bulk_ip`/`virustotal`/`abuse_ch`) и `cleartext_indicators` с **замаскированными** примерами (пароли/токены/BASIC-auth маскируются `wrappers/redaction.py` и не попадают ни в ответ, ни в аудит). Сбой стадии `tshark` промотирован в честный `status: error` — это `NOT TESTABLE`, а не пустой дамп. Парсеры сверены с форматом вывода TShark 4.2.2 (мультизначные поля разбираются в Python; `io,stat,0` на 1-пакетном дампе не используется — `packet_count` из `io,phs`).
3. **Node Role Split (Initiator vs. Responder):** Separate inbound DNS queries (`dst:53`) from outbound queries (`src:node, dst:53`). Outbound C2 DNS resolutions with `0` TCP `SYN` packets to the resolved A-record prove **DNS probing / resolution (`CONFIRMED`)**, while application-layer C2 transport remains **`NOT TESTABLE`**.
4. **Transport & Tunnel Disambiguation:**
   - Check `UDP/55777` (IPlir / ViPNet encapsulation) direction, packet sizes, and peer ASN/domains (`bgpview`, `rapiddns`) before labeling encrypted UDP flows as C2. Lawful state/medical ViPNet tunnels represent `network-reachability`, not malware C2 (`references/traffic-dump-analysis.md` §5.3).
   - Do not claim "no HTTP/TLS C2" if the capture contains no application payload; state `"no transport in capture; protocol NOT TESTABLE"` and provide the operator with an exact `tcpdump` command if re-capture is needed.
5. **Deliverables:** Save full domain-frequency table (`dns_queries_all.txt`); Suricata/SIEM-алерты включайте только если оператор сам предоставил логи детекторов (вход Scenario D) — IDS в контуре нигде не выполняется, локального прогона `suricata`/`tshark` нет. Отчёт — через `../security-reporting/references/report-template-incident.md`.

### Scenario F — Consolidated Per-Node Audit
1. Passive-first (`bgpview`, `rdap`, `doh_dns`, `rapiddns`, `shodan_ip`, `bulk_ip` → `virustotal`).
2. Active slice only on authorized own services inside the no-WARP egress window (`naabu` → `service_fingerprint` on critical ports → `httpx`).
3. Attribute by CIDR block/segment; exclude purely internal nodes (`NXDOMAIN` across all public resolvers) from external findings. Deliver via `../security-reporting/references/per-node-audit-report.md`.

### Scenario G — External Media / Feed Coverage Verification
1. Enumerate candidate RSS/feed URLs first; probe each with two independent channels (`browser_fetch` and `curl`).
2. Extract canonical feed paths from `<link rel="alternate" type="application/rss+xml">`, mark fragile section feeds, and update `references/media-source-monitoring.md` without dumping raw XML into chat.

## 5. Verdict Taxonomy (Orthogonal Levels & Confidence)
Evaluate findings across **4 orthogonal levels** (`information-disclosure` | `network-reachability` | `credential-access` | `host-compromise`) using **8 standardized evidence labels** (aligned with `../ORCHESTRATION-MAP.md` §5):
- **`CONFIRMED`**: Unique JARM/cert + VT malware communications, or ≥2 independent corroborating sources / raw artifacts.
- **`SUSPICIOUS`**: Known C2 port + anomalous 404/headers + AbuseIPDB/VT detections, pending payload confirmation.
- **`POTENTIAL`**: Advisory/heuristic match requiring a second independent source.
- **`ASSUMED`**: Version/config inference without direct confirmation on target.
- **`HISTORICAL`**: Passive cache record (`shodan_ip`, historical DNS, or `"cached": true`) not observed live.
- **`UNVERIFIED`**: Single-source or incomplete signal requiring follow-up.
- **`PARTIAL`**: Incomplete coverage due to timeout (`status: "partial"`), paywall, or truncated feed; state uncovered scope explicitly.
- **`NOT TESTABLE`**: Closed environment, missing capture layer, or ≥3 identical tool errors on one target.

## 6. Reference Index
- **Runbooks & Profile Selection:** `references/profile-2-dfir-ioc.md`, `references/scan-profile-selection.md`, `references/mitre-attack-mapping.md`, `../network-surface-recon/references/profile-1-easm-audit.md`.
- **Cross-Skill Report Templates (`security-reporting`):** `../security-reporting/references/report-template-incident.md`, `../security-reporting/references/report-template-audit.md`, `../security-reporting/references/per-node-audit-report.md`, `../security-reporting/references/card-malware-c2.md`.
- **Threat Intel, Attribution & Pivoting:** `references/ioc-validation-and-defanging.md`, `references/c2-fingerprints-and-jarm.md`, `references/apt-infrastructure-and-ttps.md`, `references/phishing-migration-vt.md`, `../network-surface-recon/references/web-artifacts-fingerprinting.md`, `../network-surface-recon/references/origin-ip-pivoting-and-antibot.md`, `../network-surface-recon/references/vulnerability-intelligence.md`.
- **Log, Traffic & Feed Forensics:** `references/site-content-export-analysis.md`, `references/traffic-dump-analysis.md`, `references/media-source-monitoring.md`.
