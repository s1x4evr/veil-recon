# Historical intelligence — time dimension

## Rule
Shodan, Censys, old banners, CVE databases, resolver/feed caches are **point-in-time records**, not current-state measurements. A record for a port, version, or CVE that was seen historically is not a claim about the present. Treat passive data as the hypothesis-generation layer only.

## Decision procedure
1. Classify the record: `HISTORICAL` (passive, not re-probed) vs `ACTIVE` (live probe today).
2. Never write a current-state port/CVE/verdict from a passive record alone. Requirement: an active probe (`naabu`, `nmap services`, `service_fingerprint`, `httpx`, `curl -I`, `network check`) or ≥2 independent sources on the current epoch.
3. If a historically open port is silent today: run active probes now. The finding is a **regression** (e.g. «IPMI 623 не отвечает с 2026-10-19»), not «closed»/«secure»/«no exposure». Flag for re-check on the schedule you set.
4. `no-response` from active probes = **NOT TESTABLE** until two independent active probes agree on silence; never claim «closed» on one silent probe.
5. Label every finding with one of: `HISTORICAL`, `UNVERIFIED`, `CONFIRMED`, `NOT TESTABLE` (see SKILL.md reports convention).

## Known cases (worked)
- **IPMI/623 on `94.198.2.205` (mail.fnkcrio.ru)**: Shodan InternetDB historically reported the port (IPMI/ASF OOB, BMC). Current epoch: nmap services TCP filtered (incl. 623), naabu UDP/623 no-response. Verdict: `HISTORICAL` → regression flag; active probes say closed now. Not a finding about the client asset, but a regression to monitor (BMC exposure history) — see `ib-checklist-med_infra.md`.
- **Shared hosting on `91.201.52.213` (NetAngels, h25.netangels.ru)**: ~88 co-hosted domains. All TCP ports (21,22,80,443,4443,9090,9191,32222) proved to be the provider's surface — vhost `site.fnkcrio.ru` answers with a provider placeholder (503 «с сайт отключен»), mismatched `*.netangels.ru` certificate, 400 «No required SSL certificate was sent»). Verdict: those ports are **NetAngels provider infrastructure**, not CliniNET services. Attribution to the audited target possible only via per-vhost proof (SNI/cert/Host/cookie).

## When to load
Load when interpreting any port/CVE/verdict that came from Shodan/Censys/banner history/feed caches rather than a live probe of the current epoch — the IPMI and shared-hosting cases above are the archetypes.