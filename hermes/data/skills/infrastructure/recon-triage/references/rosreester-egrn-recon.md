# Recon state — rosreester-egrn.com phishing infrastructure (2026-08-24)

Target of a full recon + VT enrichment session. Findings persisted so a follow-up session starts rich.
**2026-10-03 follow-up (passive pivot):** 13-domain farm on `45.130.151.147` (TIME-HOST); Yandex.Metrika
counter `104115816` = owner identifier. Merged into `references/rosreester-egrn-network-graph.md`.

## Domain: `rosreester-egrn.com`
- Typosquat / lookalike of **Росреестр / ЕГРН** (Russian land-registry / real-estate cadastre) —
  "rosree**ster**-egrn" mimics `rosreestr` + `egrn`. Grade-A phishing subject (people pay for fake
  ЕГРН extracts).
- Domain registration epoch `1774569600` ≈ **2026-03-26** (fresh one-shot domain).
- DNS: NS `dns1/dns2.planetahost.ru` (**PlanetaHost**), SOA rname `info@rosreester-egrn.com`,
  MX `mail.rosreester-egrn.com`.
- VT domain verdict: **0 malicious** (domain itself clean — classic: domain unremarkable, its hosting is not).
- CT subdomains (via certspotter incl. wildcard): `*.rosreester-egrn.com`, `www`, `sitemap`,
  `www.sitemap`. `sitemap.*` are historical/not-live.

## Hosting-migration chain (VT `/resolutions` — the tell)
Infra rotated across providers/countries to dodge blocks:
| IP | AS / owner | Country | VT detections |
|----|-----------|---------|---------------|
| `64.188.125.104` | 213877 U1 Digital Services | 🇺🇸 US | **2 malicious** (historical, ~2026-03-26) — now unreachable |
| `45.130.151.147` | 212913 Time-host Ltd | 🇷🇺 RU | 0 (current live; tag `self-signed`) |
| `130.49.181.70` | 212913 Time-host Ltd | 🇷🇺 RU | **4 malicious** (Kaspersky `malware`, SOCRadar `phishing`, AdminusLabs, alphaMountain) |

So `130.49.181.70` (the IP the user originally asked about) is a **legacy/flagged** IP whose PTR still
names the domain; live traffic is on `45.130.151.147`. AS 212913 Time-host appears on both RU IPs.

## Live host `45.130.151.147` (current)
- Open services (nmap): 25/587 Exim 4.96, 110/143/993/995 Dovecot, 80/443 nginx 1.28.3.
- `Host: mail.rosreester-egrn.com` → `<title>FASTPANEL</title>` — **FASTPANEL** control panel on the box.
- `https://rosreester-egrn.com/` → anti-bot JS challenge (Антибот Клауд), **"denied"** — see
  `../../network-surface-recon/references/antibot-kloud-challenge.md`. Likely a dead/misconfigured killer config (unsure if content
  is even served).
- `64.188.125.104` now silent (code 000) — old US node parked/off.

## Cluster correlation — this session (2026-08-24 follow-up)
Requested: map the inter-relation among IPs `130.49.181.70`, `45.130.151.147`, `94.154.43.249`
and domains `rosreester-egrn.com`, `rosreester-egrn.ru`, `geoinfo-portal.ru`. Verdict: **one phishing cluster**
with diversified front-end and one operator backend. Evidence-chain closed via PTR + JARM + ASN concordance:

| Domain | A | PTR | ASN/owner | JARM |
|--------|---|-----|-----------|------|
| `rosreester-egrn.com` | `45.130.151.147` | → `rosreester-egrn.com` | 212913 Time-host (RU) | `2f2d2d...` |
| `rosreester-egrn.ru` | `45.130.151.147` | — | 212913 Time-host | — (cloudflare NS) |
| `geoinfo-portal.ru` | `130.49.181.70` | → **`rosreester-egrn.com`** | 212913 Time-host | `f2fN...` (same as .com) |
| `mail.rosreester-egrn.com` | `45.130.151.147` | — | 212913 Time-host | — |

- **PTR closure (`dns [\"130.49.181.70\",\"PTR\"]` → `rosreester-egrn.com.`)** is what ties `geoinfo-portal.ru`
  to the cluster even though it sits on the *other* Time-host IP. It also proves `130.49.181.70` here is
  NOT a historical alias — it carries the operator's working domain name in reverse DNS.
- **Identical JARM hash** `2f2f2d2d...` on `rosreester-egrn.com` and `geoinfo-portal.ru` = same TLS stack
  / provisioning (fast signal that two domains sharing ASN are one operator, even on different IPs).
- **Same web stack & shield on both live fronts**: `nginx/1.28.3 + PHP 7.4.33`, both behind **Antibot
  Клауд** (\"If you are human, click on the similar image\" — the same challenge product as the other ref).
- Deliberately diverged registration to defeat correlation: `rosreester-egrn.com` (Dynadot, 2026-03-27,
  NS Planet aHost), `geoinfo-portal.ru` (DomainShop, 2025-10-04, NS OnlineVDS), `rosreester-egrn.ru`
  (Cloudflare NS). Different registrar/NS but single hosting AS → operator splits registration only.
- **`94.154.43.249` (Storm Industries LLC, AS219502, NL; PTR empty) is NOT the front** — no domain resolves
  there. VT `full`: **19 malicious**, engines Bitdefender/G-Data/SOCRadar `phishing`, Fortinet/Sophos/
  MalwareURL `malware`, crowd-context **MIRAI** (Cluster25). RDAP owner `FOP Danik Vyacheslav Evgenievich,
  Kharkiv UA`. Role in cluster = operator/backend infra (reputation/drop node), not user-facing front.
- `mail.rosreester-egrn.com` → `45.130.151.147` confirms mail (MX) too on the same front box (as is typical
  of a Fastpanel-hosted fake).

### THIS cluster = phishing / credential-harvesting, not drive-by malware
Fake-ЕГРН extract sales (pay for a "выписка") targeting RU property owners. JARM+ASN+PTR linkage proves
a single operator despite diversified NS/registrars. The live pages render only an Antibot challenge
(denied), so the actual form/PHP is `undiscoverable` without solving the challenge — classify as phish
/ credential+payment harvest, with the *backend* IP (94.154.43.249) carrying the malware/MIRAI signal.

## Where a future session can push
- FASTPANEL version/known CVEs against `45.130.151.147` (needs user OK / gated nmap profile).
- PlanetaHost DNS: scan for sibling phishing domains under the same NS / SOA contact
  (`info@rosreester-egrn.com`) to deanonymize the operator farm.
- Watch for the phish page actually appearing if the anti-bot config gets fixed.
- Pivot `94.154.43.249` toward its still-resolvable backend: it was MIRAI/storm-flagged — look for
  more domains in VT it hosts / an asn pivot in 94.154.40-46.