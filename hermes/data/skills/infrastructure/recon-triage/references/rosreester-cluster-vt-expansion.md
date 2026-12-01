# Phishing-cluster expansion via VT relations — rosreestr/ЕГРН typosquat cluster (2026-08)

Session where the user supplied VT relations for `rosreester-egrn.com` and asked to map the cluster.
This is the worked example behind the "cluster linking" section in SKILL.md.

## Seeds (user-ground truth)
- IPs: `130.49.181.70`, `45.130.151.147`, `94.154.43.249`
- Domains: `rosreester-egrn.com`, `rosreester-egrn.ru`, `geoinfo-portal.ru`
- VT relations for rosreester-egrn.com added: `64.188.125.104`, `www.rosreester-egrn.com`,
  `nspd-karta.com`, `fn.takovpn.ru`.

## What was established
### Front domains (all behind Antibot Cloud shell)
| domain | A-record | hosting / ASN | registrar | NS | created |
|---|---|---|---|---|---|
| rosreester-egrn.com | 45.130.151.147 | Time-Host 212913 | Dynadot | dns1/2.planetahost.ru | 2026-03-24 |
| rosreester-egrn.ru  | 45.130.151.147 | Time-Host 212913 | (Cloudflare NS) | jermaine/magali.ns.cloudflare.com | 2025-09 |
| geoinfo-portal.ru   | 130.49.181.70  | Time-Host 212913 | DomainShop | ns1/2.onlinevds.ru | 2025-10 |
| nspd-karta.com      | 62.3.58.42     | Time-Host 212913 | Dynadot | dns1/2.planetahost.ru | 2026-02 |

### Cluster signals that linked them
- **JARM identical** `2ad2ad0002ad2ad00042d42d0000002059a3b916699461c5923779b77cf06b`
  on rosreester-egrn.com AND nspd-karta.com AND geoinfo-portal.ru (same panel/TLS generator).
- **PTR cross-naming**: `130.49.181.70` PTR → `rosreester-egrn.com.` (geoinfo-portal lives on a
  server addressed as the rosree-cluster); `62.3.58.42` PTR → `nspd-karta.com.`;
  `45.130.151.147` PTR → `rosreester-egrn.com.`.
- **Same hosting ASN 212913 / Time-Host Ltd (RU)** for 3 of the IPs; the odd few (94.154.43.249 =
  Storm/Pitline NL; 64.188.125.104 = U1host FI; 144.31.192.52 = u1host DE, base of takovpn.ru) are
  peripheral infra, not the front.
- **Same registration pattern**: Dynadot + PlanetlaHost + 2026-02/03 window for the .com clones.
- **Same anti-bot shell**: all live fronts (www.rosreester-egrn.com, nspd-karta.com) return the tiny
  `Confirm that you are human / I'm not a robot` Antibot page with `content_length: 2144`
  (words:487, nginx/1.28.3, PHP 7.4.33, title `45.144.28.64 <date>`). Even `browser_fetch` got the
  15 KB challenge, not content.

### Non-front artifacts
- `fn.takovpn.ru` → **NXDOMAIN** (dead). `fn` = ФНС, i.e. a removed налоговый (tax) phishing vector.
  Base `takovpn.ru` = REG.RU, A → 144.31.192.52 (u1host, DE). Treated as peripheral / previously-used.
- `94.154.43.249` → no PTR, ASN 219502 Storm Industries LLC NL, VT **19% (19) malicious**,
  priority Fortinet/Sophos = malware, suggested = malicious/malware/phishing; RDAP-owner FOP Danik
  Vyacheslav Evgenievich (UA). MIRAI/activist edge case for the cluster's op infra, not a front host.
- `64.188.125.104` → ASNF 213877 U1 Digital Services, VT 2% malicious.

## Verdict
Fresh typosquats of RU state services (Росреестр/ЕГРН, НСПД-карта, гео-портал, ФНС) = **phishing
for credential/payment capture**. Content hidden behind Antibot — exec summary still classifiable on
infra + naming. No script/dropper observed on front; said honestly.

## Working notes
- Once MCP re-indexed, `crtsh` returned certspotter for each domain: only the apex + www + sitemap
  `sitemap.<domain>`, `www.sitemap.<domain>` — consistent across all fronts.
- `browser_fetch` worked on global (www.wikipedia.org full DOM 118 KB) but the cluster fronts
  required Antibot challenge → treated as protects.
- Cross-check: URLhaus 405-Banned + POST-only API, ThreatFox API POST-only, PhishTank fresh-domain
  no-hit — VT was the sole reliable external feed.