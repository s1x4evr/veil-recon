# Recon state: ulnammo.ru / 95.104.194.195 (live as of 2026-08)

Target org: АО «Ульяновский патронный завод» (UPZ). AD domain revealed as `upz.local`.
Subfinder on `ulnammo.ru` returned **0 subdomains** (passive sources dry on this obscure org).

## Single front IP = 95.104.194.195 (`mail.ulnammo.ru`)
`cloud`, `spz`, `rezhim` subdomains ALL resolve to this one IP (direct A-records, no CNAME/CDN).
It is a hybrid Windows host:
- **25/tcp** open — Microsoft Exchange smtpd (banner leaks `mail.ulnammo.ru`).
- **80/tcp** open — HTTP behind WAF `Server: nextgen_0.5`. Behind the WAF, via scanner pool:
  `spz.ulnammo.ru` = **WordPress 6.6.7** on Apache/2.4.66 (Ubuntu), HTTP 200, HSTS, `wp-json` exposed.
- **443/tcp** — TLS/WAF front.
- **11111/tcp open** — **Microsoft Terminal Services (RDP)**, self-signed cert
  `CN=vserv-term.upz.local` (leaks internal host `vserv-term`, AD `upz.local`), RSA2048,
  valid 2026-07-15 → 2027-01-14.
- **54/tcp** — `filtered` (service name `xns-ch` is nomenclature only; closed).
- 110/143/465/587/993/995/8443 — `filtered` (firewalled from external).

## WAF behavior (important observed quirk)
- Through the **scanner** pool (browser UA / different IP): `spz` = 200 WordPress.
- From **our VPS IP** via `curl` (even with browser UA): 403 Forbidden from `nextgen_0.5`,
  to both `spz` and `rezhim`. Confirms WAF tthrottles **by source IP reputation**, not just UA.
- `rezhim.ulnammo.ru` — 403 from `nextgen_0.5` even via scanner pool; content locked behind WAF.
- `cloud.ulnammo.ru` — HTTP **421 Misdirected Request** (Apache): vhost exists in DNS but
  not configured on the front → dead/placeholder name.

## Subdomain semantics (RU naming)
- `spz` — likely «спецпроизводство» — the WordPress site (intranet/public?).
- `rezhim` — «режим» — режимный (classified/sensitive) segment → most locked down.
- `cloud` — placeholder/unconfigured.

## Web front 443 (2026-08-25) — Exchange web surface is HIDDEN
- Front = **UserGate NGFW WAF `nextgen_0.5`**. Behind it **IIS/7.5 + ASP.NET (X-Powered-By)**.
- Cert: `CN=auth.upz.local`, issuer = UserGate (utmcore CA, RU), RSA-1024 past-dated 2007→2032 (test/show cert).
  RSA-1024 → modern curl refuses (`EE certificate key too weak`); only browser_fetch can sniff.
- `/`, `/owa/`, `/autodiscover/autodiscover.xml`, `/ews/exchange.asmx`, `/ecp/` → ALL **HTTP 500** via browser_fetch.
  → Exchange web surface (OWA/EWS/ECP/Autodiscover) is **not reachable externally**; WAF answers 500.
  ⚠️ Corollary: ProxyLogon/ProxyShell family NOT externally exploitable from here (no public EWS/OWA access).
  Only SMTP 25 is exposed publicly; 443 is a sealed UserGate front.
- `http-*` profile: risky method TRACE allowed on front.

## Deep scan 2026-08-25 (25,11111): aggressive + vuln + vulners + vulscan
Two SEPARATE Windows VM hosts behind the single public IP (different NT build versions):
- **25/tcp — vserv-mail** (Exchange smtpd): OS **Windows Server 2008 R2 SP1 (NT 6.1.7601)** — EOL, no patches since 2020.
  NTLM auth enabled, PIPELINING/CHUNKING/BDAT, STARTTLS w/ valid `ulnammo.ru` cert.
  VULNERABILITIES (explicit from `vuln` profile):
    - **SSLv2 supported** (SSL2_RC4_128_MD5, SSL2_DES_192_EDE3) → **DROWN** class.
    - **POODLE CVE-2014-3566** — VULNERABLE (SSLv3, TLS_RSA_WITH_3DES_EDE_CBC_SHA).
    - **Weak DH 1024-bit (Logjam)** — TLS_DHE_RSA_WITH_AES_256_CBC_SHA, RFC2409/Oakley Group 2.
    - Exchange 2008 R2 host → likely ancient Exchange (2010/2013) → ProxyLogon/ProxyShell family plausible via 443, NOT on 25.
  `vulners` returned no CVE matches (banner-only, no DB hit). `vulscan` UNPLAYABLE — `vulscan.nse` NOT installed on scanner (NSE init error; not a network quirk).
- **11111/tcp — vserv-term** (RDP): **Windows Server 2019 (NT 10.0.17763)**.
  Microsoft Terminal Services, self-signed cert `CN=vserv-term.upz.local` (2026-07-15→2027-01-14).
  RDP exposed on non-standard port 11111. No vuln flags from scripts.
- VT reputation: 0/91 malicious, ASN 49816 MTS PJSC (RU). PTR `mail.ulnammo.ru`.

## Suggested next steps (not yet run)
- `nmap http`/`mail` profiles already done for 25/11111 internals; `rezhim` body unreachable
  from both our IP and scanner → would need WAF bypass to enumerate.
- Gated nmap `vuln` / `vulners` / `os` profiles require user confirm-token (CNF-XXXX) — ask first.
- WordPress plugin/theme enumeration on `spz` only works through a non-blocked source.