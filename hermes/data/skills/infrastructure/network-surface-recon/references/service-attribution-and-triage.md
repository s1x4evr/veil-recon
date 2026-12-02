# Service Attribution & Triage (Liveness, Banners, Identification, Classification)

Единый справочник: от «порт жив или нет» до верифицированного вывода о сервисе.
Части: §1 probe-to-verdict mapping, §2 фингерпринтинг неизвестного порта,
§3 probe-first идентификация продукта, §4 триаж результатов сервисного скана.
Перед активными сканами портов и не-HTTP пробами — переключение шлюза на
WARP-off профиль (по `gateway_profiles()`, см. `egress-and-vpn-ops.md`).

## 1. Probe-to-Verdict Mapping (Liveness vs. Service Banner)

Port reachability and service identification are distinct claims and require separate probes through the `scanner` MCP.

### Tool contract

| Claim | Tool | Returns / Limitations |
|---|---|---|
| Outbound egress IP | `network(action="ip")` | Returns the scanner container's current public egress IP (`source: "egress-echo"`). |
| TCP port reachability | `network(action="check", host="<host>", port=<port>)` | TCP connect check (`reachable: true/false`, `Connection refused`, or `timed out`). Never returns a banner. |
| Live TCP banner / version / OS | `service_fingerprint(host="<host>", ports="80,443")` | Banner, product, version, and OS metadata via `nmap -sT -sV -Pn`. Empty version when hidden by server -> `service: NOT TESTABLE`, never `closed`. |
| Port discovery (TCP/UDP) | `naabu(args=["<host>", "<profile_or_ports>"])` + `naabu_status(args=["<job_id>"])` | Discovered open ports (supports UDP via `u:53`). Requires the no-WARP profile. |
| HTTP(S) & TLS details | `httpx(target="<host>", ports="80,443")` + `curl(url="<url>", head_only=True)` | Status codes, redirects, TLS cert (`CN`/`SAN`/`Issuer`), `Server` header. |
| Full NSE service/script probe | `nmap(profile="services"\|"default"\|"http"\|"mail"\|"ftp", target="<host>", ports="<ports>")` | Detailed service banners and safe NSE script output (poll via `nmap_status(job_id="...")`). |

### Hard channel limits

- **`curl` is HTTP/HTTPS-only:** `smtp://`, `ssh://`, `ftp://` schemes are rejected by SSRF/scheme validation. Use `service_fingerprint` or `nmap(profile="mail"|"ftp", ...)` for non-HTTP banners.
- **`network(action="check")` does not grab banners:** Never report "no banner" from `network`; cite `service_fingerprint` or `nmap` output.
- **UDP silence is `NOT TESTABLE`, not `closed`:** UDP daemons (STUN/TURN, SIP, WireGuard, SNMP) ignore empty datagrams. An empty `naabu` UDP scan (`u:<port>`) without a protocol-specific probe must be recorded as `NOT TESTABLE`.

### Result-to-verdict table

| Observed Result | Verdict |
|---|---|
| TCP `open` + banner/header captured | `reachability: CONFIRMED` + service version `CONFIRMED` |
| TCP `open`, empty banner / timeout on handshake | `reachability: CONFIRMED`, service identity `NOT TESTABLE` (never `closed`) |
| `Connection refused` (RST) on active probe | `closed` for that probe |
| Passive index only (`shodan_ip` / `censys_view`) | `HISTORICAL` (never live `open` or `closed`) |
| 3× identical tool timeout/error on one target | `NOT TESTABLE` — stop repeating that tool on this target |

## 2. Fingerprinting an Unknown Open Port

Use when a port scan reports an open TCP port with an ambiguous label (e.g., `msrpc`, `unknown`, or custom high ports) and you need to determine whether a genuine service or a stateful firewall/IPS is responding.

### 2.1 Confirm TCP reachability

- Run `network(action="check", host="<target>", port=<port>)` to distinguish `reachable: true` (SYN-ACK) from `Connection refused` (RST) or `timed out` (DROP/filtered).
- Do **not** probe external targets directly from the Hermes host shell (`execute_code`); keep all network traffic inside the `scanner` container egress.
- If a firewall is stateful/flapping (`open` in one probe, `filtered` in another), space probes a few seconds apart before concluding.

### 2.2 Targeted banner & protocol probes

1. **Service version & NSE safe scripts:** `nmap(profile="services", ...)`, `nmap(profile="safe", ...)`; poll `nmap_status(job_id="<job_id>")` until finished.
2. **HTTP/HTTPS & TLS checks (if web-like):** `httpx(target=..., ports=...)`, `curl(url=..., head_only=True)`, `jarm(host=..., port=...)` for TLS-enabled ports.

### 2.3 Interpreting ambiguous / middleware responses

- **TCP `reachable: true` + `0` bytes / timeout on `services` and `httpx`:** a non-HTTP binary protocol, a listener requiring a protocol-specific handshake (e.g., STUN/TURN, custom RPC), or a perimeter IPS/middlebox accepting TCP and dropping unauthenticated payloads. Report port reachability as `CONFIRMED` and service identity as `NOT TESTABLE` unless a protocol-specific banner is captured.
- **MSRPC (`135` / dynamic high ports) behind perimeter firewalls:** if `nmap` reports `msrpc` with `OS: Windows` but RPC Endpoint Mapper (`135`) is filtered, treat the port as an exposed Windows RPC surface (`reachability: CONFIRMED`) without assuming unauthenticated code execution (`host-compromise: NOT TESTABLE`).
- **UDP ports (`naabu` `u:<port>`):** silence (`open_ports: []` in `<1s`) means `NOT TESTABLE`, never `closed`, because UDP services only reply to valid protocol datagrams.

## 3. Service Identification Correction — Probe-First Attribution

### Rule

A product's **own API surface** discloses its identity and version. A default `404` root plus a framework servlet header (e.g. `org.glassfish.jersey.servlet.ServletContainer` with a Jetty container) is **not** evidence that the target runs several separate legacy stacks.

### Worked case — `192.0.2.34` (Jitsi node), ports 8080/9090

nmap reported: 8080 = GlassFish/Jersey (`ServletContainer`), 9090 = Jetty; root `/` = 404 (`Error 404 Not Found`, `SERVLET: org.glassfish.jersey.servlet.ServletContainer`).

Active probes changed the picture:

| Probe | Result | Meaning |
|---|---|---|
| `GET /about/version` | `{"name":"JVB","version":"2.3-215-gbee626bf","os":"Linux"}` | **Jitsi Videobridge REST** — the product, not a separate GlassFish |
| `GET /about/health` | empty body | health-beacon, no version leak |
| `GET /colibri/` | 404 | JVB REST only behind auth |
| root `/` | 404 Jetty default | embedded Jetty, not a separate product |

**Verdict:** 8080 = JVB REST API, 9090 = embedded Jetty — both are the standard Jitsi Videobridge stack, **not** GlassFish + a second legacy Java application. This kills the "large legacy stack = critical vector" alarm. Remaining findings: JVB version behind current → keep updated; the internal REST/health API is exposed to the internet → not needed outward (config issue, not a new product).

### How to apply

1. When default-404 + framework header appears, probe the component's own API paths before widening to a multi-stack/legacy theory: `/about/version`, `/about/health`, `/status`, `/colibri/`, `/info`, or framework-specific endpoints.
2. The **component name + version** from the probe decide the finding. Cross-check with `nmap -sV` / `service_fingerprint` and with vendor docs.
3. A "separate deployment" verdict needs evidence of a second, independent installation — an embedded framework server inside a product is not that.
4. Specific products: for Jitsi/JVB, the REST/health API is internal to the Jitsi stack (Jicofo/Prosody → JVB). Publishing it to the internet is a management/config issue, not a new component.

**Do not write:** "GlassFish + Jetty = legacy Java stack" from a header alone. The probe is the record.

## 4. Recon Result Triage Protocol (Service Scan Output Classification)

Use whenever the scanner returns product/version/banner/OS metadata (`service_fingerprint`, `nmap`, `httpx`). Goal: emit verifiable findings without false-positive CVE dumps on backported LTS packages.

### 4.1 Service status taxonomy

- **CONFIRMED VULNERABLE** — only when (a) the exact distro build string is recovered AND the vendor/distro security tracker flags that build, or (b) active behavior proves an exposure (unauthenticated admin/DB endpoint, open directory listing).
- **UNVERIFIED / EXPOSURE** — only an upstream major/minor version is visible (e.g., `OpenSSH 8.9p1`, `nginx 1.18.0`) while the distro suffix is hidden. Upstream CVE matching is indicative (`ASSUMED`) pending local package verification.
- **HARDENING DEFECT** — version/banner disclosure in headers (`Server`, `X-Powered-By`), missing security headers (`HSTS`, `CSP`), or unnecessary internal services exposed externally.
- **SECURE / MINIMAL** — version banners hidden, non-essential ports closed/filtered, modern TLS protocols/ciphers.

### 4.2 Distro-tracker matching algorithm

```text
Input: Product, Version, ExtraInfo, OS
         │
         ▼
Distro determined?
  ├─ YES (Ubuntu/Debian/RHEL/Alpine) ─► 1. Identify release codename (e.g., Ubuntu 22.04/24.04)
  │                                      2. Check distro security tracker:
  │                                         - Ubuntu → [ubuntu.com/security/notices](https://ubuntu.com/security/notices) (USN)
  │                                         - Debian → security-tracker.debian.org (DSA)
  └─ NO (generic Linux / proprietary) ─► Use NVD/EPSS (`enrich_cve`) and label:
                                          "Upstream-only advisory. Vendor patches unverified."
```

### 4.3 Report sections & owner follow-up

1. **Perimeter facts** — open ports and raw banners (facts only).
2. **Config / architectural defects** — exposed management/DB ports, version leaks, weak headers/TLS.
3. **Vulnerabilities pending verification** — mapped to specific USN/DSA or `enrich_cve` (EPSS/KEV), never raw unverified `vulners` dumps.

When the distro suffix is hidden, provide the exact local verification command for the owner:

- Debian/Ubuntu: `dpkg -l <package>` or `apt-cache policy <package>`
- RHEL/Alma/Rocky: `rpm -q <package>`
