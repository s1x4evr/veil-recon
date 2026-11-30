# Probe-to-Verdict Mapping (Liveness vs. Service Banner)

Port reachability and service identification are distinct claims and require separate probes through the `scanner` MCP (`v1.30.0`). Remember to switch the gateway to `06_awg_swe_no_WARP.conf` before active port scans or non-HTTP probes.

## Tool Contract (`scanner` MCP)

| Claim | Tool | Returns / Limitations |
|---|---|---|
| Outbound egress IP | `network(action="ip")` | Returns the scanner container's current public egress IP (`source: "egress-echo"`). |
| TCP port reachability | `network(action="check", host="<host>", port=<port>)` | TCP connect check (`reachable: true/false`, `Connection refused`, or `timed out`). Never returns a banner. |
| Live TCP banner / version / OS | `service_fingerprint(host="<host>", ports="80,443")` | Banner, product, version, and OS metadata via `nmap -sT -sV -Pn`. Empty version when hidden by server -> `service: NOT TESTABLE`, never `closed`. |
| Port discovery (TCP/UDP) | `naabu(args=["<host>", "<profile_or_ports>"])` + `naabu_status(args=["<job_id>"])` | Discovered open ports (supports UDP via `u:53`). Requires `06_awg_swe_no_WARP.conf`. |
| HTTP(S) & TLS details | `httpx(target="<host>", ports="80,443")` + `curl(url="<url>", head_only=True)` | Status codes, redirects, TLS cert (`CN`/`SAN`/`Issuer`), `Server` header. |
| Full NSE service/script probe | `nmap(profile="services"\|"default"\|"http"\|"mail"\|"ftp", target="<host>", ports="<ports>")` | Detailed service banners and safe NSE script output (poll via `nmap_status(job_id="...")`). |

## Hard Channel Limits
- **`curl` is HTTP/HTTPS-only:** `smtp://`, `ssh://`, `ftp://` schemes are rejected by SSRF/scheme validation. Use `service_fingerprint` or `nmap(profile="mail"|"ftp", ...)` for non-HTTP banners.
- **`network(action="check")` does not grab banners:** Never report "no banner" from `network`; cite `service_fingerprint` or `nmap` output.
- **UDP silence is `NOT TESTABLE`, not `closed`:** UDP daemons (STUN/TURN, SIP, WireGuard, SNMP) ignore empty datagrams. An empty `naabu` UDP scan (`u:<port>`) without a protocol-specific probe must be recorded as `NOT TESTABLE`.

## Result-to-Verdict Table

| Observed Result | Verdict |
|---|---|
| TCP `open` + banner/header captured | `reachability: CONFIRMED` + service version `CONFIRMED` |
| TCP `open`, empty banner / timeout on handshake | `reachability: CONFIRMED`, service identity `NOT TESTABLE` (never `closed`) |
| `Connection refused` (RST) on active probe | `closed` for that probe |
| Passive index only (`shodan_ip` / `censys_view`) | `HISTORICAL` (never live `open` or `closed`) |
| 3× identical tool timeout/error on one target | `NOT TESTABLE` — stop repeating that tool on this target |
