# Egress-health probe battery (scanner channel check)

Standard control-probe set to run from the **Scanner MCP** when anything smells like a broken
outbound channel. Purpose: distinguish "the scanner's tunnel/egress is DOWN" from "the target
doesn't answer". Control probes go to **neutral echo/public services only — never to recon
targets** (VPS-IP rule still holds).

## When to run
- `network check <ip> <port>` returns `Network is unreachable` or a timeout where reachability
  was previously expected.
- Active scans (naabu/nmap) come back `open_ports: []` suspiciously fast / identical elapsed for
  unrelated hosts.
- HTTPS/curl/DoH calls fail while `scanner_health` and raw POST to `http://scanner:8081/mcp`
  still answer (406/ok).

## Error-class decoder (the critical distinction)
Two different failure modes mean different things — record which one you see:

| Error | Meaning on the network stack |
|---|---|
| `Errno 101 Network is unreachable` | **No route to the net itself** — interface/tunnel/default-route absent for that dest. Core-level: the tunnel isn't carrying the prefix. |
| `Connection timed out` / `curl:(28)` / probe "timed out" | Packet **goes out, nothing answers** — route exists, peer/replate/wrap silent or filtering. |
| `Any non-ERROR answer` (DNS echo, protocol reply) | Channel alive for that protocol. |

Two unrelated classes firing together (both `unreachable` and `timeout`, incl. to healthy
control hosts) = transport cut, not a target property.

## Probe battery (run ONE at a time — scanner is single-threaded)

| # | Probe | Tool | Expect / verdict |
|---|---|---|---|
| 1 | API liveness | `scanner_health` | `ok` = container fine locally |
| 2 | Public exit IP | `network action=ip` | IP or `Network is unreachable` (tunnel down) |
| 3 | TCP control A | `network check 1.1.1.1 443` | healthy → live; timeout → channel cut |
| 4 | TCP control B | `network check 8.8.8.8 53` | second independent net |
| 5 | TCP control C (Cloudflare) | `network check 104.16.132.229 443` | proves filter isn't Cloudflare-specific |
| 6 | HTTP echo | `curl https://api.ipify.org` | body IP or `curl:(28)` timeout |
| 7 | DoH (HTTPS DNS) | `doh_dns example.com A` | works = HTTPS alive; `unreachable` = down |
| 8 | DNS TXT echo (works even when tunnel cut) | `dns o-o.myaddr.l.google.com TXT` | returns egress exit IP via resolver |
| 9 | DNS A fallback | `dns myip.opendns.com A` | secondary exit-IP echo |
| 10 | Passive backend smoke | `shodan_ip <control>/<one target>` | `unreachable` vs data |

Keep to a tight subset for a quick check: **#1, #3, #7, #8** usually suffice.

## Cluster the exit IP (step 8/9)
RDAP the returned IP (ARIN then RIPE) → ASN/org/range. `162.158.0.0/15` → `CLOUDFLARENET` =
scanner's resolver/egress lives in Cloudflare's plane. Evidence that warp-plane exit is in the
path; **proves the exit family, NOT the implementation** (`amnezia`/WARP/plain-config can't be
told apart from an exit IP alone — needs `docker exec scanner wg show` / host config).

## Known failure signature (always reproduced: HTTPS-proxy-plane-dead + DNS-alive + API-alive)
Full cut, Hermes host still online — the topology watcher:
- Host (Hermes container) reaches internet fully (RDAP/InternetDB/VT worked).
- Same-session scanner: `network action=ip` → `Network is unreachable`; `curl api.ipify.org` →
  `curl:(28)` timeout; `network check 1.1.1.1:443 / 8.8.8.8:53 / 104.16.132.229:443` → all timeout;
  DoH/shodan/bgpview → `Network is unreachable`.
- **DNS channel still works**: `dns o-o.myaddr.l.google.com TXT` → `"162.158.109.79"`
  (CLOUDFLARENET). `scanner_health` ok, `curl http://scanner:8081/mcp` → HTTP 406.

Interpretation: HTTPS/proxy/tunnel plane cut, DNS (UDP 53 / local resolver) alive and still
exiting via Cloudflare. This exact split — HTTPS dead + DNS echo alive + API alive — is the
**warp/tunnel-plane-down** signature, distinct from "host offline" (Hermes stayed online).

## Verdict consequences
- Affected port-state claims stay `NOT TESTABLE`, never rewritten `closed`/`open` from a failed scan.
- Passive data gathered meanwhile = `HISTORICAL`.
- Tunnel implementation (`amnezia`/WARP) = hypothesis from evidence, confirmed only inside the
  tunnel's own config/netns.

## Bottleneck note (architecture context, 2026-11-03)
The scanner's whole outbound plane rides a single egress path
(`Hermes → MCP Scanner → amnezia gateway → amnezia awg tunnel → exit VPS → WARP masquerade`).
A drop on that path takes down all active recon and most passive TI at once while Hermes itself
stays online — so a full-everything-fails-with-host-fine reading is a **single-tunnel SPOF
signal**, not random breakage. Planned hardening: multiple tunnels + ranked failover the agent
can rotate itself. Haste is a risk; never hand-roll host-side probes against targets as a
workaround while the tunnel is down.