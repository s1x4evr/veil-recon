# Tool-Container Compromise Containment (Security Model)

Security model defining what remains unreachable even if a tool inside the `scanner` container processes malicious input. Complements `scanner-ssrf-invariants.md` and `scanner-vps-rule.md`.

## Master Principle: Four Orthogonal Levels
> **information-disclosure (`L1`) ≠ network-reachability (`L2`) ≠ credential-access (`L3`) ≠ host-compromise (`L4`).**

Every audit finding must specify the exact level reached without collapsing distinct boundaries.

## Asset × Component Reachability Matrix

| Asset \ Component | Hermes | Scanner Container | Host |
|---|---|---|---|
| Hermes API keys | Intentional | Blocked | Host/volume |
| External OSINT API keys | Blocked | Env-only (`scanner`) | `.env` (`0600`) |
| VPN / AmneziaWG private keys | Blocked | Blocked | `vpn-gateway` / host |
| Docker socket (`/var/run/docker.sock`) | Blocked | Blocked | Host only |
| Host filesystem (`/root`, `/etc/shadow`) | Blocked | Blocked | Host only |
| Internal Docker subnet (`172.30.0.0/24`) | Controlled | Blocked by SSRF/DNS policy (`I1`–`I9`) except two initialization service aliases (`searxng:8080`, `browser:3000`) | Host |

## Enforced Container Hardening (`docker-compose.yml` & `start-scanner.sh`)
- `cap_drop: ALL` (`docker-compose.yml:41-42`) paired with `cap_add: NET_ADMIN, SETUID, SETGID, NET_RAW` (`:44-48`): `NET_ADMIN` is used strictly during root initialization (`ip route replace default via $VPN_GATEWAY` in `start-scanner.sh:51-53` and writing `/etc/resolv.conf` in `:62-65`). Privilege drop runs via `setpriv --reuid="$SCANNER_UID" --regid="$SCANNER_GID" --init-groups --inh-caps=+net_raw --ambient-caps=+net_raw` (`start-scanner.sh:95-100`), where `SCANNER_UID`/`SCANNER_GID` are read dynamically via `id -u scanner` / `id -g scanner` (`:83-84`). Because `Dockerfile:292-295` creates user `scanner` without a fixed `-u` flag, the numeric UID is not image-pinned and must not be hardcoded in audit reports.
- `security_opt: ["no-new-privileges:true"]` (`docker-compose.yml:50-51`); seccomp and AppArmor are not configured in this compose — only host-runtime defaults apply (Docker seccomp; AppArmor is active only if enabled on the host). No custom AppArmor profile exists in this repository, and its presence is not verified by container code.
- No `docker.sock` mount, no host root filesystem mounts, isolated PID/IPC/UTS/MNT namespaces.
- Internal Docker topology disclosure (`I7`): post-resolution filtering of non-public addresses is enforced by `dns` (`A`/`AAAA` answers only — `tools/dns.py:88-98`), `dnsx` (`tools/dnsx.py:27-32`, `:83-85`), and `bulk_dns` (`tools/bulk_dns.py:71-72`); `MX`/`CNAME`/`NS`/`SOA`/`TXT`/`PTR` answers from `dns` are unfiltered (`tools/dns.py:99-100`). `doh_dns` remains an unfiltered raw Cloudflare DoH channel and must not be cited as proof of internal network topology; the only permitted internal upstream hops are `searxng:8080` and `browser:3000` (`tools/web_search.py:16`, `tools/browser.py:23`, pinned in `start-scanner.sh:67-68`).
