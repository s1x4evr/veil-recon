# Project Context: hermes-infra / scanner

## Architecture & Stack
- Python 3.12 (`/opt/venv` inside `scanner` container), FastMCP (`streamable-http` :8081), stdlib `ThreadingHTTPServer` REST API (:8080, `ScannerAPI/2.0`), SQLite WAL (`/opt/data/scanner/assets.db`, `confirm.db`), Docker Compose, Ubuntu 24.04/26.04, Bash (`start-*.sh`, `bootstrap-networks.sh`), AmneziaWG + Cloudflare WARP (`vpn-gateway`).
- Services on `vpn-gate_vpn-internal` (`172.30.0.0/24`): `vpn-gateway` (.2), `scanner` (.3), `searxng` (.4), `browser` (.10). `scanner` also joins `hermes-scanner` (`172.18.0.0/16`, alias `scanner-api`). All four contour networks (`vpn-gate_vpn-internal`, `vpn-gate_vpn-egress` `172.31.0.0/24`, `hermes-scanner`, `hermes_default` `172.19.0.0/16`) are created by `bash bootstrap-networks.sh` — idempotent, prints `PLAN` / `APPLIED` / `VERIFY`, supports `--check` / `--recreate`. Compose files declare them `external: true`, so `docker compose up` alone fails after `docker network rm`; `vpn-gate_vpn-internal` and `hermes-scanner` must stay `internal: true` (X-01), `hermes_default` is the documented non-internal exception (HM-07).
- Scanner runtime: MCP binds `0.0.0.0:8081` (the only published port), the container-internal REST API binds `127.0.0.1:8080` via `SCANNER_API_HOST` (host-side `127.0.0.1:18080:8080` mapping is commented out, debug-only). VPN env contract: `VPN_API_TOKEN` (required, `:?` in compose), `EXPECTED_VPN_GATEWAY` (tunnel iface), `VPN_GATEWAY_IP` (gateway API address inside the internal net).
- Hermes skills contour: `hermes/data/skills/infrastructure/` — 6 skills (`network-surface-recon`, `recon-triage`, `security-reporting`, `security-audit`, `mcp-server-interaction`, `hermes-selfhost-ops`) + `ORCHESTRATION-MAP.md`.

## Key Files (`scanner/`)
- `scanner_mcp/server.py` — 70 `@mcp.tool()` definitions (sync `def` wrappers over REST API).
- `api/server.py`, `api/jobs.py` — REST API and async job queue (`MAX_QUEUE_SIZE=8`, retention `3600s`).
- `wrappers/executor.py`, `wrappers/limits.py` — single `locks/execution.lock`, `NO_SLOT_TOOLS` (20 MCP tools + internal module `vpn_ctl`), fail-closed `/proc/net/route` VPN check.
- `wrappers/validation.py` — SSRF/IANA/DNS-rebinding blocks, IP pinning (IPv4/IPv6), `validate_path_within` (no symlinks, no `/tmp`).
- `wrappers/storage.py` — EASM SQLite (`assets`, `snapshots`, `events`, `api_cache`); `record_snapshot` uses `preserve_existing=True`.
- `wrappers/confirmation.py` — single-use SQLite tokens `CNF-...` for gated `nmap` profiles and `gateway_switch`/`gateway_rotate`.
- `wrappers/quotas.py` — atomic quotas + upstream error refund + UTC daily reset; service keys must name the **actual** backend (e.g. `xposedornot` for `email_breach_check`, never `hibp`).
- `configs/policy.yaml`, `configs/runbooks/{domain-baseline,delta-watch,ip-triage}.yaml`.
- `tests/test_security_gates.py` — 63 regression security tests (run inside the `scanner` image; the image ships `docker-compose.yml` and `.env.example` so the deploy-config gates are checkable in-container).

## Hard Invariants (Never Break)
1. **Tool contract sync:** Any signature/docstring/parameter change in `scanner_mcp/server.py` or `tools/*.py` must be checked against `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md` and `ORCHESTRATION-MAP.md`.
2. **VPN & SSRF:** Never bypass `check_target`, IP pinning, or `EXPECTED_VPN_GATEWAY` checks. `vpn_ctl` is an internal module name; MCP exposes `gateway_*`. The guards `SKIP_VPN_ROUTE_CHECK` (`wrappers/executor.py`) and `SKIP_VPN_TOKEN_CHECK` (`tools/vpn_ctl.py`) exist **only** for regression tests — they must never appear in `scanner/docker-compose.yml` or `scanner/.env`, and must not be documented as an operator-facing escape hatch.
3. **Filesystem allowlists:** `exiftool` (`/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`) and `gitleaks` (`/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`) must strictly reject symlinks and `/tmp`.
4. **EASM metadata:** `record_snapshot` must never overwrite existing `asset_type`, `ownership` (especially `ignored`), or `lifecycle`.
5. **Secrets hygiene:** Never log raw `usql` passwords, `gitleaks` `Secret` fields, or API keys (`VIRUSTOTAL_API_KEY`, `CENSYS_API_TOKEN`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `URLSCAN_API_KEY`, `ABUSE_CH_API_KEY`).
6. **Report storage:** Case material about real targets (reports, incident write-ups, abuse packages, dumps) lives only in `hermes/data/reports/<YYYY-MM-DD>_<target>/` (in-container `/opt/data/reports/...`), which is git-ignored. Real public IPs, target domains, organization names and the operator's own VPS addresses must never be committed under `hermes/data/skills/` — documentation there uses RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and `example.com` / `example.org`. Legitimate test targets only: `1.1.1.1`, `scanme.nmap.org`, `badssl.com`. Telegram IDs and bot tokens live only in `hermes/data/.env`; `hermes/data/config.yaml` references them as `${env:NAME}`.

## Verification Commands (Definition of Done)
- Syntax & lint: `ruff check scanner/` and `python3 -m py_compile` on modified files.
- Static typing / config lint: `pyright scanner/`, `yamllint -c .yamllint.yaml scanner/docker-compose.yml scanner/configs/policy.yaml`, `shellcheck bootstrap-networks.sh scanner/start-scanner.sh vpn-gateway/start-vpn-gateway.sh`, `hadolint scanner/Dockerfile vpn-gateway/Dockerfile`.
- Security tests (in container): `docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/test_security_gates.py -v`
- Image rebuild uses compose (the image references itself as `scanner-scanner:latest`): `docker compose -f scanner/docker-compose.yml build`, never bare `docker build -t scanner:latest`.
- MCP tool count check: `python3 -c 'import ast; t=ast.parse(open("scanner/scanner_mcp/server.py").read()); print(sum(1 for n in ast.walk(t) if isinstance(n, ast.FunctionDef) and any("tool" in ast.dump(d) for d in n.decorator_list)))'` (expected: `70`).
