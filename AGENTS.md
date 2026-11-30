# Project Context: hermes-infra / scanner

## Architecture & Stack
- Python 3.12 (`/opt/venv` inside `scanner` container), FastMCP (`streamable-http` :8081), stdlib `ThreadingHTTPServer` REST API (:8080, `ScannerAPI/2.0`), SQLite WAL (`/opt/data/scanner/assets.db`, `confirm.db`), Docker Compose, Ubuntu 24.04/26.04, Bash (`start-*.sh`), AmneziaWG + Cloudflare WARP (`vpn-gateway`).
- Services on `vpn-gate_vpn-internal` (`172.30.0.0/24`): `vpn-gateway` (.2), `scanner` (.3), `searxng` (.4), `browser` (.10).
- Hermes skills contour: `data/skills/infrastructure/` — 6 skills (`network-surface-recon`, `recon-triage`, `security-reporting`, `security-audit`, `mcp-server-interaction`, `hermes-selfhost-ops`) + `ORCHESTRATION-MAP.md`.

## Key Files (`scanner/`)
- `scanner_mcp/server.py` — 70 `@mcp.tool()` definitions (sync `def` wrappers over REST API).
- `api/server.py`, `api/jobs.py` — REST API and async job queue (`MAX_QUEUE_SIZE=8`, retention `3600s`).
- `wrappers/executor.py`, `wrappers/limits.py` — single `locks/execution.lock`, `NO_SLOT_TOOLS` (20 MCP tools + internal module `vpn_ctl`), fail-closed `/proc/net/route` VPN check.
- `wrappers/validation.py` — SSRF/IANA/DNS-rebinding blocks, IP pinning (IPv4/IPv6), `validate_path_within` (no symlinks, no `/tmp`).
- `wrappers/storage.py` — EASM SQLite (`assets`, `snapshots`, `events`, `api_cache`); `record_snapshot` uses `preserve_existing=True`.
- `wrappers/confirmation.py` — single-use SQLite tokens `CNF-...` for gated `nmap` profiles and `gateway_switch`/`gateway_rotate`.
- `wrappers/quotas.py` — atomic quotas + upstream error refund + UTC daily reset.
- `configs/policy.yaml`, `configs/runbooks/{domain-baseline,delta-watch,ip-triage}.yaml`.
- `tests/test_security_gates.py` — 51 regression security tests.

## Hard Invariants (Never Break)
1. **Tool contract sync:** Any signature/docstring/parameter change in `scanner_mcp/server.py` or `tools/*.py` must be checked against `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md` and `ORCHESTRATION-MAP.md`.
2. **VPN & SSRF:** Never bypass `check_target`, IP pinning, or `EXPECTED_VPN_GATEWAY` checks. `vpn_ctl` is an internal module name; MCP exposes `gateway_*`.
3. **Filesystem allowlists:** `exiftool` (`/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`) and `gitleaks` (`/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`) must strictly reject symlinks and `/tmp`.
4. **EASM metadata:** `record_snapshot` must never overwrite existing `asset_type`, `ownership` (especially `ignored`), or `lifecycle`.
5. **Secrets hygiene:** Never log raw `usql` passwords, `gitleaks` `Secret` fields, or API keys (`VIRUSTOTAL_API_KEY`, `CENSYS_API_TOKEN`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `URLSCAN_API_KEY`, `ABUSE_CH_API_KEY`).

## Verification Commands (Definition of Done)
- Syntax & lint: `ruff check scanner/` and `python3 -m py_compile` on modified files.
- Security tests (in container): `docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/test_security_gates.py -v`
- MCP tool count check: `python3 -c 'import ast; t=ast.parse(open("scanner/scanner_mcp/server.py").read()); print(sum(1 for n in ast.walk(t) if isinstance(n, ast.FunctionDef) and any("tool" in ast.dump(d) for d in n.decorator_list)))'` (expected: `70`).
