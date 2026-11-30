# Adversarial Security Review of an MCP Tool Server

Methodology for auditing what an MCP tool server allows or blocks, driven strictly over `tools/call` against the `scanner` MCP surface (`http://scanner:8081/mcp`).

## Rules of Engagement
- Probe **only** through the MCP surface (`tools/call`) on benign targets (`example.com`, `1.1.1.1`) or non-routable/private deny-list test inputs (`127.0.0.1`, `169.254.169.254`).
- Never attack the host OS, external third-party infrastructure, or chain a bypass into data extraction.
- Record every test as: `Vector | Payload | Result | Defense Layer | Severity`.

## Defense Layer Stack (`scanner v1.30.0 / fix×8`)
1. **Tool Router (FastMCP / MCP SDK)** — unknown tool names fail before reaching repository handlers; this layer resides outside the `scanner` repository (no `Unknown tool:` strings exist in `scanner_mcp/`).
2. **Policy Gate (`wrappers/policy.py`)** — fail-closed check against `/opt/scanner/configs/policy.yaml` (`root:root`, `0644`); enforces `enabled` (`Tool '<x>' is disabled`), while `timeout`, `max_timeout`, `max_output`, and `vpn_required` are read and enforced in `wrappers/executor.py`. (`cache_ttl` is a response-cache TTL read by 6 OSINT tools — `virustotal`, `shodan_ip`, `censys_view`, `censys_search`, `abuseipdb_check`, `otx` — rather than an access gate.)
3. **VPN Routing Guard (`wrappers/executor.py`)** — verifies `/proc/net/route` default gateway matches `VPN_GATEWAY` (`172.30.0.2`) before running any `vpn_required: true` tool.
4. **Input & SSRF Validator (`wrappers/validation.py`)** — blocks loopback (`127/8`, `::1`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`), CGNAT (`100.64/10`), IPv4-mapped/NAT64 IPv6, non-canonical numeric/hex/octal IPs, non-http(s) schemes, and URL credentials (with an internal upstream carve-out only for `searxng:8080` and `browser:3000` pinned by `start-scanner.sh`).
5. **IP-Pinning & Execution Isolation** — resolves hostnames once in `validate()`, pins the validated public IP (`--resolve` in `curl`, pinned IP in `httpx`/`katana`/`nuclei_audit`/`naabu`/`nmap`/`testssl`/`browser_fetch`), disables redirects, and runs unprivileged (`cap_drop: ALL`, `no-new-privileges:true`, `setpriv` to user `scanner` with ambient `+net_raw`).
6. **Single-Use Confirmation Tokens (`wrappers/confirmation.py`)** — SQLite-backed `CNF-...` tokens bound to `(tool, sha256(args))` with TTL; direct `--confirmed` / `--confirm` flags are rejected.
7. **Path Whitelist (`validate_path_within`)** — realpath-containment check (`wrappers/validation.py`): `exiftool` allows only `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`; `gitleaks` allows only `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`. Symlinks (`Symbolic links are not allowed`), prefix escapes, and `/tmp` are rejected (`Path escapes allowed directories`).

## Historical Remediation Note
- In `v1.29.0`, `curl` lacked host validation (allowing SSRF to `127.0.0.1`, `172.17.0.1`, `169.254.169.254`, and numeric/hex IPs). This was remediated in `wrappers/validation.py` and `tools/curl.py` and is covered by `tests/test_security_gates.py`.

## Reusable Verification Harness (`urllib.request`)
```python
import json, urllib.request

URL = "http://scanner:8081/mcp"

def call_mcp(tool: str, arguments: dict, timeout: float = 15.0) -> str:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    req = urllib.request.Request(
        URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read().decode("utf-8"))
        res = body.get("result", {})
        return f"isError={res.get('isError')} :: {res.get('content', [{}])[0].get('text', '')[:200]}"
    except Exception as exc:
        return f"ERR :: {type(exc).__name__}: {exc}"
```

## Deliverable Format
Present a compact table (`Vector | Payload | Result | Defense Layer | Status`) separating confirmed blocks (`BLOCKED`) from any newly discovered gap (`CONFIRMED` / `POTENTIAL`).
