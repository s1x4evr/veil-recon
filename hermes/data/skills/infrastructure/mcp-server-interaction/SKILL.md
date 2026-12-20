---
name: mcp-server-interaction
description: Drive Scanner MCP tools over raw HTTP/JSON-RPC when not loaded in session, inspect schemas, and parse responses.
version: 2.1.1
author: hermes-curator
license: MIT
---

# MCP Server Interaction over Raw HTTP/JSON-RPC

**Orchestration map:** `../ORCHESTRATION-MAP.md` — маршрутизация запросов, границы ответственности и единые шкалы (§4 п.2, §5).


## When to Use
Use when the user points you at the `scanner` MCP server (`http://scanner:8081/mcp`) and asks to run one of its 76 `@mcp.tool()` tools, but the tool is not auto-loaded into the current session's tool registry. Streamable HTTP transport uses plain JSON-RPC 2.0 over `POST`, so Python `urllib.request` is sufficient.

Also use for:
- Discovering live tool schemas via `tools/list` when the client index lags after a container rebuild.
- Checking MCP endpoint health or troubleshooting `mcp_servers` in `config.yaml`.
- Running an authorized adversarial boundary review of the MCP wrapper (`references/adversarial-mcp-review.md`).

## Steps

1. **Handshake (`initialize`)** — always send `Accept: application/json, text/event-stream` (omitting `text/event-stream` triggers HTTP `406 Not Acceptable`):
   ```python
   import json, urllib.request

   URL = "http://scanner:8081/mcp"

   def post_mcp(payload: dict, timeout: float = 30.0) -> dict:
       data = json.dumps(payload).encode("utf-8")
       headers = {
           "Content-Type": "application/json",
           "Accept": "application/json, text/event-stream",
       }
       req = urllib.request.Request(URL, data=data, headers=headers, method="POST")
       with urllib.request.urlopen(req, timeout=timeout) as resp:
           raw = resp.read().decode("utf-8")
       for line in raw.splitlines():
           if line.startswith("data: "):
               return json.loads(line[6:])
       return json.loads(raw)

   init_res = post_mcp({
       "jsonrpc": "2.0",
       "id": 1,
       "method": "initialize",
       "params": {
           "protocolVersion": "2025-03-26",
           "capabilities": {},
           "clientInfo": {"name": "hermes-probe", "version": "2.0"},
       },
   })
   ```

2. **Discover live tools and exact `inputSchema` (`tools/list`)** — do not rely on stale local caches:
   ```python
   tools_res = post_mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
   for t in tools_res["result"]["tools"]:
       print(t["name"], "->", list(t.get("inputSchema", {}).get("properties", {}).keys()))
   ```

3. **Invoke a tool (`tools/call`)** — match `arguments` strictly to `inputSchema`:
   ```python
   call_res = post_mcp({
       "jsonrpc": "2.0",
       "id": 3,
       "method": "tools/call",
       "params": {
           "name": "curl",
           "arguments": {"url": "https://example.com", "head_only": True, "headers": ["Host: origin.example.com"]},
       },
   }, timeout=45.0)
   text_out = call_res["result"]["content"][0]["text"]
   payload = json.loads(text_out)
   ```

## Critical Contracts & Pitfalls (`v1.30.0`)

- **Single execution slot (`locks/execution.lock`):** Active probes (`nmap`, `httpx`, `curl`, `dns`, `naabu`, `gobuster`, `ffuf`, `nuclei_audit`, `testssl`, `subfinder`, etc.) acquire a single global non-blocking lock (`MAX_CONCURRENT_PROCESSES = 1`). Firing a second active call while a scan is running fails immediately with `"Another scanner process is already running"` (no retry loop or server cooldown; stale locks are broken automatically after `effective_timeout + 15s`). **24 non-slot tools** (`wrappers/executor.py: NO_SLOT_TOOLS`): `nmap_status`, `naabu_status`, `subfinder_status`, `nuclei_status`, `testssl_status`, `ffuf_status`, `gobuster_status`, `asset_manage`, `asset_snapshot`, `asset_diff`, `graph_upsert`, `graph_query`, `graph_diff`, `get_runbook`, `enrich_ip`, `enrich_domain`, `enrich_cve`, `cve_enrich`, `bulk_ip`, `bulk_dns`, `api_limits`, `speedtest`, `web_search`, **`vpn_ctl`**. They bypass the lock while a long **background** job runs; during a **foreground** call the queue is shared and they wait too.
  - **`gateway_*` are non-slot.** The MCP family dispatches into the internal module `vpn_ctl`, which is in `NO_SLOT_TOOLS`. Live check: `vpn_ctl status` returned in **0.03 s** while a foreground `whois` held the queue. Earlier notes claiming `gateway_*` wait behind a foreground call are superseded — still schedule gateway switches outside an active scan window, because the `vpn-gateway` daemon itself is busy while switching.
  - `vpn_ctl` is a module/policy key, never an MCP tool name; the published family is `gateway_status` / `gateway_profiles` / `gateway_switch` / `gateway_rotate` / `gateway_check`. Internally `gateway_profiles` maps to the `list` action — `profiles` is not a valid `vpn_ctl` action.
- **Background jobs vs `job_status`:**
  - The 7 self-async scanners (`nmap`, `naabu`, `subfinder`, `nuclei_audit`, `testssl`, `ffuf`, `gobuster`) write state to `/opt/data/scanner/jobs/<job_id>.json`. Poll them via their dedicated `<tool>_status` tool for normalized per-tool fields. `job_status(job_id=...)` also resolves these same jobs and returns the raw job record (`tool`, `target`, `status`, `open_ports`, `elapsed_seconds`, `error`) — use it only as a fallback/raw cross-check.
  - **Argument shape difference:** `nmap_status(job_id="<uuid>")` and `job_status(job_id="<uuid>")` take top-level `job_id`; the other 6 status tools (`naabu_status`, `subfinder_status`, `nuclei_status`, `testssl_status`, `ffuf_status`, `gobuster_status`) take `args=["<uuid>"]`.
- **`nmap` argument shape & confirmation gate:**
  - `nmap` accepts named parameters only: `{"profile": "...", "target": "...", "ports": "...", "mode": "...", "confirm_token": "..."}`.
  - Non-gated profiles: `quick`, `services`, `default`, `safe`, `http`, `mail`, `ftp`.
  - Gated profiles (`os`, `aggressive`, `vuln`, `vulners`, `full-ports`, `ids-audit`) and VPN mutations (`gateway_switch`, `gateway_rotate`) require explicit operator consent **before** requesting a single-use `CNF-...` token, and the egress must be switched to the no-WARP profile for `nmap` runs.
- **Single-target & DNS constraints:** `httpx` accepts one target host per call; `dns` accepts one record type per call (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`, `PTR`). `doh_dns` supports `A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CNAME` — always trust the raw `records` array over derived `notes`, and remember `doh_dns` performs no post-resolution filtering of private IPs (cross-verify via `dns`/`dnsx`).
- **Shared filesystem boundary (`validate_path_within`):** `exiftool(file_path=...)` and `gitleaks(target_path=...)` execute inside the `scanner` container with strict realpath allowlists: `exiftool` allows only `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`; `gitleaks` allows only `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`. Symlinks are rejected (`Symbolic links are not allowed`), and `/tmp` or `/opt/data/audit/...` are **NOT** allowed (`Path escapes allowed directories`). Place host artifacts under `./data/uploads/...` → `/opt/data/uploads/...`.
- **OPSEC boundary:** Never bypass `scanner` by probing external targets directly from the Hermes host shell.
- **Empty output is not a negative result.** Every CLI wrapper can fail while still printing something. Before publishing a negative verdict, read `status`, `returncode` and the error fields: `httpx`/`katana` return `status: error` + `errors[]`; `wafw00f` returns `status: error` when the target is down (`Site <host> appears to be down` in stderr); `web_search` returns `status: partial` + `unresponsive_engines`; `browser_fetch` returns `status: error` for `http_status >= 400` (real target code comes from the Browserless `X-Response-Code` header) and keeps `http_status`/`title`/`html_preview` for diagnosis; `testssl` returns `status: error` with `preflight.hexdump: "missing"` when the image lacks `hexdump`. Map such cases to **`NOT TESTABLE`**, never to `clean`/`none`/`closed`. Full table: `../network-surface-recon/references/scanner-tool-catalog.md` §9.
- **Quota keys name the real backend.** `email_breach_check` is served by **XposedOrNot**, so its quota in `api_limits` is `xposedornot` — not `hibp`. Same rule for `abuse_ch`. A quota key that names a protocol rather than the backend silently reads the wrong counter.
- **`gitleaks` mode is chosen by the tool:** `scan_mode: "git"` for a git work tree, otherwise `"dir"`. If the `git` mode fails (repo permissions, not a work tree), the tool rescans the working tree in `dir` mode and adds `fallback_reason` — that field must be carried into the report. Findings are `--redact`ed; never copy the `Secret` field into a report.

## Reference Files
- `references/scanner-response-parsing.md` — exact JSON response envelopes for sync tools and all 7 async `*_status` tools.
- `references/scanner-nmap.md` — `nmap` profile grammar, `-Pn` support, `CNF-...` confirmation flow, and `no_WARP` egress rule.
- `references/scanner-worked-example.md` — worked HTTP/JSON-RPC transcript and contract rules for `scanner v1.30.0`.
- `references/adversarial-mcp-review.md` — layered security review methodology for testing MCP wrappers.
- `../network-surface-recon/references/service-attribution-and-triage.md` — multi-layer fingerprinting of ambiguous open ports via `scanner` MCP (§2).
