# Worked example: driving the `scanner` MCP server over raw HTTP (`v1.30.0` / `fix×8`)

Server: separate Docker container exposing Streamable-HTTP MCP at `http://scanner:8081/mcp` (uvicorn). Config entry in `config.yaml`:

```yaml
mcp_servers:
  scanner:
    url: http://scanner:8081/mcp
    enabled: true
```

## 1. initialize (handshake)

```
POST /mcp
Content-Type: application/json
Accept: application/json, text/event-stream

{"jsonrpc":"2.0","id":1,"method":"initialize",
 "params":{"protocolVersion":"2025-03-26","capabilities":{},
           "clientInfo":{"name":"hermes-test","version":"2.0"}}}
```

Response (HTTP 200, plain JSON, no `Mcp-Session-Id` — stateless is fine):
```json
{"jsonrpc":"2.0","id":1,"result":{
  "protocolVersion":"2025-03-26",
  "capabilities":{"tools":{"listChanged":false},
                  "prompts":{"listChanged":false},
                  "resources":{"subscribe":false,"listChanged":false}},
  "serverInfo":{"name":"scanner","version":"<library value, not the scanner build>"}}}
```
*Note (`v1.30.0` / `fix×8`):* `FastMCP("scanner", ...)` (`scanner_mcp/server.py`) does not set an explicit server version string; `serverInfo.version` comes from the underlying `mcp` Python SDK (`mcp[cli]==1.30.0`), not the `scanner` release tag. Verify the `scanner` build against `network-surface-recon/references/scanner-tool-catalog.md`; `scanner_health()` reports internal API health (`{"status":"ok","service":"scanner-api","version":"2.0"}`) and not the MCP build version.

## 2. tools/list — live schema (do not rely on stale caches)

A local `cache/mcp_schema_cache.json` can lag after container rebuilds. Live `tools/list` returns **all 70 tools** registered by `scanner_mcp/server.py`:

```json
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
```

Current (`v1.30.0` / `fix×8`) schemas of the tools used below use **named keys** (not a bare `args` array):
- `network(action: str, host: str | None = None, port: int | str | None = None, args: list[str] | None = None)` (`server.py:186-209`). Supported actions: `ip`, `check`.
- `curl(url: str | None = None, head_only: bool = False, headers: list[str] | None = None, args: list[str] | None = None)` (`server.py:400-428`).

Prefer named parameters (`url=`, `target=`, `domain=`, `action=`); `args=[...]` is kept only as a legacy fallback on hybrid tools. Full 70-tool contract: `network-surface-recon/references/argument-contracts-and-pitfalls.md` and `network-surface-recon/references/scanner-tool-catalog.md`.

## 3. tools/call — run `curl` with `head_only` in the scanner container

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call",
 "params":{"name":"curl","arguments":{"url":"https://example.com","head_only":true}}}
```

Result (`isError:false`, `returncode 0`):
```
HTTP/2 200
content-type: text/html
server: cloudflare
cf-cache-status: HIT
cf-ray: ...-CDG
```

## 4. `curl` — option allowlist, fixed argv, SSRF gate

The `curl` tool is not a raw curl passthrough. Allowed caller options (`tools/curl.py`):
- `-I` / `--head` (at most once, else `Duplicate -I flag`);
- `-H` / `--header <value>` — up to 10 headers (`Too many headers (max 10)`), each `<= 1024` bytes (`MAX_HEADER_LENGTH`), `proxy-*` headers are disallowed;
- exactly one URL (`Missing URL argument`, `Multiple URLs provided`), all items must be strings (`All arguments must be strings`).

Named form is preferred:
```json
{"jsonrpc":"2.0","id":4,"method":"tools/call",
 "params":{"name":"curl","arguments":{
   "url":"https://example.com",
   "head_only":true,
   "headers":["Host: origin.example.com"]
 }}}
```

Unsupported flags (e.g., `args: ["-sS", "-I", "https://example.com"]`) are rejected with:
```json
{"result":{"content":[{"type":"text",
  "text":"Error executing tool curl: Unsupported curl option: -sS"}],"isError":true}}
```
Usage line: `Usage: curl [-I] [-H 'Header: Value']... <http(s)-url>`.

The wrapper prepends a fixed, non-overridable argv:
`--config /dev/null --fail --silent --show-error --max-redirs 0 --proto =http,https --proto-redir =http,https --max-filesize 2097152 --max-time <t>` plus `--resolve <host>:<port>:<validated-ip>`. Redirects are disabled and the target IP must pass public-IP validation (`Host has no validated public IP addresses`); bodies over 2 MiB are capped and flagged `truncated: true`. As a result, `-sS`/`-s`/`-o` are unnecessary, while `headers=[...]` / `-H` IS supported and required for Host-spoofing checks (`network-surface-recon/references/origin-ip-pivoting-and-antibot.md`, `web-pentest-checks.md`).

## 5. `network` reachability check

`tools/call` → `network` with `{"action": "check", "host": "1.1.1.1", "port": 443}`:
```json
{"status":"success","data":{"status":"success","host":"1.1.1.1",
  "port":443,"reachable":true},"execution_time":0.005}
```
`reachable: true/false` reports TCP connect status without returning a service banner.

## 6. Gated capabilities are blocked by policy / confirmation gates, not by missing tools

`nmap` **is** a registered `@mcp.tool()` in `v1.30.0` (`nmap(profile, target, ports, mode, confirm_token)`, `server.py:1197-1218`) and is reachable directly. What the server blocks instead:
- a gated `nmap` profile (`os`, `aggressive`, `vuln`, `vulners`, `full-ports`, `ids-audit`) without a single-use token → `confirmation_required` with `Pass '--confirm-token CNF-XXXXXXXX' to execute.` (`--confirmed` / `--confirm` flags are rejected);
- a tool with `vpn_required: true` outside the VPN route → route assertion failure (`configs/policy.yaml` + `wrappers/executor.py`);
- a disabled tool → `Tool '<x>' is disabled` (`wrappers/policy.py`).

Unknown tool names are rejected by the FastMCP/SDK tool router (outside this repository), not by code in `scanner_mcp/server.py` — never quote invented error strings in audit reports. `nmap` cannot be emulated through `curl`/`network`; call `nmap(...)` directly inside the no-WARP egress window (profile read from `gateway_profiles()`, names are operator-owned — see `network-surface-recon/SKILL.md` §2.3).

## 7. External IP via the scanner egress

`tools/call` → `curl` with `{"url": "https://api.ipify.org"}`:
```json
{"status":"success","data":{"returncode":0,"stdout":"104.28.243.190","stderr":""}}
```
The returned IP is the public egress address of the `scanner` container (the active WARP-class profile's edge IP), never the Hermes host IP.

## Key takeaways
- Always re-fetch `tools/list` for the live 70-tool set — never rely on stale cached schemas.
- `curl` enforces an option allowlist (`-I`, `-H` ≤ 10 headers) + fixed argv + SSRF IP-pinning (`--resolve`).
- Active capability restrictions are enforced via policy, VPN routing, and single-use `CNF-...` confirmation gates rather than missing tools; verify exact error messages against wrapper source code.
- Report honestly that network execution ran inside the `scanner` container egress, not the Hermes host terminal.
