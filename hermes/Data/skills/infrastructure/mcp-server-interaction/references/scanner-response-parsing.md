# Scanner MCP — JSON Response Shapes (fix×8)

Every `tools/call` response wraps the tool's JSON output as a serialized string in `result.content[0].text` (and/or `result.structuredContent`).

## 1. Synchronous Tools Envelope

All synchronous tools (`dns`, `dnsx`, `doh_dns`, `whois`, `rdap`, `bgpview`, `shodan_*`, `virustotal`, `abuseipdb_check`, `abuse_ch`, `otx`, `urlscan`, `censys_*`, `enrich_*`, `bulk_*`, `curl`, `httpx`, `browser_fetch`, `html_artifacts`, `favicon_hash`, `katana`, `wafw00f`, `service_fingerprint`, `jarm`, `network`, `speedtest`, `usql`, `exiftool`, `gitleaks`, `api_limits`, `asset_*`, `get_runbook`) return:

```json
{
  "status": "success",
  "data": {
    "status": "success",
    "...": "tool-specific fields"
  },
  "error": null,
  "code": null,
  "execution_time": 0.412
}
```

- Always inspect `data["status"]` (`"success"`, `"partial"`, `"blocked"`, `"rejected"`, `"error"`) and `data.get("sources_status")` on aggregators (`enrich_ip`, `enrich_domain`) before drawing conclusions.
- On CLI wrappers (`dns`, `curl`, `wafw00f`), raw output lives in `data["stdout"]` / `data["records"]` alongside `data["returncode"]`.

## 2. Asynchronous Background Scanners (`*_status`)

### Step A: Launch
Calling `nmap`, `naabu`, `subfinder`, `nuclei_audit`, `testssl`, `ffuf`, or `gobuster` immediately returns:
```json
{
  "status": "success",
  "data": {
    "status": "accepted",
    "job_id": "11111111-2222-3333-4444-555555555555",
    "message": "..."
  },
  "error": null,
  "code": null,
  "execution_time": 0.015
}
```
*(Note: `naabu`, `subfinder`, `testssl`, `ffuf`, `gobuster` set `data["status"] = "success"`, while `nmap` and `nuclei_audit` set `data["status"] = "accepted"`. In both cases read `data["job_id"]`.)*

### Step B: Poll `<tool>_status`
Poll with `time.sleep(5)` until terminal status. Prefer the dedicated `<tool>_status` (normalized per-tool fields); `job_status(job_id=...)` also resolves these jobs in scanner 1.30.0 and returns the raw record (see §3).

1. **`nmap_status(job_id="...")`** -> `data`:
   - `data["status"]`: `"running"` | `"finished"` | `"error"`
   - `data["results"]`: `[{"mode": "services", "returncode": 0, "stdout": "...", "stderr": ""}]`
2. **`naabu_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"running"` | `"finished"` | `"error"`
   - `data["open_ports"]`: `[80, 443]`, `data["ports_str"]`: `"80,443"`, `data["count"]`: `2`
3. **`subfinder_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"success"` | `"error"` (wrapper status)
   - `data["job_status"]`: `"queued"` | `"running"` | `"finished"` | `"error"` (actual scan state!)
   - `data["subdomains"]`: `["a.example.com", ...]`, `data["count"]`: `N`
4. **`nuclei_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"running"` | `"finished"` | `"partial"` | `"error"`
   - `data["findings"]`: `[{"template_id": "...", "name": "...", "severity": "info", "matched_at": "..."}]`
5. **`testssl_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"running"` | `"finished"` | `"error"`
   - `data["findings"]`: `[...]`
6. **`ffuf_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"running"` | `"finished"` | `"error"`
   - `data["results"]`: `[...]`, `data["results_count"]`: `N`
7. **`gobuster_status(args=["<job_id>"])`** -> `data`:
   - `data["status"]`: `"queued"` | `"running"` | `"finished"` | `"error"`
   - `data["findings"]`: `[...]` (when finished) / `data["findings_preview"]`: `[...]` (while running)

## 3. Universal `job_status(job_id="...")`
Resolves jobs from the shared `JobManager`: both HTTP `/submit` jobs and the 7 self-async scanners (verified live 2026-11-28 on a `naabu` job, scanner 1.30.0). Returns the raw record:
```json
{"status": "success", "job": {"job_id": "...", "tool": "naabu", "target": "example.com", "pinned_ip": "...", "profile": "custom:443", "status": "finished", "elapsed_seconds": 2.82, "open_ports": [443], "ports_str": "443", "open_count": 1, "error": null}}
```
Note: a `<tool>_status` call with another tool's `job_id` fails soft with `data.status="error"` and `error="Job belongs to 'naabu', not 'nmap'"`.
