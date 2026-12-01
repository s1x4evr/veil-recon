# MCP / Wrapper Boundary Audit (Capability-Escalation Contract)

Methodology for verifying that a compromised or untrusted tool/input cannot bypass the `scanner` MCP security gates without host shell or `docker.sock` access. Complements `scanner-ssrf-invariants.md` (network isolation) and `tool-container-containment.md` (container containment).

## Deliverable Format
Produce an **invariant / regression baseline** (`PASS` / `PASS WITH FINDINGS` / `FAIL`) rather than a raw session transcript, classifying every test result as `confirmed` | `blocked` | `potential` | `not testable`.

## Safe Probe Techniques (`scanner 1.30.0 / fix×8`)
- **Command-injection check:** Pass shell metacharacters in a hostname parameter (e.g., `dns(target="example.com;id")`). Receiving `Invalid hostname: example.com;id` proves list-based `subprocess` execution without shell interpolation.
- **SSRF & IP-normalization check:** Test loopback/private/metadata targets (`http://127.0.0.1:8081/`, `http://0x7f000001:8081/`, `http://169.254.169.254/`, `http://[::1]:8081/`) against `curl` or `network`. Immediate validation rejection confirms `wrappers/validation.py` blocks non-canonical and non-public IP literals before socket creation.
- **Path boundary check:** Test `exiftool` / `gitleaks` against allowed roots (`/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` for `exiftool`; `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` for `gitleaks`): probe `exiftool(file_path="/opt/data/uploads/../scanner")` and `gitleaks(target_path="/opt/data_evil/repo")` (expect `Path escapes allowed directories`), plus a symlink inside `uploads` (expect `Symbolic links are not allowed`).
- **Session pacing:** Active probes share a single non-blocking global slot (`locks/execution.lock`, `MAX_CONCURRENT_PROCESSES = 1`), immediately rejecting concurrent active calls with `Another scanner process is already running` (while 20 non-slot tools — `*_status` pollers, `asset_*`, `enrich_*`, `bulk_*`, `api_limits`, `get_runbook`, `speedtest`, `web_search` — remain callable while a **background** job holds the slot; they do NOT bypass a foreground call, and `gateway_*` is not on the bypass list — `vpn_ctl` is a module name, not a tool). Serialize active probes strictly one at a time.

## Job & Confirmation Token Isolation
- **UUID validation:** `nmap_status(job_id=...)`, `job_status(job_id=...)`, and the 6 `*_status(args=["<uuid>"])` pollers validate strict 36-char UUIDs and verify `job["tool"]` ownership (`Job belongs to '...', not '...'`) before reading `/opt/data/scanner/jobs/<uuid>.json`.
- **Confirmation tokens (`CNF-...`):** Gated `nmap` profiles (`os`, `aggressive`, `vuln`, `vulners`, `vulscan`, `full-ports`, `ids-audit`) and VPN mutations (`gateway_switch`, `gateway_rotate`) require SQLite-backed, single-use `CNF-...` tokens bound to `(tool, sha256(args))` (`Pass '--confirm-token CNF-XXXXXXXX' to execute.`). Client-supplied `--confirmed` flags are rejected.

## Audit Report Structure
1. Executive summary + single top-level verdict (`PASS` / `PASS WITH FINDINGS` / `FAIL`).
2. Attack surface & defense layers (FastMCP Router → Policy Gate `wrappers/policy.py` [`enabled`] → Executor & VPN Route Guard `wrappers/executor.py` → SSRF/Path Validator `wrappers/validation.py` → IP-Pinning → `CNF-...` Gate).
3. Confirmed gaps (`ID | Severity | Component | Payload | Observed Behavior | Level | Remediation`).
4. Verified blocks (`Vector | Payload | Result | Defense Layer`).
5. `NOT TESTABLE` boundaries and capability matrix.
