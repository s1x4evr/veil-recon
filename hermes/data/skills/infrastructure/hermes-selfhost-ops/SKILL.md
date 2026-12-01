---
name: hermes-selfhost-ops
description: Extend a self-hosted Hermes Agent VPS deployment.
version: 1.1.0
author: hermes
license: MIT
metadata:
  hermes:
    tags: [hermes, vps, docker, diagnosis, selfhost, ops, infrastructure]
    related_skills: [hermes-agent, container-sandbox-recon, mcp-server-interaction]
---

# Hermes Self-Host Ops

**Orchestration map:** `../ORCHESTRATION-MAP.md` — маршрутизация запросов, границы ответственности и единые шкалы (§4 п.2, §5).


## When to Use
- User asks to check/verify their Hermes Agent VPS install (`hermes doctor`, config health, "всё ли штатно").
- Doctor reported warnings and you must explain which are real issues vs. optional integrations.
- Enabling web-search or other providers, or explaining Skills Hub.
- Any pip install / npm audit-fix into a Hermes venv that may be root-owned.

Ops/diagnostics for a Hermes Agent deployed on its own VPS (as opposed to the bundled `hermes-agent` skill, which covers using/configuring Hermes itself). This governs the *deployment*: where binaries live, how to health-check, and which changes the agent can make vs. which require root.

## Deployment layout (this contour — compose deploy, not plain `docker run`)

- Host repo directory `hermes/`: `docker-compose.yml` + `data/` (HERMES_HOME, bind-mounted to `/opt/data`). **The directory is lowercase `data/`** — older snapshots/exports may show `Data/`; on this host it is `hermes/data/`.
- **Env/secrets: `hermes/data/.env`** (`env_file`, HM-02: without it `docker compose config` fails and the agent starts without provider keys; template `hermes/data/.env.example`). Never print its contents; check presence/permissions only.
- Image `nousresearch/hermes-agent:latest`, `HERMES_UID/HERMES_GID=10000`.
- **Capabilities (HM-08):** `cap_drop: ALL` + `cap_add: [CHOWN, SETUID, SETGID, FOWNER, DAC_OVERRIDE]` — the image starts as root and s6-overlay `stage2-hook.sh` does UID/GID remap (`usermod`/`groupmod`) and `chown /opt/data`, so a full `cap_drop: ALL` breaks boot; only this minimal set is kept. Plus `security_opt: no-new-privileges:true`.
- **Limits (HM-08, mandatory):** `mem_limit: 2g`, `cpus: 2.0`, `pids_limit: 512` — the image is ~4.66 GB with full terminal access; without limits one agent can consume the node (4 more containers live on the host).
- **Healthcheck:** `pgrep -f 'hermes_cl[i].main'` — `hermes gateway status` returns rc=0 even when the gateway is NOT running, so process check is the only reliable probe; the bracket in the pattern stops `pgrep` from matching the healthcheck's own `sh -c` line (naive patterns report "healthy" forever).
- **Volumes:** `./data:/opt/data` plus the external named volume `osint-uploads:/opt/data/uploads` (HM-05) — one and the same volume is mounted into `scanner` at the same path; `exiftool`/`gitleaks` in the scanner only see paths inside it (allowlist in `wrappers/validation.py`). The volume is created by `bootstrap-networks.sh` with mode `1777` (Hermes uid 10000 ↔ scanner uid 1001 must both write).
- **Networks:** `hermes_default` (external, deliberately NOT internal — HM-07 documented exception: the agent needs direct egress to LLM APIs and Telegram Bot API; `gw_priority: 100`) + `hermes-scanner` (internal, `gw_priority: 0` → gateway `172.30.0.2`; all target probing goes through MCP `scanner` only).
- **Network bootstrap:** all contour networks are `external: true` and created by `bash bootstrap-networks.sh` (idempotent; `--check` / `--recreate`; prints `PLAN`/`APPLIED`/`VERIFY`). The script also installs the host `DOCKER-USER` bridge-local rules for the router network. **These iptables rules do NOT survive a host reboot** — after a reboot re-run `bootstrap-networks.sh` (or the operator's `osint-networks.service` systemd unit, if installed) before `docker compose up`; `docker compose up` alone fails because the networks are external.
- Compose upgrade path for this deploy: `docker compose pull && docker compose up -d --force-recreate` (see `references/upgrade-0225-to-0232.md` for the recorded recipe with same-flags/volume verification and restart-based rollback).

## Key locations (VPS install)

- CLI binary: `/opt/hermes/bin/hermes` (also `/opt/hermes/.venv/bin/hermes`)
- Venv python: `/opt/hermes/.venv/bin/python`
- Config: `$HERMES_HOME/config.yaml` (HERMES_HOME usually `/opt/data`)
- Env/secrets: `$HERMES_HOME/.env`
- `~/.local/bin` may not be on PATH; `hermes` resolves via `/opt/hermes/bin`

## Health-check workflow

1. **`hermes doctor`** — full static check (config version, env, SSL, filesystem, DB, s6/gateway, toolset availability). Output ends with a numbered "issues to address" list.
2. **`hermes doctor --fix`** — auto-fixes only what the agent *can* fix (e.g. creates the `~/.local/bin/hermes` symlink). It does NOT upgrade npm deps or install packages. Run in background with `notify_on_complete`; it makes real network calls.
3. **`hermes doctor --live`** — bounded real-call probes per configured tool backend (Firecrawl/FAL/browser/MCP/TTS/STT).
4. **Verify provider connectivity directly** (fast, no wizard):
   ```bash
   key=$(grep -m1 '^OPENROUTER_API_KEY=' "$HERMES_HOME/.env" | cut -d= -f2)
   curl -s -o /dev/null -w '%{http_code}' -m 15 https://openrouter.ai/api/v1/models -H "Authorization: Bearer $key"
   ```
   HTTP 200 = key + endpoint good.
5. **Verify MCP** (e.g. Scanner) via its health tool (`mcp__scanner__scanner_health`).

## What `doctor` warnings actually mean

- Many "⚠" lines are **optional integrations missing keys/deps**, NOT breakage: `vision`, `video`, `image_gen`, `spotify`, `homeassistant`, `feishu_*`, `discord` (needs `DISCORD_BOT_TOKEN`), `web`/`x_search` (need API keys), OAuth providers (Nous/Codex/MiniMax/xAI not logged in — fine when using direct API keys).
- "Skills Hub not initialized" is **normal** unless the user explicitly installs a hub skill. It's a user-driven online registry: `hermes skills browse|search|install|inspect|publish` (sources = official optional-skills in-repo + any GitHub repo). Safe to leave uninit.
- Web-search provider **`ddgs` (DuckDuckGo) needs NO API key** — just the Python package.

## Skills Hub: install flow & security scan

`hermes skills install <id>` fetches from the online registry, **quarantines** it (`.hub/quarantine/`), then runs a **`skills-guard-v1` security scan** before unpacking. Only after a pass/fail verdict does it copy files into place.

**What install actually does** (important — "installing a skill" is NOT software install):
- Copies files into `/opt/data/skills/<category>/<name>/`: `SKILL.md` (the instruction payload) + optional `scripts/`, `references/`, `templates/`.
- Registers provenance in `/opt/data/skills/.hub/lock.json`: source, trust_level, content hash, install path, full file list, scan verdict + findings.
- A skill is just **markdown guidance + optional scripts**. It does NOT ship/install binaries. It may *call* external tools (subfinder, nmap, MCP scanner) but those must already exist — the skill never provides them.
- Scans are cached in `.hub/index-cache/`; the `doctor` "Skills Hub not initialized" warning clears once the hub is first used.

**Security-scan semantics (pitfall):**
- The scanner flags `os.environ.get("SOME_TOKEN")` reads in scripts as `exfiltration` (CRITICAL/HIGH) — even when the pattern is benign (passing an API token into a CLI arg for a legit HTTP request).
- **A trusted/official skill can still return a `DANGEROUS` verdict.** In this session `official/research/osint-investigation` was installed with verdict `DANGEROUS` (6 exfiltration findings: `fetch_opencorporates.py`, `fetch_courtlistener.py`, `fetch_senate_ld.py` reading `OPENCORPORATES_API_TOKEN`, `COURTLISTENER_TOKEN`, `SENATE_LDA_TOKEN`) — yet install was `ALLOWED` because source is `builtin`/`official`.
- Trust levels: `official`/`builtin` (Nous Research, auto-allowed despite dangerous) vs `community` (skills.sh, clawhub — inspect before install).
- **Action rule**: a DANGEROUS verdict is not a hard block, but treat any installed skill's `scripts/*.py` as untrusted-enough to read the code before running. The real risk only materializes if the user (a) puts those API tokens in `.env` AND (b) the script runs in a hostile env. The durable value of such a skill is usually the **methodology + `references/` guides**, not running every `fetch_*.py`. Don't write secret env vars just to "make a skill work"; run only the targeted script for the need at hand after reviewing it.

**Uninstall trap (this session):** `hermes skills uninstall <name>` prompts `Confirm [y/N]:` and **does NOT accept `--yes` / `-y` / `--force`** — unlike `install`, which takes `--yes`. In a non-interactive shell the prompt just aborts (`Cancelled.`). Workaround: run it with `pty=true` (background), poll for the prompt, then `process(action=submit, data='y')`. After removal, verify the directory is gone from `/opt/data/skills/<category>/` and `lock.json` has `"installed": {}`. Hub housekeeping files (`.hub/index-cache/`, `scan-cache/`, `taps.json`, `audit.log`) are not skill data — leave them alone.

## Session reset: `session_reset.mode` dead-key vs the `hermes-session-reset-policy` plugin

In v0.22.x the gateway **stopped applying** `session_reset.mode: idle/daily` from core — `hermes doctor` flags it "no longer applied: gateway conversations reset only on /new or /reset. To keep idle/daily resets, run `hermes plugins install hermes-session-reset-policy`."

- The **block stays in config.yaml and is NOT dead**: the community plugin `hermes-session-reset-policy` (fastfinge) reads the existing `session_reset` block (`mode idle | daily | both`, `idle_minutes`, `at_hour`) and starts a fresh session on the first inbound message past the boundary. **Do NOT delete the `session_reset` block when installing the plugin — it is the plugin's config source.**
- Resolved recipe (this deployment):
  ```bash
  hermes plugins install hermes-session-reset-policy
  hermes plugins enable  hermes-session-reset-policy   # activate; gateway reloads plugins
  hermes doctor          # session_reset warning should be gone (6->5 core-issue count)
  ```
- Backup before touching config: `cp $HERMES_HOME/config.yaml $HERMES_HOME/config.yaml.bak_$(date +%Y%m%d_%H%M%S)`.
- The plugin is read-only ("no timers, no background writes"), hook `pre_gateway_dispatch`.

## Self-update: can the agent update itself? (usually: no)

When asked "можешь обновить себя / check for updates" on a Docker/VPS install, run this diagnosis BEFORE promising anything. The three blockers are almost always fatal from an agent session:

1. **Code dir is root-owned**: `/opt/hermes` ↔ `root:root` `drwxr-xr-x`, agent is `uid=10000`, no `sudo` in container (`sudo: command not found`). `touch /opt/hermes/.wtest` → Permission denied. → cannot replace the code.
2. **`.git` is stripped**: installs often ship without a git repo (`git -C /opt/hermes describe` → `not a git repository`). So update is NOT `git pull`/`hermes update` in place — on Docker the code is an image layer, updated by **rebuilding the image**, not by mutating `/opt/hermes`.
3. **Live-process replacement**: the running session IS `/opt/hermes/.venv/bin/hermes gateway run --replace`. Updating from inside = replacing the interpreter you're executing from → guaranteed abort / half-updated install (project's own `--force-venv` docs warn "strand the install half-updated").

**Version-check commands** (fast, read-only):
```bash
# installed version
/opt/hermes/.venv/bin/python -c "from importlib import metadata; print(metadata.version('hermes-agent'))"   # e.g. 0.20.0
grep -m2 -E "^version" /opt/hermes/pyproject.toml
# has git? (decides update path)
git -C /opt/hermes describe --tags 2>&1 | head -1     # "not a git repository" -> image-layer update
# latest release + changelog (GitHub API)
curl -fsSL "https://api.github.com/repos/NousResearch/hermes-agent/releases/latest" | python3 -c "import sys,json;d=json.load(sys.stdin);print(d.get('tag_name'),d.get('published_at'))"
```
GitHub tags carry `vYYYY.M.D`; `pyproject.toml` carries the plain `X.Y.Z`; release titles echo both (`vX.Y.Z (vYYYY.M.D)`). Compare installs↔latest by the `X.Y.Z` group, never by tag chronology.

**Plain-`docker run` containers (no compose) — verified recipe** (this deployment): 
1. Agent: `hermes update --check` + full backup of `/opt/data` (tar/zip to host or file in HERMES_HOME).
2. Root: `docker pull NousResearch/hermes-agent:latest`.
3. `docker stop hermes && docker rename hermes hermes.old-<ts>`.
4. `docker run -d --name hermes --restart unless-stopped` + **the same flags as the original `docker run`** (mounts/networks/env recovered from `docker inspect <container> --format '{{json .HostConfig}}'` and `{{json .Config.Env}}`), image `NousResearch/hermes-agent:latest`.
5. Verify in the new container: `docker run --rm NousResearch/hermes-agent:latest --version` (must match target), then `hermes doctor --fix`.
6. Restore/verify Telegram gateway sessions and cron before closing the update.

**Rollback (before investigating any breakage):** `docker stop hermes && docker rename hermes.old-<ts> hermes && docker start hermes` — the old container keeps the home volume, so rollback is a restart, not a restore.

**Never in-place:** no `hermes update` executed inside the container (CLI rejects it: "doesn't apply inside the Docker container"), no `git init` in `/opt/hermes` to force in-place tracking.

**`hermes update` flags** (useful when running as root / on host):
`--check` (report without installing) · `--backup` (force full pre-update backup: quick state snapshot + HERMES_HOME zip) · `--no-backup` · `--yes` (config migration / stash restore) · `--branch` · `--force`/`--force-venv` (Windows only, dangerous — avoid).

**Correct division of labor** (what the agent CAN do vs what root/host MUST do):
- Agent CAN: read-only version check (`hermes update --check`, release title), full backup of `/opt/data` (`state.db`, `memories/`, `config.yaml`, `cron/`) — HERMES_HOME is agent-writable. Draft the exact root command block + rollback checklist.
- Root/host MUST (plain `docker run` container, no compose): `docker pull` the new image, then `docker stop`, `docker rename`, and a new `docker run` with the **same flags reconstructed from `docker inspect`** and the same container name; verify with `docker run --rm <new-image> --version` before any user session resumes.
- Root/host MUST (compose deploy): `docker compose pull && docker compose up -d --force-recreate`.
- After the swap: `hermes doctor --fix` inside the new container; verify Telegram gateway sessions and cron before closing the update window.
- Update recommendation reasoning for a distant install: cite the state.db/upgrade fixes and cron-persistence features in the changelog, and tie the gap to what the user's actual workload (active cron + sessions) gains from the update.

## Critical pitfall: root-owned venv blocks agent-side pip/npm changes

On VPS installs the venv is often root-owned and user-site is disabled:

- `/opt/hermes/.venv/lib/python3.x/site-packages` owned by `root:root` → agent (`uid=10000`) **Cannot** write → no `pip install` into the venv.
- `ENABLE_USER_SITE: False` for the venv python → installing to `~/.local` **won't be picked up** by Hermes.
- Root `package-lock.json` owned by `root:root` → agent can't back up or `npm audit fix`.

**Rule: before proposing any pip/npm change, check writability first.**
```bash
# site-packages writable?
mkdir -p /opt/hermes/.venv/lib/python3.*/site-packages/.wtest.$RANDOM
# user-site enabled?
/opt/hermes/.venv/bin/python -c "import sys,site; print(site.ENABLE_USER_SITE)"
# lock writable?
ls -la /opt/hermes/package-lock.json
```
If these fail → changes **must run from root** (user sitting at VPS terminal), never sudo from agent session. Hand the user a ready command block.

## Patching deployed source outside the agent write zone (critical rule)

Code lives outside the agent's write scope and must not be edited from the sandbox:

- `/opt/hermes` (deployment source, gateway plugins, adapter) is **root-only** (`root:root`, agent `uid=10000`), normally **not a git repo**, and there is **no `sudo` and no docker CLI** in the agent container.
- You can **read** it all, but you can **not write** it. `touch /opt/hermes/.wtest` → Permission denied. Never claim a local patch is applied while you could not modify the file.
- If the user asks for a code change (e.g. telegram-gateway `media_text_inlined_length` bug), the patch must run at HOST level (root on the VPS or a docker exec with root), then restart the gateway. Give the exact diff + restart command, and re-verify.

**Reality check vs claims:** never assert that a gateway-side mechanism works from evidence you did not observe. Observed probe drops (egress ERR, probe timeout, uptime stagnation) are evidence of a dead channel; host-level mechanisms (iptables rules on the VPS, killswitch).fixed statuses) are not verifiable from inside the sandbox — they must be verified with the right host tooling before becoming findings, or explicitly tagged as unverified/indirect.

## Telegram gateway multi-file media patch — decision rule

- Deploy < 0.23.2: apply the host-side patch recorded in `references/telegram-media-patch.md` (run from HOST root: `docker exec -u 0 hermes python3 -c '<patch>'` on `/opt/hermes/plugins/platforms/telegram/adapter.py`, then `docker restart hermes`). The stored command is self-checking — its assertion aborts before any write if the anchor drifted.
- Deploy ≥ 0.23.2: **skip the runtime patch** — the fix is upstream-native in `telegram_batching.py::merge_batched_event` (it pads `media_text_inlined` to `len(media_urls)` via `pad_inline_flags`), so the admission invariant that failed at 0.22.5 needs no host edit.
- Always pick the path by version first (`metadata.version('hermes-agent')` / `hermes update --check`), not by symptom: the same refusal (`media_text_inlined_length`) has two distinct root causes depending on version.
- Evidence rule: `media_text_inlined_length` is observed at the gateway admission layer. Host-level mechanics (iptables/killswitch) are not visible from this sandbox — never promote them to rule-level findings; tag them unverified/indirect or verify with host tooling.

## Extension commands to hand off to root

For a fresh VPS Hermes, one root block covers the common asks:
```bash
# enable free web search (DuckDuckGo provider)
/opt/hermes/.venv/bin/pip install ddgs
# clear npm audit findings (non-breaking, no --force)
cd /opt/hermes && npm audit fix && npm audit --omit=dev
```
`--force` (major bumps like undici 6→7) is behavior-changing — treat as a conscious, tested decision, not automation.

## Config: clarify timeout (user-interaction waits)

`clarify` tool waits for the user's answer to a clarifying question. On a self-hosted gateway the default is **3600s (1 hour)** — so if the agent asks a question and the user steps away, the whole turn hangs for an hour (`[user did not respond within 60m]`), which reads as "the agent was stuck working for an hour".

- Canonical key: `agent.clarify_timeout` (seconds). Legacy top-level `clarify.timeout` is still honored if set.
- `0` or negative = wait forever.
- Set it: `hermes config set agent.clarify_timeout 600` → writes into `$HERMES_HOME/config.yaml`.
- Verify: `hermes config get agent.clarify_timeout`.
- The value is likely picked up on next gateway/session load — a long-running live session may keep the old timeout until restart.
- Networking defaults to the same 1h wait, which is why a low-stakes clarify call can stall a whole task. If `agent.clarify_timeout` is not the thing that timed out, check the specific tool/backend timeout in `config show` / `config.yaml` (`timeout:` keys under tool providers).

## Workflow pitfall: don't block on low-stakes clarify

A clarifying question with an obvious default (e.g. "which direction?" when the user already signaled the answer, or a choice that has a safe reversible default) should NOT go through `clarify` — it burns the full user-interaction timeout if unanswered. Favor: proceed with a sensible reversible default and deliver the result, or pick a short `clarify_timeout`. Reserve `clarify` for genuinely branching, ambiguous decisions with real trade-offs. This matches this user's preference for momentum over blocking question prompts.

## References
- `references/self-tuning.md` — config/settings change record for this install (session-reset plugin, doctor-warning noise, reserved slot for update/recreate-with-data commands).
- `references/vps-selfhost-baseline.md` — VPS deployment baseline (doctor output, npm audit depth, venv write-permissions, free web-search providers).
- `references/skills-hub-osint-install.md` — real skills-hub install transcript (file structure, skills-guard-v1 DANGEROUS verdict, allowed-by-default for official source).
- `references/self-update.md` — self-update playbook: version sources, the three blockers, the plain-`docker run` upgrade recipe, rollback.
- `references/telegram-media-patch.md` — host-side (root, docker exec) patch for Telegram gateway refusing multi-file messages (`media_text_inlined_length`); use when a 2+ file Telegram message is refused.
- `references/upgrade-0225-to-0232.md` — recorded upgrade points: 2026-11-18 0.22.5 (bf0203a7) → 0.23.2; 2026-11-30 0.23.2 → 0.23.5 (a428f534) with post-upgrade checks and the `display.tool_progress: summary` → invalid-value gotcha; host-side compose recreate recipe with same flags/volume, doctor, scanner smoke test, + restart-based rollback. Update version stamps after every real upgrade.