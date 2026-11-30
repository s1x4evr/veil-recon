# Upgrade Hermes 0.22.5 → 0.23.2 (VPS, docker compose) — recipe + rollback

**Moment recorded:** 2026-11-18. Installed `0.22.5` (install-stamp, commit `bf0203a7`, built
2026-10-23, docker dist `external`). Target upstream stable `v0.23.2` (released 2026-11-16, upstream
`ae2a81cc`). Same `0.22.x → 0.23.y` minor gap → the self-update playbook "patch/minor" path applies.

**Deploy method = `docker compose`** (NOT plain `docker run` — this reference was originally written
for plain-run; corrected 2026-11-18 after a compose-based swap actually executed):
- Compose file lives on the HOST (not the stock `/opt/hermes/docker-compose.yml` inside the image —
  that one is the image's sample and differs from the live config).
- Run from the compose dir with `HERMES_UID=$(id -u) HERMES_GID=$(id -g)` so the container's internal
  `hermes` user is remapped to the host user that owns the home volume.
- The running agent container has **no docker daemon access** (`/var/run/docker.sock` absent) —
  compose runs from the host shell; `docker ps` from the sandbox → `Cannot connect to the Docker daemon`.

## Deploy facts (survive recreate)

- HERMES_HOME volume = `/opt/data` (config.yaml, auth.json, *.db, logs/, sessions/, skills/,
  cron/, gateway/, memories/, backups/, install_id — everything the agent owns).
- Code is the IMAGE layer at `/opt/hermes` (root, not git) → recreated by pull, not preserved.
- Scanner runs as a **separate container** (`scanner`, MCP `http://scanner:8081/mcp`) with its own
  egress/VPN — independent of the hermes image, NOT touched by this upgrade.
- Env the gateway needs (present): `ANYMODEL_API_KEY`, `VIRUSTOTAL_API_KEY` (→ scanner-facing, in
  /opt/data/.env), `HERMES_SESSION_KEY`, `HERMES_SESSION_PLATFORM`, `TELEGRAM_HOME_CHANNEL_THREAD_ID`,
  aux vision/approval provider+model. Recover the exact set from the compose file / `docker inspect hermes`.

## Upgrade procedure (host, order mandatory)

```bash
cd <dir with the ACTIVE host compose file>
HERMES_UID=$(id -u) HERMES_GID=$(id -g)

# optional pre-check
docker compose images                                   # record old image id for precise rollback
docker exec hermes hermes --version                    # confirm current (expected older)

# 1. pull — pulls new image for BOTH gateway and dashboard services
docker compose pull

# 2. recreate with the new image (home volume /opt/data untouched — stays on host binder)
docker compose up -d --force-recreate

# 3. verify + repair
docker exec hermes hermes doctor --fix
docker exec hermes hermes --version                    # must read 0.23.2 (ae2a81cc)
docker ps                                              # hermes + hermes-dashboard: Up
```

**About "without backup" (this run chose it):** recreate keeps the same `/opt/data` volume mount, so
agent data are NOT overwritten; rollback = restart old image, not a data restore. The recorded run
(2026-11-18) skipped the tar backup at the user's explicit choice and came back clean.

## Post-upgrade checks (done 2026-11-18, v0.23.2 ae2a81cc)

- `hermes doctor --fix`: green across env/config/state; only 2 non-blocking items —
  (1) GitHub token probe `handshake timed out` = **transient** (retested: `api.github.com` → 200,
  TLS ~16ms), (2) optional API keys absent (discord/feishu/x_search/image_gen/Nous Portal/Codex) —
  expected, not breakage.
- State intact after swap: `state.db` 32 sessions, cron store writable, host gateway up.
- Top-of-doctor `pnpm: not installed or outdated → rebuild artifact` is COSMETIC for docker-managed
  installs (image prebuilt, pnpm not used at runtime) — do NOT hand-patch.
- Scanner smoke: `scanner_health` ok; `network action=ip` → `104.28.211.192` = Cloudflare WARP egress
  (profile `awg_fr`, `warp=on`), agrees with `gateway_status.exit_ip` and `browser_fetch
  cdn-cgi/trace` (ip=104.28.211.192, warp=on, FR). Egress unchanged from pre-upgrade.

## Rollback (restart, not restore)

Precise image-based rollback (recompose with the pre-upgrade image still in the local cache):
```bash
cd <compose dir>
docker stop hermes 2>/dev/null                       # dashboard follows via depends_on
docker image tag <OLD_IMAGE_ID> hermes-agent:hold     # OLD_IMAGE_ID recorded via 'docker compose images' BEFORE pull
docker compose up -d --force-recreate                 # pinned to the held old image
```
The old image stays in the local docker cache after `docker compose pull`, so pinning to it works
without a re-download. Home volume is shared either way → no data reimport.

## Notes

- Rollback path = replace the container from an older image; home volume never moves → no reimport.
- Do NOT `hermes update` / git in-place (blockers: root code, no git, in-place unsafe).
- Plain-`docker run` fallback (old recipe steps) still applies if a given VPS isn't under compose —
  check the deploy method first via `docker inspect hermes` / presence of a compose file, then match it.
- ≥0.23.2 carries the native telegram album patch (`merge_batched_event` + `pad_inline_flags`) — do
  NOT re-apply a runtime patch on 0.23.2.

## Upgrade 0.23.2 → 0.23.5 (2026-11-30, verified)

Same compose recipe (`pull` + `up -d --force-recreate` + `doctor --fix`); no volume changes, no manual
migrations. Post-checks that passed:
- `hermes --version` → `v0.23.5 · upstream a428f534`; Python 3.14.9 unchanged.
- `state.db` intact across the persistence-layer change: `PRAGMA quick_check` = `ok`, 45 sessions,
  66k messages; config version v54, no deprecated keys, managed scope empty.
- Plugin `hermes-session-reset-policy` 0.3.0 still `enabled`; `session_reset.mode: idle` applied.
- Scanner `scanner_health` ok; VPN `gateway_status` healthy on `01_awg_fr`, exit IP unchanged.
- Telegram gateway reconnects by itself after container recreation (2× SIGTERM → polling connected).

Two upgrade-specific gotchas:
1. **`display.tool_progress: summary` is no longer a valid value in ≥0.23.3.** Accepted:
   `off|new|all|verbose|log`. An invalid value is logged once and *silently* skipped → Telegram falls
   back to the high tier default `all`, i.e. much noisier chat. Fix: `hermes config set
   display.tool_progress new` (closest to the old quiet behaviour; `log` = silent chat, tool calls to
   `logs/tool_calls.log`). The agent cannot patch `config.yaml` directly (write-protected by design) —
   use the CLI. The setting is resolved per message, so no restart is needed.
2. **0.23.5 emits a new paid-lane notice** for auxiliary lanes whose fallback model is not a `:free`
   SKU (here `google/gemini-2.5-flash-lite` for `web_extract`/bg-review). Not an error; decide
   whether to pin `auxiliary.openrouter_model` to a `:free` model or accept the small spend.
The `pnpm: install out of sync` warning still appears on every CLI call — still cosmetic.