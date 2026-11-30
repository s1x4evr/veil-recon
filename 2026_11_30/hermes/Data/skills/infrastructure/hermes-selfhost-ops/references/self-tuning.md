# Hermes self-tuning record (this deployment)

Playbook of config/settings changes made on this VPS Hermes install, with rationale. Append here as further tweaks land. The version/target line is the source of truth for the live install; check `/opt/hermes/.venv/bin/hermes --version` + `cat /opt/hermes/.hermes_build_sha` (build-sha file may be absent on rebuilt images).

## Live install (verified 2026-11-01)
- **Version:** `v0.22.5` · upstream `bf0203a7` · Python 3.14.9 · install method `docker`.
- CLI: `/opt/hermes/.venv/bin/hermes` (also `/opt/hermes/bin/hermes`).
- Container: `hermes`, image `nousresearch/hermes-agent:latest`, plain `docker run` (no compose).

## Change log (newest first)

### 2026-11-01 — Session reset restored via plugin; `session_reset` block kept
- **Problem:** doctor flagged `session_reset.mode: idle` as deprecated — v0.22.x core no longer applies idle/daily resets (gateway resets only via `/new` `/reset`).
- **Fix:** installed + enabled plugin `hermes-session-reset-policy` (community, fastfinge).
- **Critical:** the `session_reset` block in `config.yaml` (mode: idle, idle_minutes: 180) is the **plugin's config source** — do NOT delete it. Deleting breaks the plugin.
- **Result:** doctor `session_reset` warning cleared (issue count 6 -> 5; remaining = expected setup-key / docker-pull / npm-vulns).
- **Config unchanged in file** (block serves the plugin now):
  ```yaml
  session_reset:
    mode: idle
    idle_minutes: 180
  ```
- **Commands:**
  ```bash
  hermes plugins install hermes-session-reset-policy
  hermes plugins enable  hermes-session-reset-policy
  hermes doctor
  ```
- Backup: `config.yaml.bak_20261101_095504` exists.

## Doctor warnings background (what is noise vs. real)
- `hermes setup` missing API keys — optional integrations only (discord / x_search / image_gen / GITHUB_TOKEN). Ignore unless enabling those.
- `docker pull nousresearch/hermes-agent:latest` then recreate — periodic deploy hygiene; on a fresh image take 5.x this is a standing reminder (no `.hermes_build_sha` on rebuilt images -> doctor can't prove freshness).
- npm vulnerabilities in `web` / `ui-tui` / root workspaces (undici high via jsdom; minimatch/zod; eslint toolchain) — **client-side UI / dev-tooling only, not the Python runtime**, low real risk. Fixed only by image rebuild (new upstream lockfile), never by in-place npm fix on a docker install. See the `Self-update` section in SKILL.md.

## TODO hallowed land
- **Update / recreate-with-data-command block — PLACEHOLDER.** To be filled with the exact root command set (docker pull + stop + rename + `docker run` with the same mounts/networks/env recovered from `docker inspect hermes`, preserving `/opt/data`) per the `Self-update` recipe in SKILL.md. The user said: "как я разберусь — добавим туда конкретные команды для обновления, пересоздания с сохранением рабочего каталога." This section is reserved for that.
