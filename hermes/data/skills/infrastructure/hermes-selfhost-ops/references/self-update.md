# Self-update playbook — VPS / Docker Hermes

## When to use
- User asks "check my Hermes version / какие нововведения / стоит обновляться?" → run the read-only check below, then apply the decision table.
- User asks "обнови меня" on a Docker/VPS self-host → follow the upgrade recipe.

## Rules

1. **Two version sources.** Installed: `hermes --version` → plain `X.Y.Z`. Release: title `vX.Y.Z (vYYYY.M.D)`. Compare the `X.Y.Z` group — e.g. installed `0.21.5`, latest `0.22.5` is a minor+patch gap. Never trust tag dates.
2. **Three blockers to self-update (agent session).** Any one is fatal — promise nothing until the whole list is checked:
   - Code dir root-owned (agent `uid=10000`, `/opt/hermes` `root:root`, no `sudo` in container).
   - `.git` stripped → `git -C /opt/hermes` responds "not a git repository"; in-place `git pull`/`hermes update` is impossible; code is an image layer.
   - Running session IS the live interpreter (`hermes … gateway run --replace`); updating from inside = replacing the interpreter → abort / half-updated install. The project's own `--force-venv` warns "strand the install half-updated".
3. **Container started with plain `docker run` (no compose)** — the only docker-side recipe, in this order:
   1. Agent: `hermes update --check` + full backup of `/opt/data` (tar/zip → host or file in HERMES_HOME).
   2. Root: `docker pull NousResearch/hermes-agent:latest`.
   3. `docker stop hermes && docker rename hermes hermes.old-<ts>`.
   4. New `docker run -d --name hermes --restart unless-stopped` with **the same flags as the original `docker run`** (mounts/networks/env recovered from `docker inspect`). Image: `NousResearch/hermes-agent:latest`.
   5. Verify in the new container: `docker run --rm NousResearch/hermes-agent:latest --version` (must match target), then `hermes doctor --fix`.
   6. Restore/verify Telegram gateway sessions and cron before declaring done.
4. **Rollback is a restart, not a restore.** Before investigating any breakage: `docker stop hermes && docker rename hermes.old-<ts> hermes && docker start hermes` — the old container keeps the home volume.
5. **Never in-place.** No `hermes update` inside the container (the CLI rejects it: "doesn't apply inside the Docker container"), no `git init` in `/opt/hermes` to force in-place tracking.

## Decision table

| Gap | Action |
|---|---|
| patch / minor (e.g. 0.21.5 → 0.22.5) | pull + recreate with the same volume flags + `hermes doctor --fix` |
| major (0.x) | read the changelog; boot a new container first, watch a session, then swap |
| agent-side changes inside the venv | root-only: venv root-owned, `ENABLE_USER_SITE: False` |