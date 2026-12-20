# VPS deployment baseline

## When to use
- New operator lands on a self-hosted VPS Hermes; you need the health baseline and the exact non-issues so you do not chase optional integrations.

## Environment
- `HERMES_HOME` usually `/opt/data`; agent runs as `uid=10000`; binaries at `/opt/hermes/.venv/bin/hermes` (+ `/opt/hermes/bin/hermes`); symlink `~/.local/bin/hermes` created by `hermes doctor --fix` (missing initially).

## Doctor output is the health baseline
- "⚠" lines are **mostly optional integrations missing keys/deps, not breakage**: `vision`, `video`, `image_gen`, `spotify`, `homeassistant`, `feishu_*`, `discord` (needs `DISCORD_BOT_TOKEN`), `web`/`x_search` (API keys), OAuth providers (Nous/Codex/MiniMax/xAI not logged in is fine with direct API keys).
- "Skills Hub not initialized" is **normal** until a hub skill is used; it is a user-driven registry (`hermes skills browse | search | install | inspect | publish`).
- `ddgs` (DuckDuckGo) needs **no API key** — just the Python package.

## What the agent cannot do from itself
- Venv is root-owned (`/opt/hermes/.venv/lib/python3.x/site-packages` `root:root`); `ENABLE_USER_SITE: False` → no `pip install` into the venv and no `~/.local` install taken up by Hermes.
- Root `package-lock.json` (root-owned) → agent cannot `npm audit fix` / back it up.

## Free web-search providers (no paid key)
- `ddgs` (DuckDuckGo): no key, runs in a disposable child process, per-search cap `30s`.
- `searxng`: needs a running instance URL (`SEARXNG_URL`).

## Paid web-search providers
- `brave_free` — free tier key (`BRAVE_SEARCH_API_KEY`); `exa`, `tavily`, `firecrawl`, `parallel` — paid keys.

## What `hermes doctor --fix` may do
- Auto-fixes only what is agent-readable: e.g. creates the `~/.local/bin/hermes` symlink. Does NOT upgrade npm deps or install packages.

## Skills Hub (install flow and security scan)
- `hermes skills install <id>` → quarantines (`.hub/quarantine/`), runs `skills-guard-v1` scan, then only after the verdict copies files into place.
- Trust levels: `official`/`builtin` are auto-allowed despite a `DANGEROUS` verdict; `community` (skills.sh, clawhub) must be inspected first.
- An installed skill's `scripts/*.py` should be read before running — `DANGEROUS` verdicts are not a hard block but the script runs in a hostile env if tokens are in `.env`.
- `hermes skills uninstall <name>` is interactive: it prompts `Confirm [y/N]:` and **does not accept `--yes` / `-y` / `--force`**; in a non-interactive shell it aborts (`Cancelled.`). Workaround: run with `pty=true` (background), poll for the prompt, then `process(action=submit, data='y')`. After removal verify the directory is gone from `/opt/data/skills/<category>/` and `lock.json` has `"installed": {}`.