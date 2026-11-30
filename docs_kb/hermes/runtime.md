# hermes — фактический состав образа (runtime probe)

**Источник:** `docker run --rm --entrypoint /bin/sh nousresearch/hermes-agent:latest -c '…'`.

## 1. Версии и установка

| Пункт | Факт |
| --- | --- |
| Образ | `nousresearch/hermes-agent:latest` |
| Версия агента | `Hermes Agent v0.23.5 (2026.9.24) · upstream a428f534` |
| Install dir / метод | `/opt/hermes`, `Install method: docker` |
| Бинарник | `/opt/hermes/bin/hermes` (единственный файл в `/opt/hermes/bin`) |
| Node | **v26.12.1** (`/usr/local/bin/node`) |
| Python | **3.14.9** (`/opt/hermes/.venv/bin/python3`) |
| UID при `docker run` | `uid=0(root)` (в compose перекрашивается `HERMES_UID/HERMES_GID=10000`) |

⚠️ **Каждый** вызов CLI печатает в stdout предупреждение:

```text
⚠ install out of sync (pnpm: not installed or outdated) — this docker-managed install must rebuild the artifact to fix
```

Оно идёт **до** `usage:`/полезного вывода — любой парсер вывода `hermes …` обязан его отбрасывать.

## 2. Инструменты в образе

| Есть | Отсутствует |
| --- | --- |
| `curl` (`/usr/bin/curl`) | `tshark`, `tcpdump`, `capinfos` |
| `git` | `jq` |
| `rg` (`/usr/local/bin/rg`) | `ip` (iproute2) |
| `ffmpeg` (`/usr/local/bin/ffmpeg`) | `nmap` |
| `python3` (venv), `node` | `wget`, `sqlite3`, `exiftool` |
| — | `tirith` |

🔴 `tirith` отсутствует → pre-exec security scanning (`security.tirith_*`, env `TIRITH_ENABLED`,
`TIRITH_BIN`, `TIRITH_TIMEOUT`, `TIRITH_FAIL_OPEN`) в этом образе **не активен**, хотя в
`Data/config.yaml` он описан как «enabled by default when the tirith binary is available».

🔴 В `Data/config.yaml` персона прописывает локальный `terminal` для «офлайн-анализа дампов
(`tshark`, `tcpdump`, Python-скрипты)», но `tshark`/`tcpdump` в образе **не установлены** —
инструкции агенту ссылаются на несуществующие бинарники.

## 3. CLI: команды и флаги

```text
hermes [-h] [--version] [-z PROMPT] [--usage-file PATH] [--cpu-profile PATH]
       [-m MODEL] [--provider PROVIDER] [--reasoning LEVEL] [-t TOOLSETS]
       [--resume SESSION] [--no-restore-cwd] [--in DIR] [--continue [SESSION_NAME]]
       [--worktree] [--accept-hooks] [--skills SKILLS] [--yolo]
       [--pass-session-id] [--checkpoints] [--ignore-user-config] [--ignore-rules]
       [--safe-mode] [--tui] [--native] [--cli] [--dev]
       <command> ...
```

Команды (полный список из `hermes --help`):

```text
chat, model, moa, fallback, worktree, browser, secrets, egress, migrate,
codex-runtime, gateway, proxy, lsp, setup, whatsapp, whatsapp-cloud, slack,
send, logout, auth, status, pause, resume, cron, webhook, peer, portal,
kanban, project, hooks, doctor, verify, security, approvals
```

## 4. `hermes gateway` (используется как entrypoint-команда)

```text
hermes gateway [-h] [--accept-hooks]
  {run,ensure,attach,tickets,start,stop,restart,status,install,uninstall,list,setup,migrate-legacy,migrate,enroll}
```

`run` — «Run gateway in foreground (recommended for WSL and Docker)» — именно он стоит в compose
`command: [gateway, run]`.

## 5. compose (`hermes/docker-compose.yml`)

| Пункт | Значение |
| --- | --- |
| `image` | `nousresearch/hermes-agent:latest` (плавающий тег) |
| `environment` | `HERMES_UID=10000`, `HERMES_GID=10000` |
| `env_file` | `./data/.env` |
| `security_opt` | `no-new-privileges:true` |
| `volumes` | `./data:/opt/data` |
| `command` | `gateway run` |
| networks | `hermes_default` (`gw_priority: 100`), `hermes-scanner` (`gw_priority: 0`) |

🔴 **Раскладка каталога:** в репозитории каталог называется `Data/` (с заглавной), а compose ссылается
на `./data`. Проверка `docker compose config` в `hermes/` падает:

```text
env file /home/ubuntu/scanner/work/hermes/data/.env not found:
stat /home/ubuntu/scanner/work/hermes/data/.env: no such file or directory
exit=1
```

На Linux это регистрозависимо: либо каталог нужно переименовать в `data/`, либо поправить compose.
Сейчас `hermes` в этом checkout **не поднимается** через `docker compose`.

## 6. См. также

`docs_kb/hermes/config.md` — разбор `hermes/Data/config.yaml` (MCP, terminal, routing, security).
