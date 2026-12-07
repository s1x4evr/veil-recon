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
`data/config.yaml` он описан как «enabled by default when the tirith binary is available».

🔴 В `data/config.yaml` персона прописывает локальный `terminal` для «офлайн-анализа дампов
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

## 5. compose (`hermes/docker-compose.yml`) — состояние после Batch 12

| Пункт | Значение |
| --- | --- |
| `image` | `nousresearch/hermes-agent:latest` (плавающий тег) |
| `environment` | `HERMES_UID=10000`, `HERMES_GID=10000` |
| `env_file` | `./data/.env` — **обязателен** (HM-02): без него `docker compose config` падает ещё до старта |
| `cap_drop` / `cap_add` | `ALL` / `CHOWN, SETUID, SETGID, FOWNER, DAC_OVERRIDE` (HM-08: полный `cap_drop: ALL` ломает s6-overlay-ремап UID/GID и `chown /opt/data`) |
| `security_opt` | `no-new-privileges:true` |
| `mem_limit` / `cpus` / `pids_limit` | `2g` / `2.0` / `512` (образ 4.66 GB с терминалом) |
| `healthcheck` | `pgrep -f 'hermes_cl[i].main'` — `hermes gateway status` возвращает rc=0 и когда демон не запущен; паттерн в скобках нужен, чтобы `pgrep` не находил собственную командную строку |
| `volumes` | `./data:/opt/data` + `osint-uploads:/opt/data/uploads` (HM-05: тот же external volume, что у `scanner`) |
| `command` | `gateway run` |
| networks | Batch 12: только internal-сети — `hermes-egress` (gw_priority 0, к `hermes-egress-proxy:3128`) и `hermes-scanner` (gw_priority 0, шлюз `172.30.0.2`). Прежнее не-internal исключение HM-07 (`hermes_default`, прямой egress к LLM-API/Telegram) **отменено**: внешний трафик идёт строго через allowlist-прокси |
| environment (Batch 12) | `HTTP_PROXY/HTTPS_PROXY/http_proxy/https_proxy = http://hermes-egress-proxy:3128`, `NO_PROXY/no_proxy = scanner,scanner-api,localhost,127.0.0.1`, `HF_HUB_OFFLINE=1` |
| `depends_on` | `hermes-egress-proxy` (Batch 12) |

## 5a. `hermes-egress-proxy` (Batch 12 — Network Containment & Egress Allowlist)

Единственный выход `hermes` в интернет — sidecar tinyproxy (`hermes/egress-proxy/`, образ `alpine:3.21` + `tinyproxy` 1.11.2, пользователь `tinyproxy`):

| Пункт | Значение |
| --- | --- |
| Сети | `hermes-egress` (external, **internal: true**, 172.22.0.0/16 — от `hermes`) + `egress-uplink` (compose-managed bridge — uplink в интернет; порт на хост НЕ публикуется, `ports: []`) |
| Порт | `3128`, доступен только из `hermes-egress` по имени `hermes-egress-proxy:3128` |
| Фильтрация | `Filter /etc/tinyproxy/allowlist` + `FilterDefaultDeny Yes` + `FilterExtended On` + `FilterURLs Off` (фильтр по хосту, работает для HTTPS CONNECT) |
| Allowlist | `^api\.telegram\.org$`, `(^|\.)openrouter\.ai$`, `(^|\.)anymodel\.org$` |
| Порты туннеля | только `ConnectPort 443` — CONNECT на 8443/22/… отбивается (`403 Access violation`) |
| Hardening | `cap_drop: ALL`, `no-new-privileges:true`, `read_only: true`, tmpfs `/tmp` + `/run/tinyproxy`, IPv6 отключён, `mem_limit 64m` |
| Лог | CONNECT/отказы → stdout (`docker logs`); в tinyproxy 1.11.2 демонизация по умолчанию, в foreground нужен флаг `-d` (учтено в CMD), `LogFile`/`LogSyslog` в этой сборке отсутствуют |
| Smoke-тесты (пройдены) | `api.telegram.org`/`openrouter.ai` → `200 Connection established`; `1.1.1.1`, `example.com` → `403 Filtered`; `openrouter.ai:8443` → `403 Access violation` |

**Изоляция searxng (там же, Batch 12):** `searxng` исключён из `hermes-scanner` — `hermes` больше не видит `searxng:8080` в обход `scanner`. Добавлена отдельная internal-сеть `scanner-searxng` (172.21.0.0/16, alias `searxng`), к которой подключены только `scanner` и `searxng`; `web_search` (`SEARXNG_URL=http://searxng:8080/search`) не затронут.

## 5b. Порядок подъёма (Batch 12)

⚠️ Секреты в репозиторий не коммитятся — `hermes/data/.env` отсутствует, и без него `docker compose config` падает (HM-02). Порядок подъёма:

1. `sudo ./bootstrap-networks.sh` (создаст `hermes-egress` и `scanner-searxng`; на хостах со старыми сетями — см. план выкатки Batch 12);
2. `cp hermes/data/.env.example hermes/data/.env` (заполнить ключи, `chmod 600`);
3. `docker compose -f hermes/docker-compose.yml up -d --build` (собирает образ `hermes-egress-proxy` локально).

## 6. См. также

`docs_kb/hermes/config.md` — разбор `hermes/data/config.yaml` (MCP, terminal, routing, security).
