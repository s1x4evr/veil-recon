# TOOLS_INVENTORY — инвентаризация ПО, пакетов и образов по 5 сервисам

**Этап:** 1 (инвентаризация, код не изменялся)
**Рабочее дерево:** `~/scanner/work` (git `f79cada`), эталон `~/scanner/2026_11_30` — read-only, не тронут
**Метод:** статический разбор `Dockerfile`, `docker-compose.yml`, `*.sh`, `configs/`, `app/*.py`, `tools/*.py`.
**Важно:** ни один из 5 контейнеров **не запущен** на этом хосте (`docker ps -a` → только `hello-world`), поэтому все версии ниже — из файлов сборки, а не из рантайма. Колонка «Проверено» = `file` (подтверждено файлом) / `doc` (только из `readme_*.md`) / `runtime` (требует `docker exec`, не выполнено).

---

## 0. Сводка по контейнерам

| Сервис | Базовый образ / образ | Способ получения | Свой Dockerfile | Порты (внутр.) | Сети | Стат. IP |
| --- | --- | --- | --- | --- | --- | --- |
| `scanner` | `ubuntu:24.04` (`scanner/Dockerfile:1`) | build | да | 8080 REST, 8081 MCP | `vpn-gate_vpn-internal`, `hermes-scanner` | `172.30.0.3` |
| `browser` | `ghcr.io/browserless/chromium:latest` (`browser/Dockerfile:1`) | build (overlay) | да | 3000 HTTP/CDP | `vpn-gate_vpn-internal` | `172.30.0.10` |
| `searxng` | `docker.io/searxng/searxng:latest` (`searxng/docker-compose.yml:3`) | pull | нет | 8080 | `vpn-gate_vpn-internal`, `hermes-scanner` | `172.30.0.4` |
| `vpn-gateway` | stage1 `golang:bookworm`, stage2 `ubuntu:24.04` (`vpn-gateway/Dockerfile:2,22`) | build (multi-stage) | да | 8085 REST, 53 DNS | `vpn-gate_vpn-internal`, `vpn-gate_vpn-egress` | `172.30.0.2`, `172.31.0.2` |
| `hermes` | `nousresearch/hermes-agent:latest` (`hermes/docker-compose.yml:3`) | pull | нет | нет | `hermes_default`, `hermes-scanner` | нет |

**Все 5 базовых образов — плавающие (`:latest` / `:24.04` / `bookworm`), ни один не закреплён digest'ом.**

Отсутствуют в репозитории артефакты: **нет ни одного `requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`, `*.lock`** — зависимости Python/Node/Go не воспроизводимы (см. §7, D17).

---

## 1. `scanner` — движок разведки / MCP-сервер

### 1.1 Базовый образ и рантайм
| Компонент | Значение | Источник | Проверено |
| --- | --- | --- | --- |
| Base | `ubuntu:24.04` (Noble) | `scanner/Dockerfile:1` | file |
| Python | системный `python3` из Noble = **3.12**, venv `/opt/venv` | `scanner/Dockerfile:50,76` | file |
| `PATH` | `/opt/tools/bin:/opt/venv/bin:$PATH` | `scanner/Dockerfile:69,78` | file |
| `PYTHONPATH` | `/opt/scanner` | `scanner/Dockerfile:305` | file |
| Node / Go рантайм | отсутствует (Go-утилиты — статические бинарники) | — | file |
| Пользователь | `scanner` (`useradd --create-home`, UID не зафиксирован) | `scanner/Dockerfile:292-296` | file |
| Entrypoint | `/usr/local/bin/start-scanner.sh` | `scanner/Dockerfile:307,316` | file |
| Healthcheck | `curl -fsS http://127.0.0.1:8080/health`, 30s/5s/15s/3 | `scanner/Dockerfile:313-315` | file |

### 1.2 Системные пакеты (`apt`, `scanner/Dockerfile:28-54`)
`ca-certificates`, `curl`, `wget`, `git`, `unzip`, `tar`, `bzip2`, `jq`, `file`, `procps`, `iproute2`, `iputils-ping`, `dnsutils` (`dig`/`nslookup`), `whois`, **`nmap`**, `netcat-openbsd`, `libpcap-dev`, `pkg-config`, `build-essential`, `libssl-dev`, **`libimage-exiftool-perl`** (`exiftool`), `python3`, `python3-pip`, `python3-venv`, `python3-dev`.

Все — **unpinned** (версии берёт зеркало Ubuntu 24.04 на момент сборки). `openssl` для `testssl.sh` неявно из базового образа.
⚠️ Сборочный тулчейн (`build-essential`, `libpcap-dev`, `pkg-config`, `libssl-dev`, `python3-dev`) остаётся в финальном образе.

### 1.3 Python-зависимости
| Пакет | Пиннинг | Строка |
| --- | --- | --- |
| `mcp[cli]` | `>=1.28,<2` (диапазон) | `scanner/Dockerfile:80` |
| `pip`, `setuptools`, `wheel` | unpinned | `:82-84` |
| `pyyaml` | unpinned | `:85` |
| `mmh3` | unpinned | `:87` |
| `pytest` | **unpinned** | `:88` |
| `wafw00f` | unpinned (+ symlink `/opt/tools/bin/wafw00f`) | `:89-90` |

Импорт-зависимости кода (`grep` по `scanner/**/*.py`): `mcp`, `yaml`, `mmh3`, **`bs4`** — последний **не устанавливается** (см. D1). Прочее — stdlib (`urllib`, `sqlite3`, `socket`, `fcntl`, `subprocess`). `requests`/`httpx` в Python-коде не используются.

### 1.4 Устанавливаемые бинарники и CLI-утилиты
| Утилита | Версия | Способ | Строка | Пиннинг |
| --- | --- | --- | --- | --- |
| `findomain` | `10.0.1` | GitHub release zip | `:9, ~148` | pinned (ARG) |
| `subfinder` | `v2.17.0` | GitHub release zip | `:10` | pinned |
| `httpx` | `v1.12.0` | GitHub release zip | `:11` | pinned |
| `dnsx` | `v1.3.1` | GitHub release zip | `:12` | pinned |
| `naabu` | `v2.7.0` | GitHub release zip | `:13` | pinned |
| `katana` | `v1.8.0` | GitHub release zip | `:14` | pinned |
| `gobuster` | `v3.8.2` | GitHub release tar.gz | `:15` | pinned |
| `nuclei` | `v3.11.1` | GitHub release zip | `:16` | pinned |
| `usql` | `0.21.6` | GitHub release tar.bz2 | `:17` | pinned |
| `jarm-go` (`jarmscan`, symlink `jarm`) | `0.0.7` | GitHub release tar.gz | `:18` | pinned |
| `ffuf` | `2.3.0` | GitHub release tar.gz | `:19` | pinned |
| `gitleaks` | `8.30.1` | GitHub release tar.gz | `:20` | pinned |
| `testssl.sh` (+ symlink `testssl.sh`) | **unpinned** — `git clone --depth 1` HEAD | git | `:97-105` | ❌ |
| `theHarvester` | `4.11.1` | `git clone --branch 4.11.1` + `pip install .` | `:111-118` | pinned (tag) |
| `SecLists` (`/opt/tools/wordlists/seclists`, sparse: `Discovery/Web-Content`, `Discovery/DNS`) | **unpinned** — `git clone --depth 1` HEAD | git sparse | `:247-253` | ❌ |
| `nmap` | unpinned (apt) | apt | `:43` | ❌ |
| `exiftool` | unpinned (apt `libimage-exiftool-perl`) | apt | `:49` | ❌ |
| `wafw00f` | unpinned (pip) | pip | `:89` | ❌ |
| `dig`, `whois`, `curl`, `jq`, `file`, `nc`, `ping`, `ip`, `ss` | unpinned (apt) | apt | `:29-44` | ❌ |
| `speedtest` | **не бинарник** — чистый Python (`urllib`, Cloudflare `__down`/`__up`) | код | `tools/speedtest.py` | n/a |

Самопроверка образа: `RUN` с перечнем из 18 инструментов, сборка падает при отсутствии любого — `scanner/Dockerfile:274-287`.

### 1.5 Внутренние словари / пути
`/opt/tools/{bin,config,data,wordlists,logs}` (`:61-66`); дефолтный вордлист `ffuf` — `/opt/tools/wordlists/seclists/Discovery/Web-Content/common.txt` (`tools/ffuf.py:23`).

### 1.6 Сеть, volumes, capabilities, env
| Категория | Значение | Строка |
| --- | --- | --- |
| Порты | `ports: []` — наружу не публикуется ничего; внутри 8080 (`api/server.py:16-24`), 8081 (`scanner_mcp/server.py:16-25`) | `scanner/docker-compose.yml:67` |
| DNS | `172.30.0.2` | `:8-9` |
| Networks | `vpn-gate_vpn-internal` → `172.30.0.3`; `hermes-scanner` alias `scanner-api` | `:59-65` |
| Volumes | `./data:/opt/data` | `:57-58` |
| tmpfs | `/tmp:rw,noexec,nosuid,size=256m` | `:54-56` |
| cap_drop | `ALL` | `:44-45` |
| cap_add | `NET_ADMIN`, `SETUID`, `SETGID`, `NET_RAW` | `:47-51` |
| security_opt | `no-new-privileges:true` | `:49-51` |
| env | `SCANNER_DATA_DIR`, `SCANNER_API_HOST/PORT/TIMEOUT`, `SCANNER_MCP_HOST/PORT`, `VPN_GATEWAY`, `VPN_GATEWAY_URL`, `VPN_API_TOKEN`, `VIRUSTOTAL_API_KEY`, `CENSYS_API_TOKEN`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `URLSCAN_API_KEY`, `ABUSE_CH_API_KEY` | `:12-38` |

Env, читаемые кодом, но **не объявленные** в compose: `CENSYS_API_SECRET` (`tools/censys_view.py:28`), `BROWSER_API_URL` (`tools/browser.py:23`), `SKIP_VPN_ROUTE_CHECK` (`wrappers/executor.py:62`), `SKIP_VPN_TOKEN_CHECK` (`tools/vpn_ctl.py:53`).

---

## 2. `browser` — Headless Chromium (Browserless)

### 2.1 Базовый образ и рантайм
| Компонент | Значение | Источник | Проверено |
| --- | --- | --- | --- |
| Base | `ghcr.io/browserless/chromium:latest` | `browser/Dockerfile:1` | file |
| Актуальный upstream (на момент проверки) | релиз `v2.64.4`; GHCR-теги до `v2.38.1` включительно в публичном списке | ghcr.io / GitHub API | external |
| Рантайм | Node.js + `node build/index.js` под `dumb-init` (из базового образа) | `browser/entrypoint.sh:31-36` | file |
| Chromium | версия наследуется от образа, **не зафиксирована** | — | runtime |
| Рабочий каталог | `/usr/src/app` | `browser/entrypoint.sh:28` | file |
| Пользователь | `blessuser` через `su -s /bin/bash` | `browser/entrypoint.sh:33-34` | file |
| Entrypoint | `/entrypoint.sh` | `browser/Dockerfile:9` | file |
| Healthcheck | `curl -fsS http://127.0.0.1:3000/json/version`, 30s/5s/15s/3 | `browser/docker-compose.yml:26-31` | file |

### 2.2 Системные пакеты
`apt-get install -y iproute2` — **единственная** надстройка, без `--no-install-recommends` (`browser/Dockerfile:4`). Остальное (curl, dumb-init, node, chromium) — из базового образа, **unpinned и непроверяемо статически**.

### 2.3 Node/Python/Go-зависимости
Нет. `package.json` в репозитории отсутствует; сборка не выполняется — используется готовый образ.

### 2.4 Бинарники/CLI
| Утилита | Версия | Источник |
| --- | --- | --- |
| `ip` (iproute2) | unpinned (apt) | `browser/Dockerfile:4` |
| `dumb-init` (`/usr/bin/dumb-init`) | unpinned (базовый образ) | `browser/entrypoint.sh:34` |
| `node` (`build/index.js`) | unpinned (базовый образ) | `browser/entrypoint.sh:34` |
| `curl` (healthcheck) | **не устанавливается явно** — наличие в образе не подтверждено | `browser/docker-compose.yml:27` |
| Chromium launch-флаги | `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-features=AsyncDns` | `browser/docker-compose.yml:24` |

### 2.5 Сеть, volumes, capabilities, env
| Категория | Значение | Строка |
| --- | --- | --- |
| Порты | ключа `ports:` **нет вообще** (наружу не публикуется; 3000 доступен только внутри сети) | `browser/docker-compose.yml` |
| DNS | `172.30.0.2` | `:9-10` |
| Network | `vpn-gate_vpn-internal` → `172.30.0.10` | `:33-35` |
| Volumes | **нет** | — |
| shm_size | `512mb` | `:16` |
| mem_limit | `1280m` | `:17` |
| cap_drop | `ALL` | `:11-12` |
| cap_add | `NET_ADMIN`, `SETUID`, `SETGID` | `:13-16` |
| security_opt | **отсутствует** (см. D4) | — |
| env | `MAX_CONCURRENT_SESSIONS=2`, `CONNECTION_TIMEOUT=30000`, `MAX_QUEUE_LENGTH=5`, `REJECT_UNAUTHORIZED=false`, `ENABLE_DEBUGGER=false`, `DEFAULT_BLOCK_ADS=true`, `DEFAULT_STEALTH=true`, `DEFAULT_LAUNCH_ARGS=[...]` | `:18-25` |

---

## 3. `searxng` — приватный метапоисковик

### 3.1 Базовый образ и рантайм
| Компонент | Значение | Источник | Проверено |
| --- | --- | --- | --- |
| Image | `docker.io/searxng/searxng:latest` | `searxng/docker-compose.yml:3` | file |
| Актуальный upstream (на момент проверки) | `latest` → `2026.11.30-ac80ddb03` | hub.docker.com | external |
| Dockerfile | **отсутствует** — стек целиком из апстрим-образа | — | file |
| Рантайм | uWSGI + SearXNG (Python), штатный `/usr/local/searxng/entrypoint.sh` | `searxng/start-searxng.sh:31` | file |
| Entrypoint (override) | `/bin/sh /start-searxng.sh` | `searxng/docker-compose.yml:6` | file |
| Healthcheck | `wget -q --spider http://127.0.0.1:8080/healthz`, 30s/5s/15s/3 | `:34-39` | file |

### 3.2 Системные / Python-зависимости
Инвентаризация невозможна статически: `apt`- и `pip`-состав апстрим-образа в репозитории не описан. Известно только то, что использует конфиг: **uWSGI** (`UWSGI_WORKERS/THREADS`), **SearXNG** (engines API). Всё **unpinned**.

### 3.3 Бинарники/CLI
| Утилита | Версия | Источник |
| --- | --- | --- |
| `ip` (iproute2) | есть в образе (неподтверждено явно) | `searxng/start-searxng.sh:7,20` |
| `wget` (healthcheck) | из образа | `searxng/docker-compose.yml:35` |
| `sh` | из образа | `:6` |

### 3.4 Конфигурация (`searxng/searxng/settings.yml`)
`instance_name: "Hermes SearXNG"`, `bind_address: 0.0.0.0:8080`, `base_url: http://searxng:8080/`, `limiter: false`, `formats: [html, json]`, `default_lang: ru`, `safe_search: 0`, `outgoing.useragent = Chrome/131.0.0.0`, `request_timeout: 10.0`, `max_request_timeout: 15.0`, `pool_connections: 50`, `pool_maxsize: 10`, `enable_http2: false`.
Включено 5 движков: `google_cse`, `bing` (1.5s), `yahoo` (1.5s), `seznam` (2.0s), `yandex`/general (3.5s). Отключено 8: `duckduckgo`, `duckduckgo_web`, `google`, `brave`, `qwant`, `startpage`, `wikipedia`, `wikidata`.
⚠️ `secret_key: secret_key` — плейсхолдер вместо сгенерированного значения (`settings.yml:8`, см. D9).

### 3.5 Сеть, volumes, capabilities, env
| Категория | Значение | Строка |
| --- | --- | --- |
| Порты | `ports: []` (внутри 8080) | `:52` |
| DNS | `172.30.0.2` | `:8-9` |
| Networks | `vpn-gate_vpn-internal` → `172.30.0.4`; `hermes-scanner` aliases `searxng`, `searxng-api` | `:44-50` |
| Volumes | `./searxng:/etc/searxng:rw`, `./start-searxng.sh:/start-searxng.sh:ro` | `:40-43` |
| sysctls | `net.ipv6.conf.all.disable_ipv6=1`, `net.ipv6.conf.default.disable_ipv6=1` | `:13-16` |
| mem_limit | `512m` | `:11` |
| cap_drop | `ALL` | `:23-24` |
| cap_add | `NET_ADMIN`, `SETUID`, `SETGID`, `CHOWN` | `:25-30` |
| security_opt | `no-new-privileges:true` | `:31-32` |
| env | `SEARXNG_BASE_URL=http://searxng:8080/`, `UWSGI_WORKERS=4`, `UWSGI_THREADS=4` | `:17-21` |

---

## 4. `vpn-gateway` — AmneziaWG + WARP шлюз

### 4.1 Базовые образы и рантайм (multi-stage)
| Компонент | Значение | Источник | Проверено |
| --- | --- | --- | --- |
| Stage 1 (builder) | `golang:bookworm` — версия Go **unpinned** | `vpn-gateway/Dockerfile:2` | file |
| Stage 2 (runtime) | `ubuntu:24.04` | `:22` | file |
| ENV сборки | `WG_QUICK_USERSPACE_IMPLEMENTATION=amneziawg-go`, `PYTHONUNBUFFERED=1` | `:24-26` | file |
| Python | системный `python3` Noble (3.12), **без venv**, пакеты из apt | `:37-40` | file |
| Entrypoint | `/usr/local/bin/entrypoint.sh` | `:54` | file |
| Healthcheck | `curl -fsS http://127.0.0.1:${VPN_API_PORT:-8085}/health`, 20s/5s/15s/3 | `:52-53` | file |

### 4.2 Системные пакеты
**builder (`:4-9`):** `git`, `make`, `gcc`, `libc6-dev`.
**runtime (`:28-41`):** `iproute2`, `iptables`, `nftables`, **`dnsmasq`**, `iputils-ping`, `curl`, `tcpdump`, `ca-certificates`, `python3`, **`python3-fastapi`**, **`python3-uvicorn`**, **`python3-httpx`**.
Все — **unpinned** (версии фиксирует пакетная база Ubuntu 24.04). `pydantic` — транзитивно из `python3-fastapi`.
⚠️ `procps` (`sysctl`) в явном списке отсутствует — `entrypoint.sh:12-15` вызывает `sysctl ... || true` (см. D22).

### 4.3 Собираемые из исходников бинарники
| Бинарник | Версия | Источник | Строка |
| --- | --- | --- | --- |
| `amneziawg-go` | **unpinned** — `git clone --depth 1` HEAD `amnezia-vpn/amneziawg-go`, `make` | source build | `:11-14` |
| `awg`, `awg-quick` | **unpinned** — `git clone --depth 1` HEAD `amnezia-vpn/amneziawg-tools`, `make install` | source build | `:16-19` |
| `vpnctl` | symlink `/usr/local/bin/vpnctl` → `/app/vpnctl.py` | репозиторий | `:51-52` |

Контрольных сумм / тегов / pin'ов нет ни у одного из двух апстрим-репозиториев.

### 4.4 Демон и CLI
`/app/vpn_daemon.py` (FastAPI + uvicorn + httpx, `SO_BINDTODEVICE` к `wg0`), `/app/vpnctl.py` (httpx-клиент к `127.0.0.1:$VPN_API_PORT`).
Внешние команды демона: `awg-quick up|down`, `awg show wg0 dump` (`app/vpn_daemon.py:123,128,210`).
Пробы health: `https://1.1.1.1/cdn-cgi/trace`, `https://ifconfig.me/ip`, `https://api.ipify.org`.

### 4.5 Сеть, volumes, capabilities, env
| Категория | Значение | Строка |
| --- | --- | --- |
| Порты | наружу не публикуются; внутри `8085` (REST), `53` (dnsmasq) | — |
| Networks | `vpn-gate_vpn-internal` → `172.30.0.2`; `vpn-gate_vpn-egress` → `172.31.0.2` | `:35-39` |
| devices | `/dev/net/tun:/dev/net/tun` | `:18-19` |
| Volumes | `./data/profiles:/etc/amnezia/profiles:ro`, именованный том `vpn-gateway-state:/var/lib/amnezia` | `:30-34` |
| cap_drop | `ALL` | `:8-9` |
| cap_add | `NET_ADMIN`, `NET_RAW`, `NET_BIND_SERVICE`, `SETUID`, `SETGID` | `:10-15` |
| security_opt | **`no-new-privileges:false`** (осознанно, в отличие от остальных) | `:16-17` |
| env | `VPN_API_PORT=8085`, `VPN_API_TOKEN`, `VPN_DNS_UPSTREAMS=1.1.1.1,9.9.9.9`, `VPN_MTU=1280`, `VPN_CHECK_INTERVAL=5`, `VPN_FAIL_THRESHOLD=2`, `VPN_DEFAULT_PROFILE=01_awg_fr.conf`, `VPN_PROFILES_DIR=/etc/amnezia/profiles`, `VPN_STATE_FILE=/var/lib/amnezia/state.json` | `:20-29` |

**Профили AmneziaWG в репозитории: ровно 1 файл** — `vpn-gateway/data/profiles/01_awg_fr.conf` (директивы `Jc/Jmin/Jmax/S1-S4/H1-H4/I1/HeaderProtectionKey/Rekey*/RandomTrailers/DisableCookies` — профиль AmneziaWG, `DNS=` отсутствует). Документировано 6 профилей (см. D6).

---

## 5. `hermes` — ИИ-оркестратор

### 5.1 Образ и рантайм
| Компонент | Значение | Источник | Проверено |
| --- | --- | --- | --- |
| Image | `nousresearch/hermes-agent:latest` | `hermes/docker-compose.yml:3` | file |
| Актуальный upstream (на момент проверки) | `latest`-ветка: `canary.20261130T162345Z-v0.23.5` (стабильная линейка **v0.23.5**) | hub.docker.com | external |
| Задокументированная версия в скилле | `0.22.5 → v0.23.2` (снапшот 2026-11-18) | `hermes/Data/skills/infrastructure/hermes-selfhost-ops/references/upgrade-0225-to-0232.md:3-5` | doc |
| Dockerfile | **отсутствует** | — | file |
| Код в образе | `/opt/hermes` (image layer, не git) | upgrade-ref, строка «Deploy facts» | doc |
| Команда | `gateway run` | `:20-22` | file |
| Пользователь | `HERMES_UID=10000`, `HERMES_GID=10000` | `:7-9` | file |

### 5.2 Пакеты / зависимости
Инвентаризация невозможна: состав образа не описан в репозитории. Из конфига следует использование: `tshark`, `tcpdump`, Python-скриптов в локальном `terminal` (`hermes/Data/config.yaml:37`), бинарника `tirith` (опционально, `config.yaml:296-303`), MCP-клиента. Всё **unpinned / непроверяемо**.

### 5.3 Конфигурация и скилл-контур
`hermes/Data/config.yaml` (335 строк): модель `deepseek/deepseek-v4.1-flash` (OpenRouter), `provider_routing` (baidu/alibaba/novita/deepinfra), fallback `ag/gemini-3-flash-agent` (anymodel, `ANYMODEL_API_KEY`), `database.journal_mode: wal`, `agent.max_turns: 100`, `terminal.backend: local` (`timeout: 300`, `container_cpu: 1`, `container_memory: 5120`, `container_disk: 51200`), `mcp_servers.scanner.url = http://scanner:8081/mcp` (`timeout: 240`), Telegram-платформа, плагины `hermes-session-reset-policy`.
Скилл-контур: `Data/skills/infrastructure/` — 6 скиллов + `ORCHESTRATION-MAP.md`; каталог `scanner-tool-catalog.md` объявлен как `v1.30.0 / fix×8 — 70 Tools`.

### 5.4 Сеть, volumes, capabilities, env
| Категория | Значение | Строка |
| --- | --- | --- |
| Порты | нет | — |
| Networks | `hermes_default` (`gw_priority: 100`), `hermes-scanner` (`gw_priority: 0`) | `:24-28` |
| Volumes | `./data:/opt/data` | `:17-18` |
| env_file | `./data/.env` | `:11-12` |
| cap_drop | **отсутствует** | — |
| security_opt | `no-new-privileges:true` | `:14-15` |
| env | `HERMES_UID=10000`, `HERMES_GID=10000` + содержимое `.env` (в репозитории отсутствует) | `:7-12` |

⚠️ Фактический каталог в дереве — `hermes/Data/` (заглавная `D`), compose ссылается на `./data` (см. D8).

---

## 6. Сводная таблица: что должно попасть в Базу Знаний (`docs_kb/`)

### P0 — ядро (обязательно)
| # | Объект | Контейнер | Версия / пиннинг | Почему P0 |
| --- | --- | --- | --- | --- |
| 1 | **AmneziaWG: `amneziawg-go`** | vpn-gateway | unpinned (git HEAD) | userspace-туннель, MTU 1280, обфускация; основа всей анонимизации |
| 2 | **`awg` / `awg-quick`** (amneziawg-tools) | vpn-gateway | unpinned (git HEAD) | управление туннелем из демона |
| 3 | **`dnsmasq`** | vpn-gateway | apt, unpinned | DNS-шлюз `172.30.0.2:53`, защита от утечки через `127.0.0.11` |
| 4 | **`iptables` / `nftables` + kill-switch** | vpn-gateway | apt, unpinned | `FORWARD DROP`, `-o eth0 DROP`, MASQUERADE, TCPMSS |
| 5 | **FastAPI + uvicorn + httpx** (`python3-fastapi/-uvicorn/-httpx`) | vpn-gateway | apt, unpinned | REST-демон `:8085`, `vpnctl` |
| 6 | **FastMCP (`mcp[cli]`)** | scanner | `>=1.28,<2` | 70 `@mcp.tool()`, `streamable-http :8081`, `stateless_http=True` |
| 7 | **REST API `ScannerAPI/2.0`** (stdlib `ThreadingHTTPServer`) | scanner | stdlib | `:8080`, `MAX_BODY_SIZE=64KB`, `MAX_ARGS=64`, `MAX_QUEUE_SIZE=8` |
| 8 | **`subfinder` + `findomain`** | scanner | `v2.17.0` / `10.0.1` | сбор субдоменов (`domain-baseline`, `delta-watch`) |
| 9 | **`naabu`** | scanner | `v2.7.0` | активный порт-скан в окне `06_awg_swe_no_WARP` |
| 10 | **`nmap`** | scanner | apt, unpinned | NSE-аудит, gated-профили, `service_fingerprint` |
| 11 | **`httpx`** (ProjectDiscovery) | scanner | `v1.12.0` | HTTP/TLS-пробинг, дельта `http_changed` |
| 12 | **`dnsx`** | scanner | `v1.3.1` | мультизаписной резолвинг |
| 13 | **`nuclei`** | scanner | `v3.11.1` | `nuclei_audit` (tech,ssl,headers,dns,misconfig) |
| 14 | **`katana`** | scanner | `v1.8.0` | краулинг |
| 15 | **`gobuster` / `ffuf`** | scanner | `v3.8.2` / `2.3.0` | фаззинг путей |
| 16 | **`gitleaks`** | scanner | `8.30.1` | поиск секретов, `--redact` |
| 17 | **`usql`** | scanner | `0.21.6` | SQL к внешним СУБД, маскирование паролей |
| 18 | **`jarm-go` (`jarmscan`/`jarm`)** | scanner | `0.0.7` | TLS-JARM фингерпринт (C2/IoC) |
| 19 | **`testssl.sh`** | scanner | **unpinned (git HEAD)** | глубокий TLS/SSL-аудит |
| 20 | **`theHarvester`** | scanner | `4.11.1` | OSINT-агрегатор |
| 21 | **`wafw00f`** | scanner | pip, unpinned | детект WAF |
| 22 | **`exiftool`** (`libimage-exiftool-perl`) | scanner | apt, unpinned | криминалистика метаданных, allowlist-границы |
| 23 | **SecLists** (wordlists) | scanner | **unpinned (git HEAD)** | дефолтный вордлист `ffuf`/`gobuster` |
| 24 | **Browserless / Chromium** | browser | `:latest`, unpinned | `browser_fetch`, `wait_selector`, stealth, антибот-детект |
| 25 | **SearXNG** (+ движки `google_cse/bing/yahoo/seznam/yandex`) | searxng | `:latest`, unpinned | `web_search`, приватный метапоиск |
| 26 | **SQLite (`assets.db`, `confirm.db`, WAL)** | scanner | stdlib `sqlite3` | EASM-память, дельта-движок, TTL-кэш, `CNF-` токены |
| 27 | **Hermes Agent** | hermes | `:latest` (upstream v0.23.5) | оркестратор, 6 скиллов, MCP-клиент |

### P1 — вспомогательные утилиты, драйверы и инфраструктурные обёртки
| # | Объект | Контейнер | Версия / пиннинг |
| --- | --- | --- | --- |
| 28 | `iproute2` (`ip route replace default`) | scanner, browser, searxng, vpn-gateway | apt, unpinned |
| 29 | `setpriv` (сброс привилегий + ambient `NET_RAW`) | scanner | из `util-linux`, unpinned |
| 30 | `dumb-init` | browser | из базового образа, unpinned |
| 31 | `curl` / `wget` | scanner, browser, searxng, vpn-gateway | apt/образ, unpinned |
| 32 | `dig` / `nslookup` (`dnsutils`) | scanner | apt, unpinned |
| 33 | `whois` | scanner | apt, unpinned |
| 34 | `jq`, `file`, `nc` (`netcat-openbsd`) | scanner | apt, unpinned |
| 35 | `procps`, `iputils-ping`, `iproute2`-`ss` | scanner, vpn-gateway | apt, unpinned |
| 36 | `tcpdump` | vpn-gateway | apt, unpinned |
| 37 | `pyyaml` | scanner | pip, unpinned |
| 38 | `mmh3` (MurmurHash3 для `favicon_hash`) | scanner | pip, unpinned |
| 39 | `pytest` | scanner | pip, unpinned (декларируется 9.2.0) |
| 40 | `beautifulsoup4` (`bs4`) | scanner | **отсутствует в образе** (D1) |
| 41 | `uWSGI` (`UWSGI_WORKERS=4/THREADS=4`) | searxng | из образа, unpinned |
| 42 | `/dev/net/tun` + `WG_QUICK_USERSPACE_IMPLEMENTATION` | vpn-gateway | compose/Dockerfile |
| 43 | Docker-сети `vpn-gate_vpn-internal` (`172.30.0.0/24`), `vpn-gate_vpn-egress` (`172.31.0.0/24`), `hermes-scanner`, `hermes_default` | все | external, вне compose-файлов |
| 44 | `tshark` / `tcpdump` в терминале Hermes | hermes | неподтверждено (D25) |
| 45 | `tirith` (pre-exec scanning, опционально) | hermes | неподтверждено |
| 46 | Сборочный тулчейн в финальном образе (`build-essential`, `libpcap-dev`, `pkg-config`, `libssl-dev`, `python3-dev`) | scanner | apt, unpinned — кандидат на удаление |

---

## 7. Первичные несоответствия (файл:строка)

### Критичные (ломают функциональность / безопасность)

| ID | Несоответствие | Точные ссылки |
| --- | --- | --- |
| **D1** | Код импортирует `bs4.BeautifulSoup`, но `beautifulsoup4` **не устанавливается** в образе → `html_artifacts` падает с `ImportError` при первом вызове | `scanner/tools/html_artifacts.py:13` ↔ `scanner/Dockerfile:80-90` (список pip: `mcp[cli]`, `pip`, `setuptools`, `wheel`, `pyyaml`, `mmh3`, `pytest`, `wafw00f`) |
| **D2** | Документация утверждает запуск через `gosu`, фактически используется `setpriv`; пакет `gosu` в образ **не устанавливается** | `readme_scanner.md:51` ↔ `scanner/start-scanner.sh:95-100`, `scanner/Dockerfile:28-54` |
| **D3** | Приватный ключ AmneziaWG закоммичен, несмотря на правило «не коммитить приватные ключи AmneziaWG» и строчку в `.gitignore` (файл уже отслеживается git) | `vpn-gateway/data/profiles/01_awg_fr.conf:4` (`PrivateKey`), `:28` (`PresharedKey`) ↔ `.gitignore:7` (`data/profiles/*.conf`), `AGENTS.md` (Hard Invariants §5) |
| **D4** | `readme_all.md` обещает `no-new-privileges:true` для `scanner`, `browser`, `searxng`; у `browser` блок `security_opt` **отсутствует** | `readme_all.md:89` ↔ `browser/docker-compose.yml` (нет `security_opt`) ↔ `scanner/docker-compose.yml:49-51`, `searxng/docker-compose.yml:31-32` |
| **D5** | Том Hermes смонтирован на несуществующий путь: compose ссылается на `./data`, в дереве — `hermes/Data/` (регистр значим в Linux) → пустой `/opt/data` + отсутствующий `env_file` | `hermes/docker-compose.yml:12` (`./data/.env`), `:18` (`./data:/opt/data`) ↔ фактический путь `hermes/Data/` |
| **D6** | Заявлено 6 профилей AmneziaWG, в репозитории — **1** файл (`01_awg_fr.conf`); `02…06` отсутствуют, включая критичный `06_awg_swe_no_WARP.conf` | `readme_vpn_gateway.md:3,44-51` ↔ `vpn-gateway/data/profiles/` (1 файл) |
| **D7** | `secret_key` SearXNG — плейсхолдер `secret_key` вместо сгенерированного значения | `searxng/searxng/settings.yml:8` |
| **D8** | Каталоги `exiftool`/`gitleaks` allowlist не создаются: стартер делает только `jobs/locks/logs/emails`, `/opt/data/uploads` и `/opt/data/scanner/repos` не инициализированы (и каталога `scanner/data/` в репозитории нет) | `scanner/start-scanner.sh:104-110` ↔ `scanner/tools/exiftool.py:14`, `scanner/tools/gitleaks.py:15` |
| **D9** | В коде есть escape-hatch'и, обходящие security-ворота, нигде в документации не описаны | `scanner/wrappers/executor.py:62` (`SKIP_VPN_ROUTE_CHECK`), `scanner/tools/vpn_ctl.py:53` (`SKIP_VPN_TOKEN_CHECK`) ↔ `readme_scanner.md` / `AGENTS.md` (не упоминаются) |

### Существенные (воспроизводимость / консистентность)

| ID | Несоответствие | Точные ссылки |
| --- | --- | --- |
| **D10** | Все базовые образы — плавающие, без digest | `scanner/Dockerfile:1` (`ubuntu:24.04`), `browser/Dockerfile:1` (`browserless/chromium:latest`), `vpn-gateway/Dockerfile:2` (`golang:bookworm`), `:22` (`ubuntu:24.04`), `searxng/docker-compose.yml:3` (`searxng:latest`), `hermes/docker-compose.yml:3` (`hermes-agent:latest`) |
| **D11** | Нет ни одного лок-файла/манифеста зависимостей (`requirements*.txt`, `pyproject.toml`, `package.json`, `go.mod`) — сборка невоспроизводима | всё дерево `~/scanner/work` |
| **D12** | `testssl.sh` и SecLists клонируются с HEAD без тега/commit-pin | `scanner/Dockerfile:97-98` (testssl), `:247-248` (SecLists) |
| **D13** | `amneziawg-go` и `amneziawg-tools` собираются с HEAD без тега и без контрольных сумм | `vpn-gateway/Dockerfile:11` (`amneziawg-go`), `:16` (`amneziawg-tools`) |
| **D14** | `pytest` декларируется как «9.2.0 в образе», в Dockerfile — без пиннинга | `readme_scanner.md:39`, `ROADMAP.md:13` ↔ `scanner/Dockerfile:88` |
| **D15** | `VPN_PROBE_TIMEOUT` описан как переменная окружения compose, в compose её нет (живёт только дефолт кода) | `readme_vpn_gateway.md:81,97` ↔ `vpn-gateway/docker-compose.yml:20-29` ↔ `vpn-gateway/app/vpn_daemon.py:24` |
| **D16** | Расхождение exit-IP профиля `04_awg_pl`: `104.28.244.231` в readme против `104.28.212.229` в скилл-инвентаре | `readme_vpn_gateway.md:60` ↔ `hermes/Data/skills/infrastructure/network-surface-recon/references/vpn-gateway-inventory.md:16` |
| **D17** | readme фиксирует `eth0` = egress, `eth1` = internal, но compose перечисляет `vpn-internal` **первым**, а `entrypoint.sh` определяет egress как интерфейс дефолтного маршрута → риск инверсии `FORWARD`-правил. Требует рантайм-проверки | `readme_vpn_gateway.md:11-12` ↔ `vpn-gateway/docker-compose.yml:35-39` ↔ `vpn-gateway/scripts/entrypoint.sh:20-33,45-53` |
| **D18** | `sysctl` в entrypoint используется с `\|\| true`, пакет `procps` в runtime-образе явно не установлен → `ip_forward`/отключение IPv6 могут молча не примениться | `vpn-gateway/scripts/entrypoint.sh:12-15` ↔ `vpn-gateway/Dockerfile:28-41` |
| **D19** | Healthcheck `browser` вызывает `curl`, но Dockerfile ставит только `iproute2`; наличие `curl` в апстрим-образе не подтверждено | `browser/docker-compose.yml:27` ↔ `browser/Dockerfile:4` |
| **D20** | Env-переменные, читаемые кодом, не объявлены в compose: `CENSYS_API_SECRET`, `BROWSER_API_URL` | `scanner/tools/censys_view.py:28`, `scanner/tools/browser.py:23` ↔ `scanner/docker-compose.yml:12-38` |
| **D21** | Hermes-конфиг утверждает, что `exiftool`/`gitleaks` принимают пути «внутри `/opt/data` или `/tmp` сканера», тогда как инвариант проекта и код `/tmp` отсекают | `hermes/Data/config.yaml:37` ↔ `AGENTS.md` (Hard Invariants §3), `readme_scanner.md` §2.3 |
| **D22** | `readme_all.md:89` перечисляет статические адреса только для 4 сервисов; `hermes` в `vpn-gate_vpn-internal` не состоит и статического IP не имеет — доступ идёт через `hermes-scanner` | `readme_all.md:89` ↔ `hermes/docker-compose.yml:24-28` |
| **D23** | Версия Hermes в скилле (`0.22.5 → v0.23.2`, 2026-11-18) отстаёт от upstream (`v0.23.5` на 2026-11-30), при этом образ тянется как `:latest` — зафиксированная версия нигде не указана | `hermes/Data/skills/infrastructure/hermes-selfhost-ops/references/upgrade-0225-to-0232.md:3-5` ↔ `hermes/docker-compose.yml:3` |
| **D24** | `browser/docker-compose.yml` не содержит ключа `ports:` вообще, тогда как `scanner`/`searxng` явно пишут `ports: []` — стилистически несогласовано, «не публикуется» следует из отсутствия ключа | `browser/docker-compose.yml` ↔ `scanner/docker-compose.yml:67`, `searxng/docker-compose.yml:52` |
| **D25** | Hermes-конфиг предполагает наличие `tshark`/`tcpdump`/`tirith` в образе агента; наличие не подтверждено (образ не запускался) | `hermes/Data/config.yaml:37`, `:296-303` |
| **D26** | В финальном образе `scanner` остаются сборочные пакеты (`build-essential`, `libpcap-dev`, `pkg-config`, `libssl-dev`, `python3-dev`) — раздувание и лишняя поверхность атаки | `scanner/Dockerfile:45-53` |

---

## 8. Что осталось непроверенным (для Этапа 2)

1. Реальные версии в рантайме: `docker exec scanner /opt/venv/bin/pip freeze`, `dpkg -l`, `nmap --version`, `exiftool -ver`, `nuclei -version`.
2. Фактическая версия Chromium и наличие `curl`/`dumb-init` в `browserless/chromium:latest`.
3. Состав апстрим-образов `searxng:latest` и `nousresearch/hermes-agent:latest` (apt/pip/tshark).
4. Имена интерфейсов в `vpn-gateway` (`ip -o link`) — проверка D17.
5. Наличие `/opt/data/uploads` и `/opt/data/scanner/repos` в живом контейнере — проверка D8.
6. Работоспособность `html_artifacts` (`browser_fetch` → `html_artifacts`) — проверка D1.
