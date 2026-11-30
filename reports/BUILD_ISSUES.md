# BUILD_ISSUES — статус сборки образов и найденные расхождения

Дата проверки: **2026-11-30**. Все образы собирались/тянулись на этом хосте, образы остаются в
`docker images`.

## 1. Статус сборки образов

| Сервис | Команда | Результат |
| --- | --- | --- |
| `scanner` | `docker compose -f scanner/docker-compose.yml build --pull` | ✅ успех (`scanner-scanner:latest`) |
| `browser` | `docker compose -f browser/docker-compose.yml build --pull` | ✅ успех (`browser-browser:latest`, база `ghcr.io/browserless/chromium:latest`) |
| `vpn-gateway` | `docker compose -f vpn-gateway/docker-compose.yml build --pull` | ✅ успех |
| `searxng` | `docker pull searxng/searxng:latest` | ✅ успех (`sha256:7d1e975e820c…`, created 2026-11-30) |
| `hermes` | `docker pull nousresearch/hermes-agent:latest` | ✅ успех |

Сборочных падений нет. Проблемы — конфигурационные и рантайм-расхождения.

## 2. 🔴 Находки (по убыванию критичности)

| # | Где | Факт | Последствие |
| --- | --- | --- | --- |
| 1 | `hermes/docker-compose.yml` | `env_file: ./data/.env` и `volumes: ./data:/opt/data`, а в репозитории каталог — **`Data/`** | `docker compose config` падает: `env file …/hermes/data/.env not found` (exit=1). Hermes в этом checkout не поднимается |
| 2 | `scanner` образ | **`nuclei-templates` отсутствуют** (`/root/nuclei-templates`, `/opt/tools/data/nuclei-templates` нет) | `nuclei_audit` без явного `-ud` пытается скачать шаблоны из GitHub; без egress — пустой результат |
| 3 | `scanner/Dockerfile` | `testssl.sh` клонируется `--depth 1` **без пина версии**; в образе **нет `hexdump`** | `/opt/tools/bin/testssl` падает мгновенно: `Fatal error: You need to install hexdump…`, **exit 244** |
| 4 | `scanner` образ | `nmap -sS` под `uid=1001` + `CAP_NET_RAW` → `You requested a scan type which requires root privileges.` | SYN-скан возможен только с флагом `--privileged` (или `-sT`) |
| 5 | `browser/docker-compose.yml` | `MAX_QUEUE_LENGTH=5` не читается browserless 2.64.4 (`/config` → `queued: 10`); `REJECT_UNAUTHORIZED`, `ENABLE_DEBUGGER`, `DEFAULT_BLOCK_ADS`, `DEFAULT_STEALTH`, `DEFAULT_LAUNCH_ARGS` — имена времён v1 | Реальная очередь — 10, а не 5; stealth/launch-арги не применяются |
| 6 | `searxng/docker-compose.yml` | `UWSGI_WORKERS=4`, `UWSGI_THREADS=4` | Мёртвые переменные: образ запускает **granian 2.8.9**, uwsgi отсутствует |
| 7 | `scanner` образ | `playwright` (Python) установлен, браузеров нет | Любой код на `playwright.sync_api` падает; headless-режимы `httpx -headless` / `katana -hl` нерабочи без внешнего CDP (`-cdp-endpoint`, `-cwu`) |
| 8 | `hermes` образ | `tshark`, `tcpdump`, `jq`, `ip`, `nmap`, `tirith` отсутствуют, при этом `terminal.backend: local` и персона ссылается на `tshark`/`tcpdump` | Инструкции агенту указывают на несуществующие бинарники; tirith pre-exec scanning неактивен |
| 9 | `hermes/Data/config.yaml` | `platforms.telegram.home_channel` = плейсхолдеры `'chat_id'` / `'name'` / `'user_id'` | Telegram-платформа включена, но домашний канал не настроен |
| 10 | `searxng/searxng/settings.yml` | `base_url: http://127.0.0.1:8080/`, контейнер слушает `0.0.0.0:8080`, вызывается как `searxng:8080` | Расхождение влияет на абсолютные ссылки и per-engine limiter |
| 11 | `scanner` образ | `rockyou.txt`, `/usr/share/wordlists` отсутствуют | Дефолты словарей вида `rockyou.txt` — мёртвые пути; доступны только SecLists из `/opt/tools/wordlists` |

## 3. Что проверено живыми запросами (не по докам)

- SearXNG: `GET /search?format=json` → 200; `format=csv` → **403**; `format=json` без `q` → **400 `{"error":"No query"}`**; `format=invalid` → 200 HTML; `/config` → 258 движков.
- browserless: `POST /content` с неверной схемой → **400** (`must be object` / `must NOT have additional properties`); недоступная цель → **500** через 5.7 с; `TOKEN` → `/config` без токена **401**.
- scanner: `subfinder` без ключей (crtsh) работает; `httpx -headless` падает; `naabu -s syn` работает; `testssl` exit 244.

## 4. Детали

Полные справочные карточки — `docs_kb/INDEX.md`.
