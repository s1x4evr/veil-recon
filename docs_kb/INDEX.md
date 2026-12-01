# docs_kb — локальная база фактов по инструментам контура

Компактные справки, собранные **из рантайма**, а не из документации: `docker compose build`,
`docker run --rm --entrypoint /bin/sh <image> -c '… --help'`, живые HTTP-запросы к контейнерам.
Дата снятия фактов: **2026-11-30**; обновлено после фиксов Batch 1–4 (пересборка **2026-12-01**).

Назначение — опора для ревью кода и разработки: точные флаги, дефолты, коды ошибок, что реально
работает (или не работает) в образах этого проекта.

## Методика

1. Сборка/пулл каждого образа (`reports/BUILD_ISSUES.md` §1).
2. `--version` / `--help` каждого бинарника внутри образа → сырые дампы в `/tmp/kb/help/*.txt`.
3. Проба поведения: привилегии (`setpriv` + `CAP_NET_RAW`), живые HTTP-запросы к `searxng`
   и `browser` в сети `vpn-gate_vpn-internal`.
4. Сверка с `Dockerfile` / `docker-compose.yml` репозитория: что заявлено vs что в образе.

## scanner (образ `scanner-scanner:latest`, Ubuntu 24.04.5)

| Файл | Содержание |
| --- | --- |
| `scanner/runtime.md` | Все версии (pinned ARG vs факт), Python-стек (`pip freeze`), apt-бинарники, чего в образе нет |
| `scanner/subfinder.md` | v2.17.0 — флаги, источники, работа без API-ключей |
| `scanner/findomain.md` | 10.0.1 — флаги, движки, вывод |
| `scanner/httpx.md` | v1.12.0 — флаги, форматы вывода, `-jarm`, нерабочий `-headless` |
| `scanner/dnsx.md` | v1.3.1 — флаги, A/AAAA/MX и т.д. |
| `scanner/naabu.md` | v2.7.0 — флаги; `-s c` по умолчанию, SYN работает под `CAP_NET_RAW` |
| `scanner/katana.md` | v1.8.0 — флаги; headless только через внешний CDP |
| `scanner/nmap.md` | 7.94SVN — флаги + таблица привилегий (`-sS` требует `--privileged`); `vulscan` в образе нет, `vulners.nse` есть |
| `scanner/gobuster.md` | 3.8.2 — подкоманды и флаги `dir` |
| `scanner/ffuf.md` | 2.3.0 — флаги, matchers/filters, `-noninteractive` |
| `scanner/nuclei.md` | v3.11.1 — флаги; шаблоны v10.4.7 в образе (`/opt/tools/nuclei-templates`, 13510 .yaml) |
| `scanner/gitleaks.md` | 8.30.1 — `dir`/`git`/`detect`; `detect` на не-git цели даёт ложный негатив; риски `--follow-symlinks`, `--redact` |
| `scanner/exiftool.md` | 12.76 — флаги и фактический JSON |
| `scanner/testssl.md` | 3.3dev, пин `TESTSSL_REF`; работает (`bsdextrautils`/`hexdump`); ниже — разбор исходного отказа (exit 244) |
| `scanner/theharvester.md` | 4.11.1 — флаги, 50+ источников |
| `scanner/wafw00f.md` | 2.4.2 — флаги, позиционные URL |
| `scanner/usql.md` | 0.21.6 — флаги, `-w` против зависания на пароле |
| `scanner/jarm.md` | jarm-go 0.0.7 — только `-p -q -r -w` (не python-`jarm`) |
| `scanner/wordlists.md` | SecLists 485 MB; `rockyou.txt` нет |
| `scanner/misc-cli.md` | `curl`/`openssl`/`dig`/`whois`/`nc`/`jq`/`sqlite3` — версии и следствия |

## vpn-gateway

| Файл | Содержание |
| --- | --- |
| `vpn-gateway/runtime.md` | `sysctl` (запись падает: RO FS), `iproute2`, nftables-бэкенд iptables, `dnsmasq`, `tcpdump`, Python 3.12.3, FastAPI 0.101.0, **pydantic v1.10.14** |
| `vpn-gateway/amneziawg-go.md` | `amneziawg-go` — флаги и поведение |

## searxng (образ `searxng/searxng:latest`)

| Файл | Содержание |
| --- | --- |
| `searxng/runtime.md` | Python 3.14.8, **granian 2.8.9** (не uwsgi), env-алиасы, наш compose-контур |
| `searxng/api.md` | Живые коды ответов `/search`, `/config`, `/healthz`; структура JSON; `format=csv` → 403 |

## browser (образ `browser-browser:latest`)

| Файл | Содержание |
| --- | --- |
| `browser/runtime.md` | Node 26.13.1, browserless 2.64.4, Chromium 159.0.8154.6, entrypoint, env-контракт v2 (`CONCURRENT`/`QUEUED`/`TIMEOUT`) |
| `browser/api.md` | Все HTTP/WS-маршруты + коды (400/401/500); контракт `POST /content` и заголовок `X-Response-Code` |

## hermes (образ `nousresearch/hermes-agent:latest`)

| Файл | Содержание |
| --- | --- |
| `hermes/runtime.md` | v0.23.5, Node 26.12.1, Python 3.14.9, список тулзов (чего нет), CLI-команды, compose-профиль (caps/лимиты/healthcheck/`osint-uploads`) |
| `hermes/config.md` | Разбор `data/config.yaml`: модель/routing, terminal, MCP `scanner`, 18 auxiliary-слотов, guardrails |

## Ключевые «грабли» (быстрый список)

| Факт | Где |
| --- | --- |
| `nmap -sS` под uid=1001 требует `--privileged` | `scanner/nmap.md` |
| `naabu` по умолчанию `-s c` (CONNECT), не SYN | `scanner/naabu.md` |
| `testssl.sh` падал с exit 244 (нет `hexdump`) — исправлено в Batch 3A | `scanner/testssl.md` |
| `nuclei` без шаблонов в образе — исправлено в Batch 3A | `scanner/nuclei.md` |
| `nuclei -project-path` по умолчанию `/tmp` (запрещён политиками) | `scanner/nuclei.md` |
| `gitleaks --follow-symlinks` ломает allowlist | `scanner/gitleaks.md` |
| `gitleaks` пишет сырые секреты в отчёт без `--redact` | `scanner/gitleaks.md` |
| `usql` без `-w` зависает на запросе пароля | `scanner/usql.md` |
| `ffuf` без `-noninteractive` ждёт ввод в не-TTY | `scanner/ffuf.md` |
| `katana`/`httpx` headless нерабочи локально | `scanner/katana.md`, `scanner/httpx.md` |
| `pydantic` v1 в `vpn-gateway` vs v2 в `scanner`/`searxng` | `vpn-gateway/runtime.md` |
| browserless: ошибка цели → HTTP **500**, не 502/504 | `browser/api.md` |
| SearXNG: `format=csv` → 403, пустой `q` → 400 | `searxng/api.md` |
| `gitleaks detect` на не-git цели → «no leaks found» при rc=0 (ложный негатив) | `scanner/gitleaks.md` |
| `MAX_QUEUE_LENGTH` / `UWSGI_*` — мёртвые env (исправлено в Batch 3B) | `browser/runtime.md`, `searxng/runtime.md` |

## Покрытие и пробелы

Покрыто: 5 сервисов, 20 инструментов scanner с полными флагами, HTTP API `searxng` и `browser`,
привилегированные пути `nmap`/`naabu`.

Не покрыто (осознанно/пока недоступно):

- `docs_kb/hermes/skills.md` — разбор контура `data/skills/infrastructure/` и `ORCHESTRATION-MAP.md`
  (это промпт-контур, а не CLI-факты).
- Внутренности `scanner_mcp/server.py` (70 инструментов) — справочник по MCP-контрактам живёт в
  `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md`.
- Флаги `dnsmasq`/`amneziawg-go` в части конфигурационных файлов AmneziaWG (приватные ключи не читаются).

✅ Закрыто пересборкой 2026-12-01: `nuclei`-шаблоны и `testssl` (`bsdextrautils` + пин `TESTSSL_REF`)
больше не требуют правки `Dockerfile` — изменения в образе, факты обновлены в `scanner/*.md`.
