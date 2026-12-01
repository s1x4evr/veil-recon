# Документация архитектуры и компонентов сервиса Scanner

Комплекс **Scanner** представляет собой изолированную подсистему разведки (OSINT), цифровой криминалистики (DFIR), аудита сетевой инфраструктуры и непрерывного мониторинга поверхности атаки (EASM). Сервис предоставляет стандартизированный интерфейс для ИИ-агентов через протокол **Model Context Protocol (FastMCP, 70 инструментов)** поверх внутреннего REST API (`ScannerAPI/2.0`).

---

## 1. Общая структура проекта

```text
.
├── api/                  # Внутренний HTTP API и подсистема управления задачами
│   ├── __init__.py
│   ├── jobs.py           # Менеджер асинхронных задач (UUID, очередь, автоочистка, маскирование usql)
│   └── server.py         # REST API (ThreadingHTTPServer: /health, /execute, /jobs, /jobs/<uuid>)
├── configs/              # Конфигурация политик, лимитов и сценариев
│   ├── policy.yaml       # Таймауты, права VPN, уровни риска и cache_ttl утилит
│   └── runbooks/         # Декларативные YAML-контракты сценариев аудита
│       ├── delta-watch.yaml
│       ├── domain-baseline.yaml
│       └── ip-triage.yaml
├── data/                 # Docker Volume (./data -> /opt/data)
│   ├── uploads/          # Разрешённая директория загрузок для exiftool / gitleaks
│   └── scanner/          # Персистентные данные (/opt/data/scanner)
│       ├── assets.db     # SQLite БД (assets, snapshots, events, api_cache)
│       ├── confirm.db    # SQLite-хранилище одноразовых токенов подтверждения (CNF-...)
│       ├── emails/       # Кэш результатов сбора почтовых адресов
│       ├── jobs/         # JSON-артефакты и статусы фоновых воркеров
│       ├── locks/        # Файловые блокировки (execution.lock) с динамическим TTL
│       ├── logs/         # Журналы аудита (audit.jsonl с авторотацией)
│       ├── repos/        # Разрешённая директория репозиториев для gitleaks
│       └── quotas.json   # Счётчики суточных и месячных лимитов внешних API
├── docker-compose.yml    # Сервисы, внешние сети (`external: true`), cap_add, security_opt, VPN_API_TOKEN + 6 API-ключей
├── Dockerfile            # Инструкция сборки контейнера (Ubuntu 24.04 + /opt/venv + бинарники + seclists)
├── .env.example          # Шаблон секретов: VPN_API_TOKEN (обязателен), 6 API-ключей, закомментированные байпасы
├── start-scanner.sh      # Инициализация маршрутизации, DNS, /etc/hosts и запуск сервисов
├── scanner_mcp/          # Реализация сервера Model Context Protocol
│   ├── __init__.py
│   └── server.py         # FastMCP сервер (streamable-http, порт 8081, 70 @mcp.tool())
├── tests/                # Регрессионный набор тестов безопасности
│   └── test_security_gates.py  # 63 теста (pytest 9.2.0 в /opt/venv)
├── tools/                # Аналитические модули, обёртки утилит и EASM-инструменты
└── wrappers/             # Слой безопасности, политик, квот, блокировок, подтверждений и SQLite
```

---

## 2. Архитектурные уровни подсистемы

### 2.1. Уровень сетевой изоляции и инициализации (`start-scanner.sh`, `Dockerfile`)
* **Сетевой шлюз:** Контейнер работает с минимально необходимыми привилегиями (`NET_ADMIN`, `NET_RAW` и сбросом прав), `no-new-privileges:true`, `tmpfs` для `/tmp` и без публикации портов наружу (`ports: []`). Стартовый скрипт вычисляет интерфейс подсети `vpn-internal` (`172.30.0.0/24`), перенаправляет маршрут по умолчанию на `172.30.0.2`, фиксирует `/etc/resolv.conf` на VPN-шлюз и прописывает `/etc/hosts` для `searxng` и `browser`.
* **Внешние сети и порядок запуска:** `scanner` состоит в `vpn-gate_vpn-internal` (`172.30.0.0/24`, IP `.3`) и `hermes-scanner` (`172.18.0.0/16`, алиас `scanner-api`); обе объявлены `external: true` и создаются `bootstrap-networks.sh` (идемпотентен, режимы `--check` / `--recreate`, вывод `PLAN` / `APPLIED` / `VERIFY`). Полная конфигурация сетей контура: `vpn-gate_vpn-internal` (`172.30.0.0/24`, `internal`), `vpn-gate_vpn-egress` (`172.31.0.0/24`), `hermes-scanner` (`172.18.0.0/16`, `internal`), `hermes_default` (`172.19.0.0/16`). Порядок запуска: `bootstrap-networks.sh` → `vpn-gateway` → `scanner` → `searxng` → `browser`.
* **Публикуемые порты:** наружу опубликован только MCP (`0.0.0.0:8081`); внутренний REST API привязан к `127.0.0.1:8080` (`SCANNER_API_HOST`), чтобы `/execute` и `/jobs` были недоступны ни с хоста, ни из соседних контейнеров. Хостовый проброс `127.0.0.1:18080:8080` закомментирован в `docker-compose.yml` — только для локальной отладки.
* **Fail-closed защита маршрута:** Перед запуском инструментов `wrappers/executor.py` сверяет таблицу `/proc/net/route` с ожидаемым шлюзом `EXPECTED_VPN_GATEWAY` (`172.30.0.2`); управление шлюзом требует `VPN_API_TOKEN` (в compose — `:?`, т.е. старт без него невозможен), адрес API шлюза задаёт `VPN_GATEWAY_IP`.
* **Тестовые байпасы (не для прод-контуре):** `SKIP_VPN_ROUTE_CHECK` (`wrappers/executor.py`) и `SKIP_VPN_TOKEN_CHECK` (`tools/vpn_ctl.py`) используются исключительно регрессионными тестами. В `docker-compose.yml` и `scanner/.env` их быть не должно — иначе падение туннеля или отсутствие токена остаются незамеченными.
* **Сброс привилегий:** После настройки сети сервисы запускаются через `gosu` под непривилегированным пользователем `scanner` (`UID 1000`).

### 2.2. Уровень интеграции и API (`scanner_mcp/`, `api/`)
* **`scanner_mcp/server.py`:** FastMCP-сервер (`streamable-http`, `stateless_http=True`, порт `8081`). Экспортирует **70 типизированных `@mcp.tool()`** с пробросом `timeout` в полезной нагрузке к REST API (`SCANNER_API_TIMEOUT=40` по умолчанию для HTTP-клиента). Поскольку обработчики MCP объявлены как синхронные `def`, активный foreground-вызов (например, `theharvester`) сериализует все параллельные MCP-запросы на время своего выполнения.
* **`api/server.py`:** Локальный REST API (`ScannerAPI/2.0`, stdlib `ThreadingHTTPServer`, `SCANNER_API_HOST=127.0.0.1`, порт `8080`, `MAX_BODY_SIZE=64 KB`, `MAX_ARGS=64`). Обрабатывает синхронные вызовы (`POST /execute`), постановку задач в очередь (`POST /jobs`), состояние здоровья (`GET /health`) и унифицированный опрос статуса (`GET /jobs/<uuid>`), поддерживая как задачи в памяти `JobManager`, так и detached-воркеры в `/opt/data/scanner/jobs/<uuid>.json`.
* **`api/jobs.py`:** Потокобезопасный менеджер очереди (`MAX_QUEUE_SIZE=8`) с маскированием паролей `usql` при сериализации и фоновой очисткой завершённых джоб, orphan-артефактов и `.tmp`-файлов (`JOB_RETENTION_SECONDS=3600`, интервал `300s`). Свип retention удаляет только терминальные статусы (`finished`/`error`/`partial`): записи `queued`/`starting`/`running` сохраняются даже при mtime старше окна — иначе живой джоб теряется вместе с `.out`-артефактом.

### 2.3. Уровень защиты, политик, слотов и квотирования (`wrappers/`)
* **`wrappers/validation.py`:** Единый слой валидации целей и путей:
  * Проверка синтаксиса IPv4/IPv6, CIDR, FQDN, сервисных DNS-имён (`_dmarc`, `_domainkey`) и URL.
  * Защита от SSRF и DNS-rebinding (`check_target`, `parse_and_validate_url`, `validate_url`): блокировка loopback, RFC 1918, link-local, multicast, спецблоков IANA, IPv4-mapped IPv6 и нестандартных схем (`file://`, `gopher://`).
  * **IP-пиннинг:** `httpx`, `katana`, `nuclei_audit`, `ffuf`, `wafw00f`, `curl` (включая IPv6), `jarm`, `naabu`, `testssl` и `service_fingerprint` закрепляют подключение за провалидированным публичным IP. `dns` фильтрует приватные IP в ответах `A`/`AAAA`; `dnsx` отклоняет домены, резолвящиеся во внутренние сети.
  * **Файловые границы (`validate_path_within`):** Запрет симлинков и выхода за разрешённые каталоги (`/tmp` отсекается до обращения к ФС):
    * `exiftool`: `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools`;
    * `gitleaks`: `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner`.
* **`wrappers/policy.py`:** Чтение `configs/policy.yaml` (`enabled`, `timeout`, `max_timeout`, `max_output`, `cache_ttl`).
* **`wrappers/quotas.py`:** Атомарный учёт 8 квотируемых сервисов (`censys`, `virustotal`, `abuseipdb`, `urlscan`, `otx`, `circl`, `abuse_ch`, `xposedornot`) и 6 API-ключей (`VIRUSTOTAL_API_KEY`, `CENSYS_API_TOKEN`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `URLSCAN_API_KEY`, `ABUSE_CH_API_KEY`); имя ключа обязано отражать фактический бэкенд (`email_breach_check` ходит в XposedOrNot, поэтому ключ — `xposedornot`, а не `hibp`). Соблюдение `min_interval` вне файловой блокировки, автоматический возврат квоты (`refund`) при таймауте/ошибке апстрима и автосброс дневных лимитов по UTC.
* **`wrappers/limits.py` и `wrappers/executor.py`:**
  * Глобальный неблокирующий слот `locks/execution.lock` (`MAX_CONCURRENT_PROCESSES=1`, `fcntl.flock(LOCK_EX | LOCK_NB)`) с динамическим TTL stale-break (`effective_timeout + 15s`).
  * **`NO_SLOT_TOOLS` (21 запись в коде = 20 MCP-инструментов + внутренний модуль `vpn_ctl`):** 7 поллеров `*_status` (`nmap_status`, `naabu_status`, `subfinder_status`, `nuclei_status`, `testssl_status`, `ffuf_status`, `gobuster_status`), `asset_manage`, `asset_snapshot`, `asset_diff`, `get_runbook`, `enrich_ip`, `enrich_domain`, `enrich_cve`, `cve_enrich`, `bulk_ip`, `bulk_dns`, `api_limits`, `speedtest`, `web_search` и внутренний модуль `vpn_ctl`.
  * **Граница `vpn_ctl` / `gateway_*`:** `vpn_ctl` — имя внутреннего Python-модуля (`tools/vpn_ctl.py`), а не MCP-инструмент; в MCP выведено семейство `gateway_*` (`gateway_status`, `gateway_profiles`, `gateway_switch`, `gateway_rotate`, `gateway_check`). Обход слота действует только относительно **фоновых** джоб (`naabu`, `nmap` и др.); при синхронных foreground-вызовах все запросы проходят общую очередь MCP.
* **`wrappers/confirmation.py`:** Одноразовые SQLite-токены подтверждения (`CNF-...`, TTL `300s`) с привязкой к конкретным параметрам команды. Обязательны для агрессивных профилей `nmap` (`os`, `aggressive`, `vuln`, `vulners`, `full-ports`, `ids-audit`) и мутаций VPN-шлюза (`gateway_switch`, `gateway_rotate`; клиентские флаги `--confirmed`/`--confirm` запрещены).
* **`wrappers/common.py`:** Стандартизация ответов (`success`/`failure`), лимитирование размера ответов (`_enforce_max_output`, `read_limited_response`), запись в `audit.jsonl` (с маскированием паролей `usql` и авторотацией при 32 МБ).

### 2.4. Слой персистентности, EASM и TTL-кэша (`wrappers/storage.py`)
Локальная база SQLite `/opt/data/scanner/assets.db` работает в режиме `WAL` с `busy_timeout=5000` и содержит 4 таблицы:
* **`assets`:** Инвентарь целей (`target`, `asset_type` [`domain`/`subdomain`/`ip`/`url`/`dns_record`], `ownership` [`verified`/`observed`/`ignored`], `lifecycle` [`active`/`superseded`/`archived`], `notes`, `first_seen`, `last_seen`).
* **`snapshots`:** Нормализованные срезы состояния по парам `(asset_id, source_tool)` с SHA-256 хэшем детерминированного JSON (отдельные ключи `doh_dns:<TYPE>`). `record_snapshot()` отклоняет записи со `status == "error"` и передаёт `preserve_existing=True` в `upsert_asset()`, гарантируя, что новые снимки не перезаписывают `asset_type`, `ownership` (включая `ignored`) и `lifecycle` существующего актива (для явного изменения метаданных используется `asset_manage`).
* **`events`:** Типизированная дельта изменений (`new_asset`, `port_opened`, `port_closed`, `dns_changed`, `tls_changed`, `policy_weakened`, `http_changed`, `state_changed`) с уровнем критичности (включая `high` для `SENSITIVE_PORTS`) и подтверждением (`acknowledged`). Для активов со статусом `ignored`, `superseded` или `archived` генерация событий подавляется.
* **`api_cache`:** TTL-кэш ответов внешних API (в `configs/policy.yaml` включён `cache_ttl` для `virustotal`, `censys_view`, `abuseipdb_check`, `shodan_ip`; хуки кэширования также реализованы в `otx` и `censys_search`), возвращающий флаг `"cached": true` с поддержкой обхода (`--no-cache`).

---

## 3. Каталог модулей и инструментов (`tools/`)

### 3.1. EASM-память и декларативные ранбуки
* **`asset_manage.py`** — управление реестром активов (`upsert`, `get`, `list`, `set_ownership`, `set_lifecycle`, `ack`).
* **`asset_snapshot.py`** — нормализация и сохранение результатов (`subfinder`, `naabu`, `dnsx`, `doh_dns`, `httpx` и др.) по прямому JSON или `job_id` завершённой фоновой задачи с автоматическим расчётом дельты.
* **`asset_diff.py`** — выдача компактного списка событий изменений для оркестратора и cron-алертинга.
* **`runbook.py` (`get_runbook`)** — загрузка YAML-контрактов из `configs/runbooks/` (`domain-baseline`, `delta-watch`, `ip-triage`) с защитой от Path Traversal.

### 3.2. Триаж и Threat Intelligence
* **`bulk_ip.py`** — параллельный триаж пулов до 50 IP (BGPView, ThreatFox, AbuseIPDB) с защитой от ложного `CLEAN` (`UNVERIFIED` при сбое источников).
* **`abuse_ch.py`** — проверка IoC по базам abuse.ch (`threatfox`, `urlhaus`, `malwarebazaar`) с явным полем `sources_failed`.
* **`abuseipdb_check.py`** — репутация IP в AbuseIPDB (с SQLite TTL-кэшем и возвратом квоты при сбое).
* **`virustotal.py`** — скоринг доменов, IP и хэшей через VirusTotal API v3 (TTL-кэш, темп ~4 req/min).
* **`otx.py`** — пассивные индикаторы и пульсы AlienVault OTX.
* **`urlscan.py`** — поиск (`search`) и отправка (`submit`) URL в URLScan.io с валидированной сборкой URL результата по UUID.

### 3.3. Сетевая инфраструктура и маршрутизация
* **`bgpview.py`** — определение ASN, провайдера и BGP-префикса.
* **`robtex_ip.py`** — маршруты BGP, GeoIP и пассивный rDNS через Robtex.
* **`whois.py` / `rdap.py`** — регистрационные данные доменов и публичных IP-блоков.
* **`network.py` / `vpn_ctl.py` (`gateway_*`) / `speedtest.py`** — диагностика TCP-связности, управление профилями AmneziaWG на `vpn-gateway` (с обязательным `VPN_API_TOKEN` и `CNF-...` на мутации) и замер пропускной способности туннеля.

### 3.4. DNS-разведка и сбор хостов
* **`dns.py` / `bulk_dns.py` / `dnsx.py`** — точечный (`A|AAAA|MX|TXT|NS|CNAME|SOA|PTR`), массовый (до 100 доменов) и многозаписной DNS-резолвинг.
* **`doh_dns.py`** — резолвинг через Cloudflare DoH (`{status, domain, type, records, count, notes, source}`) со строгим разбором тегов DMARC (`p=` vs `sp=`) и склейкой чанков TXT/DKIM.
* **`crtsh.py` / `shodan_ctl.py`** — пассивный сбор субдоменов из логов Certificate Transparency.
* **`subfinder.py` / `subfinder_status.py`** — асинхронный сбор субдоменов (`subfinder` + `findomain`).
* **`rapiddns.py` / `hackertarget_reverse.py`** — обратный DNS-поиск совмещённых доменов на одном IP.

### 3.5. Анализ веб-ресурсов и фингерпринтинг
* **`browser.py` (`browser_fetch`)** — рендеринг SPA через изолированный контейнер `browser` (`http://browser:3000`, поддержка `wait_selector`).
* **`html_artifacts.py`** — извлечение трекеров (Яндекс.Метрика, GA, GTM, VK Pixel), CMS и контактов.
* **`favicon_hash.py` / `jarm.py` / `wafw00f.py`** — вычисление MurmurHash3/MD5 фавикона, TLS-отпечатка JARM и детекция WAF (с временным файлом заголовков для пиннинга `Host`).
* **`httpx.py` / `curl.py` / `service_fingerprint.py`** — пробинг HTTP/TLS, заголовков и версий сервисов.
* **`web_search.py`** — приватный метапоиск через локальный SearXNG (до 30 результатов, проверка длины запроса).

### 3.6. Сканеры интернета и активный аудит
* **`shodan_ip.py` / `shodan_cve.py`** — данные Shodan InternetDB (TTL-кэш) и метрики CVE/EPSS/KEV.
* **`censys_view.py` / `censys_search.py`** — поиск хостов и сервисов через Censys Platform API v3 (1 кредит за запрос, TTL-кэш).
* **`nmap.py` / `nmap_status.py` / `naabu.py` / `naabu_status.py`** — асинхронное сканирование портов (с восстановлением checkpointed-портов в `naabu_status` при выходе воркера и grace-window для `queued`-задач) и NSE-скрипты.
* **`gobuster.py` / `gobuster_status.py` / `ffuf.py` / `ffuf_status.py` / `katana.py`** — фаззинг путей и краулинг. Для `ffuf` требуется реальный файл словаря внутри `/opt/tools/wordlists/` (по умолчанию `/opt/tools/wordlists/seclists/Discovery/Web-Content/common.txt`, без алиасов); алиас `common` поддерживается только в `gobuster`.
* **`nuclei_audit.py` / `nuclei_status.py` / `testssl.py` / `testssl_status.py`** — информационный аудит конфигураций (`tech,ssl,headers,dns,misconfig`) и глубокая проверка TLS/SSL.

### 3.7. OSINT, криминалистика и агрегаторы
* **`email_harvest.py` / `theharvester.py` / `email_breach_check.py`** — сбор публичных email со страниц (`url`) и проверка по утечкам через единственный бэкенд `XposedOrNot` (с защитой от ложного `breached: true` при пустом списке `breaches`).
* **`exiftool.py` / `gitleaks.py`** — извлечение метаданных и поиск секретов внутри строгого allowlist каталогов (`gitleaks` запускается с `--redact` и вырезает сырое поле `Secret`).
* **`usql.py`** — выполнение SQL-запросов к внешним СУБД с SSRF-защитой и маскированием паролей.
* **`enrich_ip.py` / `enrich_domain.py` / `enrich_cve.py` / `cve_enrich.py`** — комплексные агрегаторы обогащения индикаторов и скоринга CVE (FIRST.org EPSS + CVSS).
* **`api_limits.py` / `registry.py`** — мониторинг остатков API-квот и реестр инструментов.

---

## 4. Тестирование и диагностика

```bash
# Полный регрессионный прогон 63 тестов безопасности внутри контейнера
docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/test_security_gates.py -v

# Проверка здоровья внутреннего REST API (доступен только изнутри контейнера)
docker exec scanner curl -s http://127.0.0.1:8080/health

# Пересборка и перезапуск контейнера после правок
# важно: образ собирается через compose (имя scanner-scanner:latest), не `docker build -t scanner:latest`
cd scanner && docker compose up -d --build
```