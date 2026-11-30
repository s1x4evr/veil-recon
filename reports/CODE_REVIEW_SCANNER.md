# CODE_REVIEW_SCANNER — аудит контура `scanner/` (этап 3B)

**Дата:** 2026-11-30
**Режим:** строго read-only (исходный код не изменялся; добавлен только этот отчёт)
**Репозиторий:** `/home/ubuntu/scanner/work` (git `c256d5d`)
**Объём:** `Dockerfile`, `docker-compose.yml`, `start-scanner.sh`, `scanner_mcp/server.py`, `api/server.py`, `api/jobs.py`, `wrappers/*`, `tools/*.py` (61 модуль), `configs/policy.yaml`, `configs/runbooks/*`, интеграции с `vpn-gateway` / `searxng` / `browser` (Browserless v2).

## 0. Методика

| Шаг | Что делалось |
| --- | --- |
| Статика | Полное чтение `wrappers/` (executor, limits, validation, storage, quotas, confirmation, policy, common), `api/jobs.py`, `api/server.py`, `Dockerfile`, `docker-compose.yml`, `start-scanner.sh`, ключевых `tools/*.py` |
| Линтеры | `ruff` (PLW1510, B904), `pyright`, `hadolint`, `shellcheck` — шум отфильтрован, в отчёт попали только воспроизводимые дефекты |
| Runtime-probe | Одноразовые `docker run` на **реальном образе** `scanner-scanner` с **реальным** набором capabilities и **реальным** дропом привилегий (`setpriv --reuid 1001 --ambient-caps=+net_raw`), а также на реальном образе `browser-browser` с опросом `/config`, `/content` и чтением JSON-схем маршрутов Browserless v2 |
| Кросс-проверка | Флаги бинарников — по `--help` установленных версий и `docs_kb/scanner/*`; контракты инструментов — по `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md` |

Доказательность: **[V]** — подтверждено пробой в этом сеансе; **[I]** — вывод из кода/документации.

Ключевые пробы, на которые ссылается отчёт:

```text
# testssl.sh в реальном образе
Fatal error: You need to install hexdump for this program to work

# nuclei в реальном образе
[FTL] Could not run nuclei: no templates provided for scan
ls: cannot access '/opt/tools/nuclei-templates': No such file or directory

# gitleaks 8.30.1 на не-git каталоге (команда ровно как в tools/gitleaks.py)
INF 0 commits scanned.  INF no leaks found      rc=0   -> findings: 0
# та же цель с --no-git:                          rc=1   -> findings: 1

# nmap под uid=1001 (CapEff=0000000000002000, CAP_NET_RAW присутствует)
nmap -sS ...  -> You requested a scan type which requires root privileges.
nmap -O  ...  -> TCP/IP fingerprinting (for OS scan) requires root privileges.
nmap --script vulscan/vulscan.nse -> [C]: in function 'error'   (скрипта нет)

# katana v1.8.0, HTTPS + IP-pin + Host header
{"error":"... cause=\"tls: handshake failure\" chain=\"could not tls handshake\""}   rc=0

# httpx v1.12.0, HTTPS + IP-pin + Host header (без -sni) -> пустой вывод, rc=0
# httpx v1.12.0, HTTPS + IP-pin + Host header + -sni example.com -> 200

# wafw00f 2.x, HTTPS + IP-pin + -H файл
ERROR:wafw00f: ... [SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] ... Site appears to be down   -> "[]"

# Browserless v2 /content, контролируемый локальный HTTP-сервер
http://172.17.0.1:3111/                                   -> 200
http://172.17.0.1:3111/ + setExtraHTTPHeaders {"Host":..} -> 500, net::ERR_INVALID_ARGUMENT
https://example.com/ + ?launch={"args":["--host-resolver-rules=MAP example.com <IP>"]} -> 200

# Browserless v2, схема маршрута /content
body  additionalProperties: false  (stealth/blockAds/ignoreHTTPSErrors в body => 400)
query additionalProperties: false  {blockAds, blockAdsInclude, launch, profile, timeout, token, trackingId}
shim.js: DEPRECATED query-параметры = headless, stealth, ignoreDefaultArgs, slowMo, ignoreHTTPSErrors
```

---

## 1. Находки

### 1.1 Критические — неработающие инструменты (молчаливый false negative)

| ID | Severity | Component | File:Line | Issue | Fix |
| --- | --- | --- | --- | --- | --- |
| SC-01 | CRITICAL | testssl | `scanner/Dockerfile:28-52` **[V]** | В образе нет `hexdump`; `testssl.sh` падает на старте: `Fatal error: You need to install hexdump for this program to work`. Не работают `testssl` и `testssl_status` — все TLS-аудиты невозможны | Добавить в apt-список `bsdextrautils` (Ubuntu 24.04) либо `bsdmainutils`; в `tools/testssl_status.py` добавить preflight-проверку `command -v hexdump` |
| SC-02 | CRITICAL | nuclei | `scanner/Dockerfile:181-184` **[V]** | Бинарник `nuclei` ставится, но каталог шаблонов (`/opt/tools/nuclei-templates`) в образе отсутствует. Любая команда даёт `[FTL] Could not run nuclei: no templates provided for scan` → `nuclei_audit` всегда в error | В Dockerfile клонировать `--branch <tag>` `projectdiscovery/nuclei-templates` в `/opt/tools/nuclei-templates` (пиннинг тега), в `tools/nuclei_audit.py` передавать `-t /opt/tools/nuclei-templates` и `-duc`; preflight в `nuclei_status` |
| SC-03 | CRITICAL | gitleaks | `scanner/tools/gitleaks.py:39-43` **[V]** | `gitleaks detect --source <dir>` без `--no-git` на не-git каталоге сканирует **0 коммитов**, печатает `no leaks found`, **exit 0**, отчёт `[]`. Для `/opt/data/uploads` (плоские файлы) инструмент систематически возвращает «секретов нет» при реальном наличии секретов | Для не-git целей использовать `gitleaks detect --no-git` (проверка `os.path.isdir(target/.git)`), либо `--no-git` всегда + явный `--no-banner`; при `returncode==1` считать находки валидными; добавить self-test с заведомым секретом |
| SC-04 | CRITICAL | browser_fetch | `scanner/tools/browser.py:143` **[V]** | `setExtraHTTPHeaders: {"Host": <host>}` запрещён Chromium → `net::ERR_INVALID_ARGUMENT` → Browserless отвечает **HTTP 500**. Так как `Host` подставляется для **любого** не-IP URL, `browser_fetch` неработоспособен для всех доменных целей (работают только литеральные IP) | Убрать `setExtraHTTPHeaders`. Пиннить через аргумент запуска: `POST /content?launch={"args":["--host-resolver-rules=MAP <host> <pinned_ip>","--disable-webrtc","--disable-async-dns"]}`, а в `payload.url` передавать исходный hostname — проба дала 200 и сохраняет TLS SNI |
| SC-05 | CRITICAL | katana | `scanner/tools/katana.py:94` **[V]** | IP-pin + `-H "Host: <host>"` для HTTPS: TLS handshake failure (SNI = IP). katana не имеет флагов SNI/verify. При этом `rc=0`, а ошибка лежит в одной JSONL-строке → обёртка отдаёт «успех» с пустым списком URL | Для HTTPS не подменять Host: либо (а) отказ от pin'а + `-e private-ips,<внутренние CIDR>` и `-dr` как SSRF-гарантия, либо (б) пин через локальный resolving-proxy (`-proxy`). Для HTTP оставить `-H`. В парсере отличать `error`-записи JSONL от пустого результата |
| SC-06 | CRITICAL | wafw00f | `scanner/tools/wafw00f.py:59-72` **[V]** | Тот же класс: HTTPS + IP-pin + `-H <файл с Host>` → `SSLV3_ALERT_HANDSHAKE_FAILURE`, `Site appears to be down`, вывод `[]`, `rc=0`. Итог — систематическое «WAF не обнаружен» для CDN-перёд (Cloudflare) | Для HTTPS не подменять Host (оставить hostname в URL) и ограничить SSRF списком `-i`/пред-валидацией + повторной проверкой резолва; либо пиннить на уровне `/etc/hosts`-оверлея, недоступного uid 1001 → вынести в отдельный egress-прокси. Обязательно парсить `stderr` (`ERROR:wafw00f:`) и возвращать `status: "error"` |
| SC-07 | CRITICAL | httpx | `scanner/tools/httpx.py:132,150-163` **[V]** | HTTPS + IP-pin + `Host:` без `-sni` → пустой вывод при `rc=0` (молчаливый false negative: хост «не отвечает»). С `-sni <host>` тот же запрос даёт `200` | Добавлять `-sni <hostname>` автоматически, когда `probe_target` — IP-литерал и схема `https`. Дополнительно отличать пустой вывод от ошибки по `-debug`/JSON-ошибкам |

### 1.2 Высокая степень

| ID | Severity | Component | File:Line | Issue | Fix |
| --- | --- | --- | --- | --- | --- |
| SC-08 | HIGH | nmap | `scanner/tools/nmap.py:368,370,396-401` **[V]** | Профили, требующие raw-сокетов, неработоспособны под `uid=1001`, несмотря на ambient `CAP_NET_RAW` (`CapEff=0000000000002000`): `os` (`-O`) → `TCP/IP fingerprinting … requires root privileges`, `ids-audit` в режимах `syn/fin/null/xmas` (`-sS/-sF/-sN/-sX`) → `You requested a scan type which requires root privileges`. `aggressive` (`-A`) проходит, но OS-детект внутри него деградирован. Комментарий в `start-scanner.sh:74-77` («ambient NET_RAW достаточно») фактически неверен: nmap проверяет `euid==0` | Либо запускать отдельный worker-контейнер nmap с `CAP_NET_RAW` и `euid=0` (setuid-обёртка запрещена `no-new-privileges:true`), либо убрать `os`/`ids-audit(syn|fin|null|xmas)` из каталога инструментов и вернуть `ValidationError` с объяснением; `-A` пометить как «без OS-детекта» |
| SC-09 | HIGH | nmap | `scanner/tools/nmap.py:375-380` **[V]** | Профиль `vulscan` вызывает `--script vulscan/vulscan.nse`, но сторонний пакет `vulscan` в образ не установлен (`/usr/share/nmap/scripts/vulscan` отсутствует) → Lua `error` внутри NSE, результат пустой | Либо доставлять `vulscan` в образ (пиннинг версии, отдельный каталог `--script-updatedb`), либо удалить профиль из `PROFILES`, каталога MCP и `ORCHESTRATION-MAP.md` |
| SC-10 | HIGH | vpn_ctl / gateway_* | `scanner/tools/vpn_ctl.py:19,53-56`; `scanner/docker-compose.yml:31` **[I]** | `validate()` жёстко требует непустой `VPN_API_TOKEN`, а compose подставляет `VPN_API_TOKEN: "${VPN_API_TOKEN:-}"` (пусто). Итог: **все** `gateway_status/list/switch/rotate/check` падают ещё до обращения к шлюзу. Одновременно `vpn-gateway` при пустом токене работает без аутентификации (см. VG-03 в `CODE_REVIEW_INFRA.md`) — контракт рассинхронизирован в обе стороны | Сгенерировать токен в `.env`, прокинуть в `scanner` и `vpn-gateway` (общий секрет), задокументировать в `ENV_READY.md`; при отсутствии токена — единая семантика «обе стороны отказывают» |
| SC-11 | HIGH | policy / egress | `scanner/configs/policy.yaml` (`vpn_required: false`) **[I]** | У 8 сетевых инструментов снят fail-closed VPN-гард: `curl`, `html_artifacts`, `subfinder`, `crtsh`, `virustotal`, `abuse_ch`, `rdap`, `email_breach_check`. При падении WARP они уходят напрямую с реальным IP хоста → утечка идентичности оператора и обход egress-политики (для `curl` и `html_artifacts` это произвольный HTTP-запрос) | Поставить `vpn_required: true` для всех инструментов с внешним egress; оставить `false` только для локальных (`asset_*`, `*_status`, `get_runbook`, `api_limits`, `exiftool`, `gitleaks`, `vpn_ctl`) |
| SC-12 | HIGH | REST API | `scanner/api/server.py:14-17,225,340` **[I]** | `HOST=0.0.0.0:8080`, аутентификации нет ни на одном маршруте (`/health`, `/jobs`, `/jobs/{id}`, `/execute`). В `vpn-gate_vpn-internal` помимо scanner находятся `vpn-gateway (.2)`, `searxng (.4)`, `browser (.10)` — компрометация любого из них даёт удалённый запуск `nmap`/`ffuf`/`gobuster`/`naabu` как attack-proxy | Токен на `/execute` и `/jobs` (тот же `VPN_API_TOKEN`-механизм), либо `network_policy`/`iptables`-ограничение по источнику; `0.0.0.0` оставить только для healthcheck, рабочие маршруты — на отдельном интерфейсе |
| SC-13 | HIGH | browser integration | `scanner/tools/browser.py:150` + `browser/docker-compose.yml:19-21` **[V]** | `?ignoreHTTPSErrors=true` — **deprecated shim**-параметр (`shim.js: DEPRECATED = headless, stealth, ignoreDefaultArgs, slowMo, ignoreHTTPSErrors`), будет удалён в следующем major. При этом `stealth`/`blockAds` не передаются вообще, а `DEFAULT_STEALTH`/`DEFAULT_BLOCK_ADS`/`DEFAULT_LAUNCH_ARGS` в образе Browserless игнорируются (BR-01/BR-02) → ни stealth, ни adblock, ни защита утечки WebRTC/AsyncDNS | Передавать всё через поддерживаемый `?launch={...}`: `{"stealth":true,"args":["--host-resolver-rules=MAP …","--disable-webrtc","--disable-async-dns"]}` и `?blockAds=true`; в `browser/docker-compose.yml` заменить `MAX_CONCURRENT_SESSIONS/CONNECTION_TIMEOUT/MAX_QUEUE_LENGTH` на `CONCURRENT/QUEUED/TIMEOUT` |

### 1.3 Средняя степень

| ID | Severity | Component | File:Line | Issue | Fix |
| --- | --- | --- | --- | --- | --- |
| SC-14 | MEDIUM | curl | `scanner/tools/curl.py:117-127,149-155` **[I]** | Нет ограничения размера ответа (`--max-filesize`) и `capture_output=True` без лимита: ответ на 500 МБ целиком буферизуется в памяти API-процесса → DoS. `--fail` при этом гасит тело на 4xx/5xx | Добавить `--max-filesize <policy>`, `--max-time` уже есть; читать через `read_limited_response`/ограничение в `wrappers/common.py`; вместо `--fail` сохранять тело и код |
| SC-15 | MEDIUM | quotas | `scanner/tools/abuse_ch.py:41` **[I]** | `abuse_ch` использует `ABUSE_CH_API_KEY`, но не подключён к `wrappers.quotas` (в `check_and_deduct` участвуют только `abuseipdb, censys_*, enrich_cve, otx, urlscan, virustotal`). Также `email_breach_check` (HaveIBeenPwned) без квоты | Добавить `check_and_deduct("abuse_ch", …)` + `refund()` на upstream-ошибке, записать лимит в `SERVICE_CONFIGS`; то же для `hibp` |
| SC-16 | MEDIUM | guards / backdoors | `scanner/wrappers/executor.py:59-60`; `scanner/tools/vpn_ctl.py:51` **[I]** | Есть два незадокументированных env-байпаса: `SKIP_VPN_ROUTE_CHECK` и `SKIP_VPN_TOKEN_CHECK`. Любой проброс в compose тихо снимает fail-closed защиту | Убрать из кода либо явно задокументировать в `AGENTS.md`/`ENV_READY.md` и запретить в продовом `docker-compose.yml`; добавить тест, что переменная не задаётся |
| SC-17 | MEDIUM | storage | `scanner/wrappers/storage.py:342,347,352,366-368,376,388-393,578,580,593,784` **[I]** | 17 мест `reportOptionalMemberAccess`: `_diff_snapshots()`/`record_snapshot()` обращаются к `.get()` у значения, которое может быть `None` (пустой `payload`/отсутствующий снимок). Реальный риск `AttributeError` внутри записи снимка → потеря `events` при частично записанном состоянии | Сузить типы (`dict[str, Any]` вместо `Any | None`) и добавить ранние `if prev is None: return …`; прогнать `pyright` как часть DoD |
| SC-18 | MEDIUM | Dockerfile | `scanner/Dockerfile:82-90,97-99,111-114` **[I]** | Не воспроизводима сборка: `pip install --upgrade pip setuptools wheel pyyaml mmh3 pytest wafw00f` без пиннинга версий; `git clone --depth 1 https://github.com/drwetter/testssl.sh.git` без тега (в отличие от `theHarvester --branch 4.11.1`). hadolint DL3013/DL3018 | Зафиксировать версии pip (`-c constraints.txt`) и тег testssl (`--branch v0.13.1` + `ARG TESTSSL_VERSION`); добавить `hadolint` в CI |
| SC-19 | MEDIUM | Dockerfile | `scanner/Dockerfile:82-90,116` **[V]** | `bs4` (нужен `tools/html_artifacts.py`) установлен только как транзитивная зависимость `theHarvester`, а `mmh3` — явно. Прямые зависимости не задекларированы: обновление/удаление theHarvester сломает `html_artifacts` | Явно поставить `beautifulsoup4` (пиннинг) в основной pip-слой; завести `requirements.txt` как источник истины |
| SC-20 | MEDIUM | PD tools | `scanner/tools/{subfinder,httpx,dnsx,naabu,nuclei_audit}.py` **[V]** | Только `katana` передаёт `-duc`. Остальные инструменты ProjectDiscovery при каждом запуске делают update-check (лишний внешний DNS/HTTPS-запрос, задержка, шум в `stderr`, который затем парсится/возвращается) | Добавить `-duc` (`-disable-update-check`) во все команды PD; для `nuclei` — `-duc -ut` с офлайн-шаблонами (см. SC-02) |
| SC-21 | MEDIUM | naabu | `scanner/tools/naabu.py:168,203-208` **[I]** | UDP-прогон собирается без `-s c` (в отличие от TCP-базы) и без `-rate`; `-uP` добавляется только в ветке `custom_ports`, поэтому для профилей `quick/extended/network_mgmt` с `use_up: True` флаг UDP-probes теряется на основном пути | Собрать единую `base_cmd` для TCP/UDP, всегда добавлять `-uP` при `use_up`, добавить `-rate <policy>` и `-duc`; проверить поведение UDP при `-s c` |
| SC-22 | MEDIUM | executor | `scanner/wrappers/executor.py:325-331`; `scanner/api/server.py:378-383,434-438` **[I]** | `failure(str(exc))` и `except Exception → 400 {"error": str(exc)}` возвращают клиенту внутренние строки ошибок (пути, стек-фрагменты, детали SQL/сокетов). Для MCP-клиента это утечка внутренней топологии | Классифицировать ошибки (`ValidationError` → 400 с текстом, прочее → 500 + `error_id`), полный текст — только в `audit()` |
| SC-23 | MEDIUM | jobs | `scanner/api/jobs.py:134-167` **[I]** | Каталог `jobs/` общий для очередей API и для detached-worker'ов (`naabu`, `gobuster`, `ffuf`, `nuclei_audit`, `testssl`). Ретеншн-свип удаляет `*.json` по `mtime < cutoff`; при `max_timeout` > `JOB_RETENTION_SECONDS` (например `nmap max_timeout: 1800`) рабочий файл может быть удалён до завершения скана | Исключать файлы со `status in ("queued","running")` независимо от `mtime`; либо разделять каталоги `jobs/` и `workers/` |

### 1.4 Низкая степень / гигиена

| ID | Severity | Component | File:Line | Issue | Fix |
| --- | --- | --- | --- | --- | --- |
| SC-24 | LOW | ruff | `scanner/tools/whois.py:193` и ещё 12 вхождений **[I]** | `PLW1510` — `subprocess.run` без явного `check=` (13 ошибок). Для обёрток это осознанный выбор, но отсутствие явного `check=False` не отличает «намеренно» от «забыли» | Проставить `check=False` явно; добавить `ruff check` в DoD с фиксированным списком правил |
| SC-25 | LOW | ruff | `scanner/api/server.py` **[I]** | `B904` — `raise` без `from` внутри `except`, теряется причина | Использовать `raise ... from exc` |
| SC-26 | LOW | config | `scanner/tools/web_search.py:16` **[I]** | `SEARXNG_URL = "http://searxng:8080/search"` захардкожен, без `os.getenv` | `SEARXNG_URL = os.getenv("SEARXNG_URL", "http://searxng:8080/search")` + ключ в compose |
| SC-27 | LOW | wafw00f | `scanner/tools/wafw00f.py:69-72` **[I]** | `-H <файл>` в wafw00f **полностью заменяет** стандартный набор заголовков (в т.ч. User-Agent), что снижает качество сигнатурного детекта. Временный файл создаётся корректно (`mkstemp`, `0600`, удаление в `finally`) | Писать в файл полный набор заголовков (дефолтный UA + Host), а не только `Host:` |
| SC-28 | LOW | pyright | `scanner/scanner_mcp/server.py:1108` **[I]** | `bulk_dns` передаёт `[domains]` → `list[list[str]]` против `list[str] | None`. Runtime безопасно (`bulk_dns.validate` разворачивает вложенные списки), но типизация врёт | Изменить аннотацию `execute_tool(..., args: list[Any])` либо передавать `domains` без обёртки |
| SC-29 | LOW | pyright | `scanner/wrappers/validation.py:65-101,250`; `scanner/tools/registry.py:165-166`; `scanner/tools/service_fingerprint.py:81` **[I]** | Остальной тип-шум: `_BaseAddress` в аннотации `parse_literal` (скрывает `IPv4Address/IPv6Address`), `Callable[...]`-псевдонимы в `registry`, `int(port_id)` где `port_id: str | None` | Аннотировать `parse_literal(...) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None`; в `service_fingerprint` — `if port_id is None: continue` |
| SC-30 | LOW | shellcheck | `scanner/start-scanner.sh` **[I]** | Единственная informational-заметка (одинарные кавычки в `echo`). Существенных проблем нет: `set -euo pipefail`, маршруты/DNS проверяются, `setpriv` корректен | Закрыть `shellcheck -x` в CI |
| SC-31 | LOW | docs / contract | `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md` **[I]** | Каталог описывает `testssl`, `nuclei_audit`, `gitleaks`, `browser_fetch`, `nmap os/ids-audit/vulscan` как рабочие. По факту (SC-01…SC-09) они неработоспособны → Hermes-оркестрация будет строить runbook поверх неработающих примитивов (нарушение инварианта №1) | После починки — сверка каталога и `ORCHESTRATION-MAP.md`; до починки — пометить статус «degraded/broken» |
| SC-32 | LOW | MCP | `scanner/scanner_mcp/server.py` **[V]** | Число `@mcp.tool()` = **70** — соответствует инварианту AGENTS.md; обёртки синхронные поверх REST, контракт не нарушен | — (проверка пройдена) |

---

## 2. Что проверено и признано корректным

| Область | Вердикт |
| --- | --- |
| SSRF / IP-pinning в `wrappers/validation.py` | Блокировка IANA/priv/link-local/multicast/reserved, DNS-rebinding guard, `check_target`, `validate_path_within` — логика корректна; pyright-шум по `_BaseAddress` не является дефектом |
| `curl` pinning | `--resolve <host>:<port>:<ip>` + `--proto =http,https` + `--proto-redir` + `--max-redirs 0` + `--config /dev/null` — эталонная реализация, TLS SNI сохраняется |
| `NO_SLOT_TOOLS` | 20 MCP-инструментов + внутренний модуль `vpn_ctl` — соответствует AGENTS.md; `execution_slot(ttl=timeout+15)` корректен |
| `record_snapshot` | Вызывается с `preserve_existing=True` (`wrappers/storage.py:585-588`); `asset_type`/`ownership`/`lifecycle` не перетираются; `ignored`/`superseded`/`archived` проверяются на `:601-602` — инвариант №4 соблюдён |
| Confirmation tokens | `CNF-…` одноразовые, `verify_and_consume` с привязкой к payload; `/jobs` валидирует один раз и передаёт `pre_validated=True` (`api/jobs.py:338-343`) — двойного потребления токена нет |
| `gitleaks` temp-file | `NamedTemporaryFile(delete=False)` + `finally: os.remove`, `--redact`, `item.pop("Secret", None)` — секреты в отчёт не попадают, утечки temp-файлов нет |
| `wafw00f` temp-file | `mkstemp` (0600) + удаление в `finally` — корректно |
| Worker-шаблоны (`naabu`, `nmap`, `gobuster`, `ffuf`, `nuclei_audit`, `testssl`) | Подстановка конфига через `repr(json.dumps(...))` — инъекция кода исключена; атомарная запись job-файла с `fsync`/`os.replace` |
| Флаги бинарников | Подтверждены валидными для установленных версий: `httpx v1.12.0` (`-json -tech-detect -status-code -title -web-server -probe -tls-grab -follow-redirects=false -p -H`), `katana v1.8.0` (`-depth -crawl-duration -concurrency -rate-limit -timeout -silent -jsonl -no-color -disable-update-check`, `-H` принимает inline-строку), `dnsx v1.3.1` (`-recon -a -aaaa -cname -mx -txt -ns -soa -json -silent`), `naabu v2.7.0` (`-s c -json -silent -top-ports -p -uP`), `theHarvester 4.11.1` (`-d -b -l -f -t`), `wafw00f` (`-f json -o - -H <file>`), `ffuf 2.3.0`, `usql 0.21.6`, `jarm-go 0.0.7`, `gobuster v3.8.2`, `gitleaks 8.30.1` (`detect --source --report-format --report-path --redact --no-banner`) |
| `usql` masking | `sanitize_args` маскирует индекс 4 — это действительно `<password>` в контракте `usql <driver> <host> <port> <user> <password> <database> [query]` |
| `Dockerfile` hygiene | `USER` не задан, но `start-scanner.sh:95-99` роняет привилегии до `uid=1001` через `setpriv` (работает при `no-new-privileges:true`); `cap_drop: ALL` + точечный `cap_add`; `tmpfs /tmp noexec,nosuid,size=256m`; `ports: []` |
| Browserless payload schema | `waitForSelector {selector,timeout}` и `setExtraHTTPHeaders` — валидные свойства body (`additionalProperties: false`); схема подтверждена чтением `content.post.body.json` |

---

## 3. Сводка

| Severity | Количество | ID |
| --- | --- | --- |
| CRITICAL | 7 | SC-01 … SC-07 |
| HIGH | 6 | SC-08 … SC-13 |
| MEDIUM | 10 | SC-14 … SC-23 |
| LOW | 9 | SC-24 … SC-32 |
| **Итого** | **32** | |

### Три вещи, которые нужно чинить первыми

1. **Молчаливые false negative (SC-03, SC-05, SC-06, SC-07).** `gitleaks`, `katana`, `wafw00f`, `httpx` возвращают `rc=0` и пустой результат там, где реально есть находки/живой хост. Это опаснее падения: Hermes делает вывод «секретов нет / WAF нет / хост не отвечает» на основании неотличимого от истины вывода. Нужен единый паттерн: разбор `stderr`/`error`-записей и явный `status: "error"` вместо пустого списка.
2. **Отсутствующие зависимости образа (SC-01, SC-02, SC-09).** `hexdump`, `nuclei-templates`, `vulscan` — три инструмента объявлены в каталоге и runbook'ах, но физически неработоспособны. Дёшево чинится на уровне Dockerfile + preflight-статусы в `*_status`-инструментах.
3. **Browserless-контракт (SC-04, SC-13).** `setExtraHTTPHeaders {"Host": …}` запрещён Chromium, поэтому `browser_fetch` падает с 500 на всех доменных целях. Правильный механизм — `?launch={"args":["--host-resolver-rules=MAP <host> <ip>"]}`, который одновременно закрывает BR-01 (launch-args из прошлого аудита) и сохраняет TLS SNI.

### Рекомендуемый порядок работ

1. `Dockerfile`: `bsdextrautils`, пиннинг `testssl`, `nuclei-templates`, `vulscan`, пиннинг pip/`beautifulsoup4` → SC-01, SC-02, SC-09, SC-18, SC-19.
2. `tools/gitleaks.py`: `--no-git` для не-git целей + self-test → SC-03.
3. Единый egress-механизм pinning с сохранением SNI (`-sni` для httpx, `--host-resolver-rules` для browser, отказ от Host-оверрайда для katana/wafw00f на HTTPS) → SC-04, SC-05, SC-06, SC-07.
4. `policy.yaml`: `vpn_required: true` для сетевого egress + аутентификация REST API → SC-11, SC-12.
5. `nmap`: вывод непроверяемых raw-профилей из каталога либо отдельный привилегированный worker → SC-08.
6. Типы и линтеры как часть DoD: `pyright` по `wrappers/storage.py`, явный `check=False`, `hadolint`/`shellcheck` в CI → SC-17, SC-24, SC-25, SC-29.

> Код в рамках этого этапа **не изменялся**: изменён только `reports/CODE_REVIEW_SCANNER.md`.
