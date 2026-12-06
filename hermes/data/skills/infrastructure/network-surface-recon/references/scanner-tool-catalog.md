# Scanner MCP Tool Catalog (`v1.30.0` — 73 Tools)

Эталонный справочник инструментов MCP-сервера `scanner` (`http://scanner:8081/mcp`), сверенный с актуальным кодом `scanner_mcp/server.py` (73 `@mcp.tool()` слота).

## Правила вызова (Call Conventions)
1. **Слот исполнения и параллелизм:** активные сканеры и зонды занимают глобальный однопоточный слот `locks/execution.lock`. **24 инструмента исключены из слота** (`wrappers/executor.py: NO_SLOT_TOOLS`): `nmap_status`, `naabu_status`, `subfinder_status`, `nuclei_status`, `testssl_status`, `ffuf_status`, `gobuster_status`, `asset_manage`, `asset_snapshot`, `asset_diff`, `graph_upsert`, `graph_query`, `graph_diff`, `get_runbook`, `enrich_ip`, `enrich_domain`, `enrich_cve`, `cve_enrich`, `bulk_ip`, `bulk_dns`, `api_limits`, `speedtest`, `web_search`, **`vpn_ctl`**. При **foreground**-вызове сервер сериализует всех, включая этот список.
   - **`gateway_*` — внеслоевые.** MCP-инструменты `gateway_status`/`gateway_profiles`/`gateway_switch`/`gateway_rotate`/`gateway_check` диспетчеризуются во внутренний модуль `vpn_ctl` (`server.py: execute_tool("vpn_ctl", [...])`), а `vpn_ctl` стоит в `NO_SLOT_TOOLS`. Живая проверка: `vpn_ctl status` во время foreground-`whois` отработал за **0.03 с**. Раньше в этом каталоге и в `ORCHESTRATION-MAP.md` §4.2 утверждалось обратное (замер 5.64 с ожидания) — это устаревшее наблюдение, текущий код его не подтверждает. Тем не менее планировать переключения шлюза вне окна активного скана остаётся практикой: сам демон `vpn-gateway` во время переключения занят и отвечает с задержкой.
   - `vpn_ctl` — внутреннее имя модуля/ключа политики, наружу оно не публикуется: в MCP есть только `gateway_*`.
2. **Пять групп сигнатур:**
   - **Без параметров (`0` args):** `scanner_health`, `gateway_status`, `gateway_profiles`, `gateway_check`.
   - **Только именованные параметры:** `nmap`, `nmap_status`, `job_status`, `jarm`, `speedtest`, `browser_fetch`, `web_search`, `otx`, `bulk_dns`, `bulk_ip`, `asset_manage`, `asset_snapshot`, `asset_diff`, `graph_upsert`, `graph_query`, `graph_diff`, `get_runbook`, `gateway_switch`, `gateway_rotate`.
   - **Именованные параметры + fallback `args=[...]`:** остальные синхронные инструменты + `testssl`, `ffuf` (предпочитай именованные: `target=`, `url=`, `domain=`, `ip=`, `cve_id=`, `email=`; у `gateway_switch`/`gateway_rotate` параметра `args` нет).
   - **Гибридная диспетчеризация (`usql`):** именованный путь активен только при передаче всех 4 ключей `driver`, `host`, `port`, `user` (`password`/`database`/`query` необязательны); иначе используется `args` с разбиением `args[0]` по пробелам.
   - **Только позиционный список `args=[...]`:** `naabu`, `subfinder`, `subfinder_status`, `nuclei_audit`, `nuclei_status`, `gobuster`, `gobuster_status`, `testssl_status`, `ffuf_status`, `api_limits`. (`naabu_status` принимает и `args=["<uuid>"]`, и `job_id="<uuid>"`.)
3. **Окно чистого L3-выхода (no-WARP-профиль).** Перед любым запуском `naabu`, `nmap`, `usql` или не-HTTP проверок в `service_fingerprint` / `network(action="check")` шлюз обязан быть на профиле **без WARP-маскировки**, с возвратом на базовый профиль после завершения.
   - **Имена профилей не хардкодить.** Набор профилей меняется операционником. Единственный источник истины — `gateway_profiles()` (имя, `active`, `status`, `exit_ip`, `location`, `last_rtt_ms`) + `gateway_status()` для активного. Профиль без WARP опознаётся по `warp=off` в `browser_fetch("https://1.1.1.1/cdn-cgi/trace")` и по `exit_ip` вне диапазонов Cloudflare (`104.28.*`, `162.158.*`). Процедура инвентаря и идентификации профилей: `references/egress-and-vpn-ops.md`.
   - **Базовый профиль тоже читать из `gateway_profiles()`,** а не подставлять заученное имя: `VPN_DEFAULT_PROFILE` в `vpn-gateway/docker-compose.yml` может ссылаться на отсутствующий файл, и тогда `vpn_daemon.py` молча падает на `state.active_profile` либо на `profiles[0]`.
4. **Серверный TTL-кэш OSINT (`api_cache`):** `shodan_ip`, `virustotal`, `abuseipdb_check`, `otx`, `censys_view`, `censys_search` проверяют SQLite-кэш **до** списания квоты. Ответ из кэша содержит `"cached": true`, `cache_age_seconds`, `cache_ttl_remaining`, не тратит квоту и при публикации маркируется как **`HISTORICAL`**. Негативные/ошибочные ответы кэшируются укороченно (`min(cache_ttl, 21600)` или `86400`). Обход кэша (`--no-cache`) через MCP доступен только в `virustotal(args=["<target>", "full", "--no-cache"])`.

---

### 1. Здоровье, очереди, поллеры и пакетный триаж
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `scanner_health` | `scanner_health()` | — | Проверка доступности внутреннего API сканера (`GET /health`); состояние `execution.lock` не отображает. |
| `job_status` | `job_status(job_id: str)` | `job_id` | Универсальный опрос статуса очереди `/submit` и raw-фолбэк для `/opt/data/scanner/jobs/<uuid>.json`. |
| `nmap_status` | `nmap_status(job_id: str)` | `job_id` | Опрос задания `nmap` по UUID; отдаёт `status`, `ports`, хосты; при мёртвом воркере переводит задание в `status: error` (`Nmap worker exited unexpectedly without finalizing job state.`). Вне слота исполнения. |
| `naabu_status` | `naabu_status(args: list[str])` — `args=["<uuid>"]` либо `naabu_status(job_id="<uuid>")` | `args` / `job_id` | Опрос задания `naabu`; при `>50` открытых портах добавляет `warning` о раннем SYN-ACK/рефлекторе Cloudflare WARP и повторной проверке в no-WARP-окне (см. правило 3). Пустой TCP-результат без повторного прохода помечается `unverified_zero_ports: true` + `warning` — это НЕ доказательство закрытых портов. **Batch 10: при `finished` результат автоматически инглестится в SQLite-граф фактов** (узел IP + `exposes_port` на каждый порт, строковый стандарт порта; в ответе — компактный маркер `graph_ingested: {entities, relations}`, ровно один раз на job). При `job_not_found` отвечает `searched_path`, `hint` про retention и `recent_jobs` (живые job_id этого инструмента). Вне слота исполнения. |
| `subfinder_status` | `subfinder_status(args: list[str])` — `args=["<uuid>"]` | `args` | Опрос задания `subfinder` (фактический статус скана в поле `job_status`). Вне слота исполнения. |
| `nuclei_status` | `nuclei_status(args: list[str])` — `args=["<uuid>"]` | `args` | Опрос задания `nuclei_audit` (timeout опроса 100 с); поддерживает `status: partial`. Вне слота исполнения. |
| `testssl_status` | `testssl_status(args: list[str])` — `args=["<uuid>"]` | `args` | Опрос задания `testssl` (протоколы, шифры, уязвимости). **Batch 10: явный флаг `degraded`/`degraded_reasons`** — `cert_numbers_zero` (пустой ответ по сертификату), `scanProblem`/socket-проблемы, падение TLS1_3 при «успешном» соединении; чистый прогон → `degraded: False`. Вне слота исполнения. |
| `gobuster_status` | `gobuster_status(args: list[str])` — `args=["<uuid>"]` | `args` | Опрос задания `gobuster`; до инициализации воркера `status: queued`, частичный результат — `partial`. Вне слота исполнения. |
| `ffuf_status` | `ffuf_status(args: list[str])` — `args=["<uuid>"]` | `args` | Опрос задания `ffuf` (в URL задания обязателен маркер `FUZZ`); частичный результат — `partial`. Вне слота исполнения. |
| `bulk_ip` | `bulk_ip(ips: list[str])` | `ips` | Параллельный триаж до 50 IPv4/IPv6 (BGPView, AbuseIPDB, abuse.ch). Всегда возвращает `"vt_checked": false`. |
| `bulk_dns` | `bulk_dns(domains: list[str])` | `domains` | Параллельный DNS-резолвинг до 100 доменов (IDNA + фильтрация непубличных IP). |
| `api_limits` | `api_limits(args: list[str] = None)` | — | Проверка остатка суточных/месячных квот (Censys, VT, AbuseIPDB, `abuse_ch`, `xposedornot` и др.). |

---

### 2. Сеть, DNS и TLS
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `network` | `network(action="ip"\|"check", host=None, port=None)` | — | `action="ip"` — внешний egress IP сканера; `action="check"` — TCP-коннект (`reachable`). |
| `dns` | `dns(target: str, record_type: str = "A")` | `target` | Forward DNS (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA`) или `PTR` по IP. Фильтрует непубличные IP **только для `A`/`AAAA`**; остальные типы возвращаются дословно. Один тип за вызов. |
| `doh_dns` | `doh_dns(domain: str, record_type: str = "A")` | `domain` | DNS over HTTPS через Cloudflare (`A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CNAME`). Возвращает raw-ответ без фильтрации приватных IP. |
| `dnsx` | `dnsx(domain: str)` | `domain` | Мультизапрос всех базовых DNS-записей домена за один вызов с фильтрацией непубличных IP. `-duc` — обновление словарей/движков отключено. **Batch 10: результат автоматически инглестится в граф** (`resolves_to` domain/subdomain → IP, `confidence=confirmed`, `source_tool=dnsx`, маркер `graph_ingested`). |
| `jarm` | `jarm(host: str, port: int = 443)` | `host` | Активный TLS-отпечаток JARM (62-символьный хэш). При обрывах через WARP повторять в no-WARP-окне (правило 3). |
| `speedtest` | `speedtest(download_bytes=15000000, upload_bytes=5000000)` | — | Замер пропускной способности (Mbps) и TTFB до Cloudflare (диапазон `1_000_000`–`50_000_000` байт). |

---

### 3. Реестры, WHOIS и пассивный OSINT
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `rdap` | `rdap(target: str)` | `target` | Регистрационные данные домена/IP по RFC 7480 (регистратор, CIDR, abuse-контакты). |
| `whois` | `whois(target: str)` | `target` | Классический WHOIS (`.ru`, `.рф`, `.su`, gTLD, IP-блоки) с дедлайном и RIPE-фолбэком. |
| `bgpview` | `bgpview(target: str)` | `target` | ASN, организация, страна и CIDR-префикс для IP или домена. |
| `shodan_ip` | `shodan_ip(target: str)` | `target` | Пассивный профиль хоста из Shodan InternetDB (порты, CPE, CVE, теги). Серверный кэш TTL `86400 с` (24 ч). |
| `shodan_ctl` | `shodan_ctl(domain: str)` | `domain` | Поиск поддоменов через Certificate Transparency логи Shodan. |
| `shodan_cve` | `shodan_cve(cve_id: str)` | `cve_id` | Метрики CVE (CVSS, EPSS, наличие в CISA KEV). |
| `crtsh` | `crtsh(domain: str)` | `domain` | Поиск сертификатов и поддоменов в `crt.sh`. |
| `rapiddns` | `rapiddns(target: str)` | `target` | Обратный поиск co-hosted доменов по IP или перечисление поддоменов. |
| `robtex_ip` | `robtex_ip(target: str)` | `target` | BGP-маршруты, GeoIP и пассивный rDNS через Robtex. |
| `hackertarget_reverse` | `hackertarget_reverse(target: str)` | `target` | Поиск соседей на общем IP (Shared Hosting, резервный источник, лимит 50/день). |
| `theharvester` | `theharvester(domain: str, source="duckduckgo,hackertarget", limit=50)` | `domain` | Сбор email/хостов (`PROFILES`: `passive_surface`, `full_passive`, `search_only`; `limit`: `50..1000`; срез `MAX_RETURNED_HOSTS=100`, `MAX_RETURNED_EMAILS=30` + флаг `truncated`; Subdomain Takeover через legacy `args=["<domain>", "<src>", "300", "--takeover"]`). |
| `web_search` | `web_search(query: str, max_results: int = 10)` | `query` | Метапоиск через локальный SearXNG (`SEARXNG_URL` берётся из окружения, `max_results` усекается до `1..30`, длина запроса `<= 512` символов, rate-limit `2.5 с`). Пустая выдача при отвалившихся движках → `status: partial` + `unresponsive_engines` (не «ничего не найдено»). |

---

### 4. Threat Intelligence и утечки
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `virustotal` | `virustotal(target: str, full: bool = False)` | `target` | Репутация домена/IP/хэша по VT v3 (rate-limit ~4 req/min). Кэш TTL `86400 с`; обход кэша только через `args=["<target>", "full", "--no-cache"]`. |
| `abuseipdb_check` | `abuseipdb_check(target: str)` | `target` | Проверка Abuse Confidence Score и категорий жалоб по IP. Серверный кэш TTL `43200 с` (12 ч). |
| `abuse_ch` | `abuse_ch(target: str, service: str = "auto")` | `target` | Проверка по базам ThreatFox (`threatfox`), URLhaus (`urlhaus`), MalwareBazaar (`malwarebazaar`). Квота `abuse_ch` (лимит/мин. интервал в `wrappers/quotas.py`), при ошибке апстрима кредит возвращается. |
| `otx` | `otx(target: str, section: str = "auto")` | `target` | Пульсы угроз AlienVault OTX с агрегацией `top_tags`. Серверный кэш TTL `21600 с` (6 ч; обход кэша из MCP недоступен). |
| `urlscan` | `urlscan(query_or_url: str, action: str = "auto")` | `query_or_url` | Поиск (`search`) или отправка URL (`submit`) в URLScan.io. |
| `censys_view` | `censys_view(target: str)` | `target` | Просмотр сервисов/TLS хоста в Censys Platform API (1 кредит; проверять `api_limits`). Кэш TTL `604800 с` (7 сут). |
| `censys_search` | `censys_search(query: str)` | `query` | Поисковый пивотинг Censys (1 кредит). Кэш TTL `86400 с` (24 ч). |
| `email_harvest` | `email_harvest(url: str)` | `url` | Извлечение публичных email-адресов со страниц сайта. |
| `email_breach_check` | `email_breach_check(email: str)` | `email` | Проверка email по публичным базам утечек (выдерживать паузу ~60с между вызовами). Квота `xposedornot` (фактический бэкенд — XposedOrNot, не HaveIBeenPwned), при ошибке апстрима кредит возвращается. |

---

### 5. Веб-разведка, активные зонды и БД
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `curl` | `curl(url: str, head_only: bool = False, headers: list[str] = None)` | `url` | HTTP/HTTPS-запрос с IP-пиннингом (`--resolve`: одна пара `host:port` получает ВСЕ валидированные адреса через запятую, IPv4 первым; IPv6-адрес отбрасывается при отсутствии IPv6-egress → `error_code: no_ipv6_egress`), до 10 заголовков `-H` (`<=1024` байт, `proxy-*` запрещены), без авто-редиректов. Ответ ограничен `--max-filesize`, в результате флаг `truncated`. |
| `httpx` | `httpx(target: str, ports: str = None, headers: list[str] = None)` | `target` | Зондирование веб-технологий, кодов ответа и TLS-сертификатов (1 хост за вызов). При пиннинге IP на https SNI сохраняется через `-sni`; `-duc`/`-nc`; пустой список пробсов при ошибке TLS → `status: error` + `errors`, а не «веб-сервисов нет». **Batch 10: результат автоматически инглестится в граф** (`hosts_url` + meta `status_code`/`title`/`webserver`/`scheme`, `runs_service`, `redirects_to` при `final_url != url`, `serves_cert`; маркер `graph_ingested`). |
| `browser_fetch` | `browser_fetch(url: str, wait_selector: str = "", screenshot: bool = False, full_page: bool = False)` | `url` | Рендер страницы в изолированном Chromium (DOM, антибот-статус, счётчики YM/GA). Пиннинг через `--host-resolver-rules=MAP <host> <ip>` (заголовок `Host` через `setExtraHTTPHeaders` запрещён Chromium), плюс `stealth` внутри `launch`, `?blockAds=true`, `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` и `--disable-features=AsyncDns`. Реальный код цели берётся из заголовка Browserless `X-Response-Code` → поле `http_status` (`4xx/5xx` → `status: error`, антибот-страница → `blocked`); в этом случае в ответе сохраняются `http_status`, `title` и фрагмент `html_preview` (`<=4000` симв., `html_preview_truncated`) — иначе диагностика WAF/Cloudflare-блокировок теряется. **Batch 8:** при `screenshot=True` вызов идёт через тот же browserless (`/screenshot`, тот же SSRF-гейт и IP-пиннинг) и возвращает **только метаданные** PNG: `screenshot_path`, `screenshot_sha256`, `screenshot_bytes`, `viewport`, `screenshot_full_page` — base64 в ответе намеренно отсутствует. Файл кладётся в общий volume `osint-uploads`: в контейнере scanner `/opt/data/uploads/screenshots/<YYYY-MM-DD>/<sha256[:12]>_<host>.png`, у Hermes — тот же путь (агент забирает артефакт с диска); лимит одного PNG 5 MiB, retention 7 дней / 500 MiB суммарно. `full_page=True` (только вместе со `screenshot`) снимает всю прокручиваемую страницу. |
| `html_artifacts` | `html_artifacts(url: str)` | `url` | Детерминированный парсер трекеров (YM/GA/GTM/VK), CMS-маркеров, телефонов и Schema.org. IP-pinning сохраняет SNI и `Host` по настоящему имени (сервер сверяется с hostname, не с IP), поэтому узлы с обязательным SNI (Caddy/nginx vhost) работают. Явная схема сохраняется: `http://` не поднимается в `https://`, смена схемы — только по реальному 3xx. Self-signed/просроченный TLS не теряет находку: повтор без проверки цепочки помечает результат `tls_verified: false` + `tls_error` (SSRF-валидация и пиннинг не ослабляются). |
| `favicon_hash` | `favicon_hash(target: str)` | `target` | Расчёт MurmurHash3 и MD5 фавиконки. IP-pinning сохраняет SNI и `Host` по настоящему имени (сервер сверяется с hostname, не с IP) — узлы с обязательным SNI (Caddy/nginx vhost) работают; self-signed/просроченный TLS не теряет находку: повтор без проверки цепочки (SNI остаётся) помечает `tls_verified: false` + `tls_error`. Редиректы — не более 3, каждый перепроверяется SSRF-валидатором. Явная схема сохраняется: `http://` НЕ поднимается до `https://` (хосты только на 80/tcp достижимы), `https://` НЕ понижается; без схемы — `https://`. |
| `wafw00f` | `wafw00f(url: str)` — принимает также `target=` | `url` / `target` | Идентификация WAF перед веб-приложением. https-цель НЕ переписывается на IP (`-sni` нет), только http пиннится через `Host`; полный набор дефолтных заголовков пишется во временный файл `-H`; `Site … appears to be down` → `status: error`. |
| `katana` | `katana(url: str, depth: int = 2)` | `url` | Краулинг ссылок и эндпоинтов веб-приложения (глубина 1–3). https остаётся по имени хоста (`-sni` нет), http пиннится IP; `-e private-ips`; JSONL-запись с полем `error` → `errors` и `status: error`. |
| `service_fingerprint` | `service_fingerprint(host: str, ports: str)` | `host`, `ports` | Снятие версий сервисов и баннеров (`nmap -sT -sV -Pn`). Для не-HTTP портов нужно no-WARP-окно (правило 3). Пустой баннер ≠ закрытый порт: см. §9. |
| `usql` | `usql(driver, host, port, user, password=None, database=None, query=None)` | `driver`, `host`, `port`, `user` | Проверка подключения и метаданных СУБД (`mysql`, `postgres`, `mssql`, `clickhouse`, `oracle`). |

---

### 6. Мета-агрегаторы
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `enrich_ip` | `enrich_ip(ip: str)` | `ip` | Параллельный сводный профиль IP (Shodan, AbuseIPDB, RDAP, abuse.ch, VT) с полем `sources_status`. |
| `enrich_domain` | `enrich_domain(domain: str)` | `domain` | Сводный профиль домена (RDAP, crt.sh, RapidDNS, theHarvester) с детектом Cloudflare. **Batch 10: явный флаг `degraded`/`degraded_reasons`** — `status: partial` или ошибка/404/timeout любого источника в `sources_status`; чистый прогон → `degraded: False`. Пустой `registration` ≠ «данных нет»: смотреть `sources_status` и `degraded` (например, `reg_info: failed: rdap: HTTP 404`). |
| `enrich_cve` | `enrich_cve(cve_id: str = None, cve_ids: list[str] = None)` | `cve_id` / `cve_ids` | Приоритизация CVE по CVSS, FIRST EPSS и CISA KEV. |
| `cve_enrich` | `cve_enrich(cve_id: str)` | `cve_id` | Прямой запрос вероятности эксплуатации EPSS из FIRST.org. |

---

### 7. Асинхронные фоновые сканеры (7 инструментов)
| Инструмент | Сигнатура запуска | Сигнатура опроса | Особенности и ограничения |
| :--- | :--- | :--- | :--- |
| `naabu` | `naabu(args=["target", "profile\|ports"])` | `naabu_status(args=["<uuid>"])` | Профили: `quick`, `standard`, `extended`, `web`, `databases`, `infra_k8s`, `network_mgmt`, `full`. Скорость ограничена (`-rate`), `-duc`, `-Pn` (host discovery поверх WireGuard даёт ложное «host down»). Тип скана: `connect` (`-s c`) по умолчанию, SYN (`-s`) только если реально доступен `CAP_NET_RAW` (переменная `SCANNER_NAABU_SCAN_TYPE=syn`). Пустой TCP-результат автоматически перепроверяется терпеливым прогоном (`-rate 50 -retries 8 -timeout 5s`) — см. `unverified_zero_ports`. **Требует no-WARP-окна (правило 3).** |
| `nmap` | `nmap(profile, target, ports=None, mode=None, confirm_token=None)` | `nmap_status(job_id="<uuid>")` | Non-gated: `quick`, `services`, `default`, `safe`, `http`, `mail`, `ftp`. **Batch 10 (NM-02): `quick` — WARP-safe TCP Connect** (`-sT -Pn -n --top-ports 100 -T2 --max-rate 40 --max-retries 2 --open`); точечные вызовы с явными портами (`-sT`/`-sV`) идут через WARP без raw-сокетов. **`nmap_status` помечает `degraded`/`degraded_reasons: possible_syn_proxy_false_positives` + `warning`**, если >100 открытых портов или ≥10 открытых с >80% `tcpwrapped` — это артефакты раннего SYN-ACK WARP, перепроверить на no-WARP-профиле шлюза. **Синхронный результат через WARP без перепроверки недоказуем.** Gated (`CNF-...`): `os`, `aggressive`, `vuln`, `vulners`, `full-ports`, `ids-audit`. **Требует no-WARP-окна (правило 3).** Все команды идут с базовыми флагами `--privileged --noninteractive` (`tools/nmap.py: BASE_NMAP_FLAGS`): процесс воркера — uid `scanner` только с ambient `CAP_NET_RAW`, без `--privileged` nmap проверяет `euid==0` и raw-профили (`-sS/-sN/-sF/-sX/-O`) падают. Профиль `vulscan` **удалён** (NSE-набора `scripts/vulscan` в образе нет, `vulners.nse` есть). Подробности: `../../mcp-server-interaction/references/scanner-nmap.md`. |
| `subfinder` | `subfinder(args=["domain.com"])` | `subfinder_status(args=["<uuid>"])` | Пассивное перечисление поддоменов (`subfinder` + `findomain`), `-duc` — авто-обновление движков отключено. |
| `nuclei_audit` | `nuclei_audit(args=["url", "tech,ssl,headers"])` | `nuclei_status(args=["<uuid>"])` | Безопасный аудит конфигураций (`tech`, `ssl`, `dns`, `headers`, `misconfig`, `exposure`) с IP-пиннингом и SNI. `exposure` допускается только пассивным подмножеством: `-severity info,low` и `-exclude-tags cve,rce,sqli,xss,lfi,ssrf,fuzz,dos,default-login`. Шаблоны только из офлайн-набора `/opt/tools/nuclei-templates` (`-t`, `-duc`, `-ni`, изолированный `-project-path`); при отсутствии каталога — `status: error` до запуска воркера. |
| `testssl` | `testssl(target="host", port=443)` | `testssl_status(args=["<uuid>"])` | Глубокий аудит TLS/SSL (протоколы, шифры, уязвимости). Требует `hexdump` в образе — иначе `status: error` до запуска воркера. Опрос `testssl_status` возвращает явный флаг `degraded`/`degraded_reasons` (Batch 10). |
| `gobuster` | `gobuster(args=["dir\|dns\|vhost", "target", ...])` | `gobuster_status(args=["<uuid>"])` | Перебор директорий (`--force`), DNS (`--check-cname`, `--wildcard`) и vhost по встроенным SecLists (`/opt/tools/wordlists/seclists`). |
| `ffuf` | `ffuf(url="https://host/FUZZ", wordlist=None)` | `ffuf_status(args=["<uuid>"])` | Фаззинг путей/параметров с обязательным маркером `FUZZ` в URL. `-noninteractive`; `-sni` добавляется, если `FUZZ` не в имени хоста. |

---

### 8. Локальные файлы, EASM-база и управление VPN-шлюзом
| Инструмент | Сигнатура MCP | Обязательные поля | Назначение и лимиты |
| :--- | :--- | :--- | :--- |
| `gitleaks` | `gitleaks(target_path: str)` | `target_path` | Поиск утечек секретов (`--redact`) строго в корнях `/opt/data/uploads`, `/opt/data/scanner/repos`, `/opt/scanner` (симлинки и `/tmp` запрещены). |
| `exiftool` | `exiftool(file_path: str)` | `file_path` | Извлечение метаданных файлов строго в корнях `/opt/data/uploads`, `/opt/data/scanner`, `/opt/tools` (симлинки и `/tmp` запрещены). |
| `asset_manage` | `asset_manage(action, target=None, asset_type=None, ownership=None, lifecycle=None, event_ids=None, notes=None, limit=100)` | `action` | Управление EASM-реестром (`upsert`, `get`, `list`, `set_ownership`, `set_lifecycle`, `ack`; `asset_type` ∈ `domain\|subdomain\|ip\|url\|dns_record`; параметр `notes`, потолок `limit=100`). |
| `asset_snapshot` | `asset_snapshot(target, source_tool, payload, asset_type=None, ownership=None)` | `target`, `source_tool`, `payload` | Сохранение нормализованного снимка в SQLite и расчёт дельта-событий; `asset_type`/`ownership` по умолчанию `None` и выводятся по цели (`server.py:1321-1351`, `wrappers/storage.py:244-247`). |
| `asset_diff` | `asset_diff(target=None, include_acknowledged=False, limit=50)` | — | Выборка событий изменений поверхности атак (новые порты, поддомены, смена DNS/TLS). |
| `graph_upsert` | `graph_upsert(entities=None, relations=None, run_id=None, target=None, runbook=None)` | хотя бы одно из `entities`/`relations` | Идемпотентный upsert фактов и рёбер в SQLite-граф фактов (`storage/fact_graph.py`, env `SCANNER_FACT_GRAPH_DB`, default `/opt/data/scanner/fact_graph.db`). `entities`: `{kind, value, meta?}` (kind ∈ `domain\|subdomain\|ip\|asn\|port\|service\|cert\|org\|url`, ≤500/вызов, meta merge + redaction секретов). `relations`: `{src_kind, src_value, rel_type, dst_kind, dst_value, source_tool, confidence?, meta?}` (rel_type ∈ `resolves_to\|belongs_to_asn\|exposes_port\|runs_service\|serves_cert\|redirects_to\|hosts_url\|owned_by\|subdomain_of`; confidence ∈ `confirmed\|inferred`, default `inferred`; ≤500). Повторный upsert обновляет `last_seen`, инкрементит `seen_count`, merge'ит meta. `run_id` регистрирует скан-ран и наблюдения рёбер для `graph_diff` (требует `target` или `runbook`). |
| `graph_query` | `graph_query(kind, value, depth=1, rel_types=None, since=None, limit=50)` | `kind`, `value` | Обход графа от корня `(kind, value)` (нормализация strip+lowercase) на глубину 1–2 хопа (`depth>2` — отказ); `rel_types` — фильтр типов рёбер, `since` — ISO-8601 фильтр по `last_seen`, `limit` ≤ 200 (усечение помечается `truncated`). |
| `graph_diff` | `graph_diff(target=None, base_run_id=None, head_run_id=None, since=None)` | `target` или `since` | Детерминированный delta-diff двух скан-ранов (или всего после `since`): `added`/`removed`/`changed` рёбер + summary. Без явных run id берутся два последних `scan_runs` для `target`; идентичность ребра = `(src_id, rel_type, dst_id)`, поэтому смена dst даёт `added`+`removed`, а `changed` — только смена `meta` на общем ребре (`previous_meta`/`current_meta`). |
| `get_runbook` | `get_runbook(name: str = None)` | — | Получение декларативного YAML-контракта; **Batch 10: список ранбуков строится динамически из реестра (`configs/runbooks/*.yaml`)** — сейчас это `domain-baseline`, `delta-watch`, `ip-triage`, `quick-triage`, `perimeter`, `deep-dfir`; без `name` возвращает список всех контрактов из реестра. Пресеты интенсивности: `quick-triage` (быстрый пассивный срез, strictly WARP, 0 активного L3), `perimeter` (аудит внешнего периметра: WARP-пассивка + CNF-гейтированное no-WARP-окно naabu standard → service_fingerprint → nmap quick + testssl/wafw00f/nuclei safe-теги), `deep-dfir` (полный цикл DFIR: инвентаризация → OSINT + web_search → browser_fetch screenshot=True + html_artifacts/favicon_hash/jarm → no-WARP L3-окно с обязательным откатом на WARP → дефангнутые IoC + отчёт). |
| `gateway_status` | `gateway_status()` | — | Текущий профиль AmneziaWG, `exit_ip`, локация, RTT и `uptime_sec`. |
| `gateway_profiles` | `gateway_profiles()` | — | Список всех профилей шлюза и их состояние. |
| `gateway_switch` | `gateway_switch(profile: str, confirm_token: str = None)` | `profile` | Переключение профиля шлюза (требует `CNF-...` токен; только именованные параметры). |
| `gateway_rotate` | `gateway_rotate(confirm_token: str = None)` | — | Ротация на следующий здоровый профиль (требует `CNF-...` токен; только именованные параметры). |
| `gateway_check` | `gateway_check()` | — | Принудительная проверка handshake и связности активного туннеля. |

**Авто-ингест результатов сканеров в граф (Batch 10, `storage/graph_ingest.py`):** после успешного выполнения `dnsx`, `naabu` и `httpx` результат автоматически преобразуется в узлы/рёбра графа (best-effort: сбой БД не ломает ответ инструмента, только `logger.warning`): `dnsx` → `resolves_to` (domain/subdomain → IP, `confidence=confirmed`), `naabu` → `exposes_port` (порт строкой, как в стандарте Batch 9; ингест выполняется один раз на job — маркер `graph_ingested` в job-файле), `httpx` → `hosts_url` (meta: `status_code`/`title`/`webserver`/`scheme`), `runs_service`, `redirects_to` при `final_url != url`, `serves_cert`. При успешном ингесте результат инструмента дополняется компактным маркером `graph_ingested: {entities, relations}`. Env `SCANNER_GRAPH_AUTO_INGEST="0"` полностью отключает авто-ингест (дефолт — `"1"`). Авто-ингест **не** создаёт `scan_runs` без явного `run_id` (история `graph_diff` не засоряется). |

---

### 9. Контракт «пусто ≠ чисто»

Пустой вывод инструмента **не является доказательством отсутствия** находки, пока не сверены `status`, `returncode` и поля ошибок. Отрицательный вердикт («WAF нет», «эндпоинтов нет», «секретов нет», «порт закрыт») выносится только из строки «действительно пусто».

| Инструмент | «Инструмент не смог» | «Действительно пусто» |
|---|---|---|
| `httpx` | `status: error` + непустой `errors[]` либо `returncode != 0` | `status: success` **и** `errors[] == []` |
| `katana` | `status: error` (краулер упал либо выдал только JSONL-записи с `error`) | `status: success` + пустой список эндпоинтов + пустой `errors[]` |
| `wafw00f` | `status: error`, в т.ч. `ERROR:wafw00f:Site <host> appears to be down` в stderr | `status: success` + `detected_wafs: []` |
| `web_search` | `status: partial` + непустой `unresponsive_engines` | `status: success` + пустые `results` |
| `browser_fetch` | `status: error` при `http_status >= 400`; антибот-страница → `status: blocked` | `status: success` |
| `nuclei_status` | `status: error` / `partial` | `status: finished` + `findings: []` (шаблоны офлайн из `/opt/tools/nuclei-templates`, версия набора = момент сборки образа) |
| `testssl` | `status: error` + `preflight.hexdump: "missing"` (SC-01: `testssl.sh` требует `hexdump`) | `status: finished` |
| `gitleaks` | `status: error`; при `fallback_reason` — `git`-режим не отработал, скан перепал в `dir` | `status: success` + пустые находки |
| `exiftool` | `status: error` / `returncode != 0` | `status: success` + пустой набор тегов |
| `naabu_status` | `status: error` | `status: finished` + `open_ports: []` — но с `unverified_zero_ports: true`, пока verification-pass не подтвердил результат; для UDP всё равно `NOT TESTABLE` |

1. `status: error` → вердикт **`NOT TESTABLE`**, никогда `clean` / `none` / `closed`. После трёх однотипных ошибок на одной цели инструмент не повторять.
2. `status: partial` → результат неполон; в отчёте перечислить, какие источники/движки не ответили.
3. У CLI-обёрток всегда сверять `returncode`: непустой stdout при `returncode != 0` не делает результат полным.
