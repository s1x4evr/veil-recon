# Профиль 1: Внешний аудит защищённости (EASM / Audit Target)

Исполняемый runbook для команды `audit target <domain|ip>` в рамках скилла `network-surface-recon` (`scanner 1.30.0 / fix×8`).

## Порядок выполнения (строго последовательно для активных слотов)

### Этап 0. Инициализация контракта и проверка состояния
1. Загрузить декларативный контракт базовой линии:
   - `get_runbook(name="domain-baseline")` (для дельта-мониторинга — `get_runbook(name="delta-watch")`, для триажа отдельного IP — `get_runbook(name="ip-triage")`).
2. Проверить состояние шлюза, список профилей и квот OSINT:
   - `gateway_status()`, `gateway_profiles()` и `api_limits(args=[])` (не занимают слот `execution.lock`).

### Этап 1. Пассивная разведка периметра (Zero-Touch)
1. Регистрационные данные, DNS и почтовая защита:
   - `enrich_domain(domain="<target_domain>")`
   - `doh_dns(domain="<target_domain>", record_type="TXT")` и `doh_dns(domain="_dmarc.<target_domain>", record_type="TXT")` (помнить, что `doh_dns` возвращает raw-ответ Cloudflare DoH без фильтрации внутренних IP)
   - `dnsx(domain="<target_domain>")`
2. Сбор поддоменов, валидация живых хостов и пассивный Takeover:
   - `subfinder(args=["<target_domain>"])` → опрос `subfinder_status(args=["<job_id>"])`
   - `bulk_dns(domains=[...])` (отделение живых хостов от `NXDOMAIN` и выявление висячих `CNAME`)
   - `theharvester(args=["<target_domain>", "hackertarget", "300", "--takeover"])` → проверка ключа `takeover_vulnerabilities` (пассивный Subdomain Takeover до входа в активное окно)
3. Идентичность и утечки (Zero-Touch):
   - `email_harvest(url="https://<target_domain>")` → для каждого найденного адреса `email_breach_check(email="<адрес>")` (статус `CONFIRMED` только при непустом `breaches`; между вызовами `email_breach_check` выдерживать ≥60 с).

### Этап 2. Анализ сетевой топологии и Origin IP
1. Сетевая принадлежность и репутационный фон:
   - `bgpview(target="<resolved_ip>")`, `rdap(target="<resolved_ip>")`, `shodan_ip(target="<resolved_ip>")`
   - `robtex_ip(target="<resolved_ip>")`
2. Поиск виртуальных хостов и смежных узлов:
   - `rapiddns(target="<origin_ip>")` (основной) и `hackertarget_reverse(target="<origin_ip>")` (резервный, 50/день)

### Этап 3. Инвентаризация портов и сервисов (в окне `06_awg_swe_no_WARP.conf`)
1. Проверить доступность профилей (`gateway_profiles()`), переключить шлюз на `06_awg_swe_no_WARP.conf` (`gateway_switch`) и подтвердить качество чистого L3-канала через `gateway_check()` + `speedtest()` (`exit_ip` взять из `gateway_status()`; при деградации туннеля результаты `naabu`/`nmap` не публиковать и повторить переключение).
2. Сканирование портов:
   - `naabu(args=["<target_host>", "standard"])` (или список из `references/port-scan-list.md`) → опрос `naabu_status(args=["<job_id>"])`
3. Снятие баннеров и версий сервисов:
   - `service_fingerprint(host="<target_host>", ports="<open_ports>")` (при `>20` открытых портов — только срез критичных портов)
4. Вернуть шлюз на `01_awg_fr.conf` (`gateway_switch`) и подтвердить восстановление WARP-канала через `gateway_check()` + `speedtest()`.

### Этап 4. Веб-стек, TLS и конфигурационный аудит
1. Веб-зондирование и фингерпринтинг:
   - `httpx(target="<target_host>", ports="80,443,8080,8443")`
   - `wafw00f(url="https://<target_host>")`, `html_artifacts(url="https://<target_host>")`, `favicon_hash(target="https://<target_host>")`, `jarm(host="<origin_ip>", port=443)`
2. Глубокая проверка TLS и пассивный аудит конфигураций:
   - `testssl(target="<target_host>", port=443)` → опрос `testssl_status(args=["<job_id>"])`
   - `nuclei_audit(args=["https://<target_host>", "tech,ssl,headers,misconfig"])` → опрос `nuclei_status(args=["<job_id>"])`
3. Контролируемое исследование веб-путей (только на согласованном периметре):
   - `katana(url="https://<target_host>", depth=2)`
   - `gobuster(args=["dir", "https://<target_host>", "common", "5", "", "200"])` (при soft-404 добавить `exclude_length`) → опрос `gobuster_status(args=["<job_id>"])` или `ffuf(url="https://<target_host>/FUZZ", wordlist="/opt/tools/wordlists/seclists/Discovery/Web-Content/common.txt")` → опрос `ffuf_status(args=["<job_id>"])`
4. Скоринг уязвимостей и сохранение базовой линии EASM:
   - `enrich_cve(cve_ids=[...])` / `shodan_cve(cve_id="...")`
   - `asset_manage(action="upsert", target="<target_domain>", asset_type="domain", ownership="verified", lifecycle="active")`
   - `asset_snapshot(target="<target_domain>", source_tool="network-surface-recon", payload=<json_summary>, asset_type="domain", ownership="verified")`
   - `asset_diff(target="<target_domain>", include_acknowledged=False, limit=50)`
   - `get_runbook(name="delta-watch")` → подтвердить разобранные события через `asset_manage(action="ack", target="<target_domain>", event_ids=[...])`; для спорных или выведенных активов обновить статус через `action="set_ownership"` (`observed|ignored`) и `action="set_lifecycle"` (`superseded|archived`).

## Ограничения профиля
- Перед платными вызовами (`censys_view`, `virustotal`) проверять остаток квот через `api_limits(args=[])` и учитывать серверный TTL-кэш (`cached: true` → статус `HISTORICAL`, квоту не расходует).
- Для `gobuster` на согласованном периметре использовать не более 5–10 потоков с задержкой 100–300 мс; на доменах за Cloudflare/WAF без прямого мандата перебор путей запрещён.
