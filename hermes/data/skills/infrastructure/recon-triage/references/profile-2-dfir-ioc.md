# Профиль 2: Расследование инцидентов и IoC (DFIR / Investigate IoC)

## Цель профиля
Оперативный триаж индикаторов компрометации (IP-адрес, домен, URL, хэш файла), выявление связанных объектов атакующей кампании, кластеризация инфраструктуры злоумышленников и формирование доказательной базы для запроса блокировки (Takedown).

---

## Порядок выполнения (строго последовательно)

### Этап 0. Инициализация контракта и проверка квот
1. Загрузить декларативный контракт триажа IP/IoC:
   - `get_runbook(name="ip-triage")` (доступные контракты: `domain-baseline`, `delta-watch`, `ip-triage`).
2. Проверить остаток квот и состояние шлюза:
   - `api_limits(args=[])` и `gateway_status()` (учитывать серверный TTL-кэш OSINT: ответ с `"cached": true` не расходует квоту и маркируется как `HISTORICAL`).

### Этап 1. Экспресс-триаж репутации индикатора (Zero-Touch)
1. Первичный срез:
   - Для IP: `enrich_ip(ip="<ioc_ip>")` (обязательно проверить поле `sources_status`)
   - Для домена: `otx(target="<ioc_domain>", section="auto")` и `enrich_domain(domain="<ioc_domain>")`
2. Прямая верификация по базам угроз:
   - `virustotal(target="<ioc>", full=True)` (лимит ~4 req/min)
   - `abuse_ch(target="<ioc>", service="auto")` (ThreatFox C2, URLhaus, MalwareBazaar)
   - Для IP: `abuseipdb_check(target="<ioc_ip>")`

### Этап 2. Инфраструктурная атрибуция и поиск кластера
1. Регистрационные данные и abuse-контакты:
   - `rdap(target="<ioc_domain_or_ip>")`
   - Для зон `.ru` / `.рф` / `.su`: `whois(target="<ioc_domain>")`
2. Сетевой провайдер, пассивный DNS и co-hosting:
   - `bgpview(target="<ioc_ip>")` (ASN, владелец пула, CIDR-префикс)
   - `rapiddns(target="<ioc_ip>")` (основной источник co-hosted доменов)
   - `hackertarget_reverse(target="<ioc_ip>")` (резервный источник, лимит 50/день)
   - `robtex_ip(target="<ioc_ip>")` и `crtsh(domain="<ioc_domain>")`
   - `urlscan(query_or_url="page.domain:<ioc_domain>", action="search")`

### Этап 3. Щадящий сигнатурный анализ и TLS-фингерпринтинг
1. HTTP-заголовки, редиректы и стек:
   - `curl(url="<ioc_url>", head_only=True)`
   - `httpx(target="<ioc_host>", ports="80,443,8080,8443")`
2. TLS-отпечаток C2 и хэш фавиконки:
   - `jarm(host="<ioc_host>", port=443)` (сверка с `references/c2-fingerprints-and-jarm.md`; при обрыве через WARP повторить на `06_awg_swe_no_WARP.conf`)
   - `favicon_hash(target="<ioc_url>")`
3. Поиск связанных узлов по уникальным маркерам:
   - При наличии счётчиков аналитики, JARM, фавиконки или TLS-серийников: `shodan_ctl(domain="<ioc_domain>")`, `censys_view(target="<ioc_ip>")` (1 кредит) или `censys_search(query="<pivot_query>")` (1 кредит).

### Этап 4. Фиксация артефактов и подготовка Takedown
1. Рендеринг и извлечение трекеров (только через изолированный контейнер):
   - `html_artifacts(url="<ioc_url>")`
   - `browser_fetch(url="<ioc_url>")` (извлечение `ym(...)`, `GA4`, `GTM`, Telegram-вебхуков, платёжных шлюзов)
2. Сбор контактных email-артефактов:
   - `email_harvest(url="<ioc_url>")` → при необходимости `email_breach_check(email="<адрес>")` (пауза ≥60 с между вызовами).
3. Оформление отчёта (`../../security-reporting/references/report-template-incident.md`) и пакета жалоб (хостинг ASN, регистратор, CDN, аналитическая платформа).

---

## Правила и ограничения профиля
1. **Запрет агрессивного сканирования:** категорически запрещены `gobuster`, `ffuf`, `katana` и агрессивные профили `nmap` по живым C2/фишинговым серверам (риск спугнуть оператора и спровоцировать ротацию инфраструктуры).
2. **Изоляция хоста оператора:** все запросы к вредоносным URL выполняются только через `scanner` MCP (`curl`, `browser_fetch`), без прямых обращений с хоста Hermes.
3. **Обязательная прямая перепроверка `enrich_ip`:** если IP принадлежит абузоустойчивому/пограничному ASN или фигурирует в расследуемом блоке, статус `CLEAN` от фасада `enrich_ip` не является финальным — обязателен прямой вызов `virustotal(target="<ioc_ip>")` и `rapiddns(target="<ioc_ip>")`.
