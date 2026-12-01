# Autonomous Threat Intelligence & OSINT Reconnaissance Platform

Автономный программный комплекс для проведения киберразведки (OSINT), расследования инцидентов информационной безопасности (DFIR), непрерывного мониторинга поверхности атаки (EASM) и анализа сетевой инфраструктуры злоумышленников. Комплекс управляется автономным ИИ-агентом **Hermes** и функционирует в изолированном Docker-окружении с принудительной маршрутизацией всего внешнего трафика через защищённый VPN-шлюз.

**Актуальное состояние контура (2026-11-30):** 6 синхронизированных скиллов + `ORCHESTRATION-MAP.md`, `70` MCP-инструментов (`scanner`), `51/51` пройденных регрессионных тестов безопасности (`pytest`), `6` профилей AmneziaWG (включая выделенное L3-окно `06_awg_swe_no_WARP.conf`).

---

## Архитектура системы

Комплекс построен по сервисно-ориентированной модели. Все компоненты взаимодействуют через изолированные виртуальные сети Docker, исключая прямые утечки трафика с хостовой VPS:

```text
[ Оператор / Telegram Bot «домашний Васян» ]
             │
             ▼
      ┌──────────────┐
      │    hermes    │ ── (ИИ-оркестратор / 6 скиллов + ORCHESTRATION-MAP.md)
      └──────┬───────┘
             │ FastMCP (streamable-http :8081) → REST API (:8080)
             ▼
      ┌──────────────┐       ┌─────────────┐
      │   scanner    ├──────►│   searxng   │ ── (Приватный метапоисковик :8080)
      │  (70 MCP)    │       └──────┬──────┘
      │  + SQLite    │              │
      │  (assets.db) │              │
      └──────┬───────┘              │
             │                      │
             ▼                      │
      ┌──────────────┐              │
      │   browser    │              │
      │ (Chromium)   │              │
      └──────┬───────┘              │
             │                      │
             ▼                      ▼
  ═════════════════════════════════════════════════
        Docker Network: vpn-gate_vpn-internal (172.30.0.0/24)
                           │
                           ▼
                 ┌──────────────────┐
                 │  vpn-gateway     │ ── (Шлюз 172.30.0.2 / 6 профилей AWG)
                 └─────────┬────────┘
                           │ Зашифрованный туннель (WARP / no-WARP L3)
                           ▼
                      [ ИНТЕРНЕТ ]
```

---

## Компоненты комплекса

### 1. `hermes` (Аналитический оркестратор)
* **Назначение:** Автономный ИИ-агент на базе современных LLM с управлением через CLI и Telegram-бота.
* **Скилл-контур (`/opt/data/skills/infrastructure/`):**
  * `ORCHESTRATION-MAP.md` — единая карта маршрутизации, межкилловых переходов, модели слотов и двумерной таксономии (`4` канонических уровня воздействия `L1–L4` × `8` статусов доказательности).
  * Рабочая триада: `network-surface-recon` (`v2.3.4` — EASM, разведка, веб/TLS-аудит, пентест периметра), `recon-triage` (`v2.1.2` — DFIR/CTI, триаж IoC, ВПО/C2, MITRE ATT&CK, логи и PCAP), `security-reporting` (`v1.0.2` — единые шаблоны отчётов, карточек и takedown-пакетов).
  * Поддерживающий слой: `security-audit` (staged adversarial аудит своего деплоя), `mcp-server-interaction` (`v2.1.1` — raw JSON-RPC диагностика), `hermes-selfhost-ops` (`v1.0.0` — эксплуатация и обновление Hermes).
* **Задачи:** Исполнение декларативных YAML-ранбуков (`domain-baseline`, `delta-watch`, `ip-triage`) через FastMCP, корреляция фактов, обезвреживание IoC (defanging) и отправка структурированных отчётов оператору.

### 2. `scanner` (Движок разведки, EASM-память и MCP-сервер)
* **Назначение:** Ядро сбора технических метрик, хранения исторических снапшотов и исполнения разведывательных запросов.
* **Задачи:**
  * **MCP-интерфейс (порт `8081`, `70` инструментов):** Экспорт типизированного API для сетевой разведки, OSINT, анализа угроз, криминалистики артефактов (`exiftool`, `gitleaks`), управления активами и управления VPN-шлюзом (`gateway_*`). Наружу публикуется только MCP: внутренний REST API (`:8080`) привязан к `127.0.0.1` (`SCANNER_API_HOST`) и недоступен ни с хоста, ни из соседних контейнеров.
  * **Дисциплина слотов и очереди:** Глобальный слот исполнения (`locks/execution.lock`) с динамическим TTL и `20` внеслоевыми MCP-инструментами (поллеры `*_status`, `asset_*`, `enrich_*`, `bulk_*`, `api_limits`, `speedtest`, `web_search`, `get_runbook`), работающими без блокировки на фоне асинхронных сканов (`naabu`, `nmap`, `subfinder`, `nuclei_audit`, `gobuster`, `ffuf`, `testssl`). Синхронные foreground-вызовы сериализуются в общей очереди MCP.
  * **EASM-персистентность и дельта-движок (`SQLite`):** Хранение реестра активов (`/opt/data/scanner/assets.db`) с типами (`domain`/`subdomain`/`ip`/`url`/`dns_record`), жизненным циклом (`active`/`superseded`/`archived`) и принадлежностью (`verified`/`observed`/`ignored`), нормализация снапшотов (с сохранением метаданных существующего актива при новых снимках) и автоматический расчёт дельты (`new_asset`, `port_opened`, `port_closed`, `dns_changed`, `tls_changed`, `policy_weakened`, `http_changed`).
  * **Контроль квот и TTL-кэш:** Централизованный учёт суточных и месячных лимитов (`VirusTotal`, `Censys`, `AbuseIPDB`, `Shodan`, `URLScan`, `OTX`, `abuse_ch`, `xposedornot`) с автоматическим возвратом квоты при сбоях апстрима, UTC-сбросом и SQLite TTL-кэшем. Имя ключа квоты отражает фактический бэкенд (`email_breach_check` — XposedOrNot, а не HaveIBeenPwned).
  * **Безопасность исполнения (подтверждено `63/63` тестами `pytest`):** Защита от SSRF и DNS-rebinding с IP-пиннингом (IPv4/IPv6), fail-closed проверка маршрута через VPN (`/proc/net/route`) и обязательный `VPN_API_TOKEN`, строгие файловые allowlist-границы без `/tmp` и симлинков, одноразовые SQLite-токены подтверждения (`CNF-...`) для агрессивных профилей `nmap` и переключения VPN, редактирование секретов в `gitleaks` (реальный бинарник, dir-режим на не-git целях) и маскирование паролей `usql`. Байпасы `SKIP_VPN_ROUTE_CHECK` / `SKIP_VPN_TOKEN_CHECK` допустимы только в тестах и запрещены в deploy-контуре.

### 3. `searxng` (Приватный метапоисковик)
* **Назначение:** Анонимный сбор контекстной информации из открытых поисковых систем (`Google CSE`, `Bing`, `Yahoo`, `Seznam`, `Yandex`) в JSON/HTML без профилирования.
* **Задачи:** Поддержка MCP-инструмента `web_search` для поиска упоминаний доменов, учётных записей, цифровых отпечатков и утечек строго через общий VPN-шлюз. Встроенный `limiter` выключен осознанно (он отвечает `429` вместо JSON машинному клиенту): доступ ограничен `internal: true` сетью `hermes-scanner`, частота — параметром `request_interval` по каждому движку (`1.5–3.5 с`) и квотами сканера. Секрет подписи сессий — только из `SEARXNG_SECRET`, воркеры — `GRANIAN_WORKERS`/`GRANIAN_THREADS`.

### 4. `browser` (Headless Chromium / Browserless)
* **Назначение:** Изолированный рендеринг веб-ресурсов в среде headless-браузера (`http://browser:3000`).
* **Задачи:** Рендеринг SPA (включая ожидание селектора `wait_selector` в `browser_fetch`), извлечение трекинговых идентификаторов (Яндекс.Метрика, Google Analytics, VK Pixel), метатегов и детекция систем защиты (`Cloudflare Turnstile`, `DDoS-Guard`, `Qrator`, CAPTCHA) без автоматического обхода капч. Аргументы Chromium передаются в payload запроса (`?launch={...}`), т.к. Browserless v2 игнорирует `DEFAULT_LAUNCH_ARGS`: `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-features=AsyncDns`, пиннинг цели через `--host-resolver-rules=MAP <host> <ip>`, плюс `stealth` и `blockAds`. Реальный код цели приходит в заголовке `X-Response-Code` → `http_status`; при `4xx`/`5xx` сохраняются `title` и фрагмент `html_preview` для диагностики WAF.

### 5. `vpn-gateway` (Сетевой шлюз)
* **Назначение:** Централизованная точка анонимизации, авторотации и маршрутизации исходящего трафика.
* **Задачи:**
  * Поддержание пула из `6` профилей AmneziaWG: `5` профилей с выходом через Cloudflare WARP (`01_awg_fr` — основной по умолчанию) и выделенный L3-профиль `06_awg_swe_no_WARP.conf` (`warp=off`) для достоверного сканирования портов и не-HTTP протоколов без ложных `SYN-ACK` от WARP.
  * Роль шлюза по умолчанию и DNS-сервера (`172.30.0.2`) для подсети `vpn-gate_vpn-internal` с жёстким `iptables` Kill-Switch (`FORWARD DROP`). Управление шлюзом (`:8085`) защищено Bearer-токеном `VPN_API_TOKEN` (fail-closed: compose без него не стартует), адрес `172.30.0.2` зафиксирован как `VPN_GATEWAY_IP` и сверяется на стороне сканера через `EXPECTED_VPN_GATEWAY`.

---

## Сетевая маршрутизация и изоляция

Для контейнеров, выполняющих внешние запросы (`scanner`, `browser`, `searxng`), переопределён маршрут по умолчанию и отключён Docker stub DNS (`127.0.0.11`):

0. **Создание сетей (`bootstrap-networks.sh`):** все сети контура объявлены `external: true` и создаются отдельным скриптом — `vpn-gate_vpn-internal` (`172.30.0.0/24`, `internal: true`), `vpn-gate_vpn-egress` (`172.31.0.0/24`), `hermes-scanner` (`172.18.0.0/16`, `internal: true`), `hermes_default` (`172.19.0.0/16`). Скрипт идемпотентен (`--check`, `--recreate`) и печатает `PLAN` / `APPLIED` / `VERIFY`. Порядок запуска стеков: сети → `vpn-gateway` → `scanner` → `searxng` → `browser`. Сети `vpn-gate_vpn-internal` и `hermes-scanner` обязаны оставаться `internal: true` — иначе контейнеры получают прямой egress в обход шлюза. Для internal-сети с роутер-контейнером скрипт дополнительно настраивает хостовую цепочку `DOCKER-USER` (правила `! -d 172.30.0.0/24 -i BR -j ACCEPT` и `established -o BR -j ACCEPT`): без них Docker режет bridged-кадры через `vpn-gateway` в обе стороны, и egress клиентов не работает вообще (проверено в живую на stage-5). Исключения касаются только пути через шлюз — прямой egress в обход `vpn-gateway` по-прежнему невозможен.

1. Контейнерам выделены статические адреса в сети `172.30.0.0/24` (`vpn-gateway`: `.2`, `scanner`: `.3`, `searxng`: `.4`, `browser`: `.10`), применены `cap_drop: ALL` с выдачей минимально необходимых привилегий (`NET_ADMIN` и др.) и `no-new-privileges:true`.
2. Стартовые скрипты (`start-scanner.sh`, `start-searxng.sh`, `entrypoint.sh`) до запуска основных сервисов определяют интерфейс подсети VPN, заменяют маршрут по умолчанию и фиксируют `/etc/resolv.conf` на `172.30.0.2`:
   ```bash
   VPN_GATEWAY="172.30.0.2"
   VPN_INTERFACE="$(ip route get "$VPN_GATEWAY" | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')"
   ip route replace default via "$VPN_GATEWAY" dev "$VPN_INTERFACE"
   ```
3. Итоговый исходящий трафик и DNS-запросы уходят исключительно через шлюз, а при падении всех туннелей блокируются правилами `FORWARD DROP`. В `scanner` дополнительно работает fail-closed проверка маршрута перед запуском инструментов.

---

## Основные рабочие сценарии

1. **Базовый аудит периметра (`domain-baseline` / `network-surface-recon`):**
   * Загрузка контракта `get_runbook(name="domain-baseline")`, проверка квот (`api_limits`), пассивный сбор DNS/SPF/DMARC и субдоменов (`subfinder` + `bulk_dns`), активное сканирование портов в окне `06_awg_swe_no_WARP.conf` (`naabu` → `service_fingerprint` → возврат на `01_awg_fr.conf`), веб/TLS-аудит (`httpx`, `testssl`, `nuclei_audit`) и фиксация базовых снапшотов (`asset_manage` + `asset_snapshot`).
2. **Непрерывный инкрементальный мониторинг (`delta-watch`):**
   * Периодический сбор лёгкого периметра (`subfinder`, `naabu`, `httpx`, `doh_dns`) → вычисление дельты (`asset_diff`) → точечная эскалация дорогих или активных проверок (`service_fingerprint`, `censys_view`, `nuclei_audit`) только при появлении новых активов или критических изменений.
3. **DFIR-триаж и расследование IoC (`ip-triage` / `recon-triage`):**
   * Параллельный скоринг пулов до 50 IP (`bulk_ip`), точечный разбор индикаторов (`enrich_ip`, `virustotal`, `abuse_ch`, `otx`, `rapiddns`), TLS/JARM-фингерпринтинг, маппинг MITRE ATT&CK, офлайн-анализ логов/PCAP и формирование отчётов или пакетов блокировки (`security-reporting`).
4. **Исследование веб-инфраструктуры и OSINT:**
   * Рендеринг SPA через `browser_fetch`, извлечение счётчиков аналитики (`html_artifacts`), авторизованный фаззинг путей (`ffuf`, `gobuster`), проверка метаданных и утечек (`exiftool`, `gitleaks`, `email_harvest` → `email_breach_check`) и метапоиск через `searxng`.