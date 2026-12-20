# veil-recon

<p align="center">
  <img src="docs/banner.jpg" alt="veil-recon — Isolated AI Reconnaissance Platform" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.0.0-blue" alt="Version">
  <img src="https://github.com/s1x4evr/veil-recon/actions/workflows/security.yml/badge.svg" alt="Security & Lint">
  <img src="https://img.shields.io/badge/FastMCP-79%20tools-purple" alt="MCP Tools">
  <img src="https://img.shields.io/badge/pytest-589%20passed-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white" alt="Docker">
  <img src="https://img.shields.io/badge/license-MIT-lightgrey" alt="License">
</p>

Изолированная Docker-платформа для сетевой разведки (OSINT), расследования инцидентов (DFIR) и непрерывного мониторинга поверхности атаки (EASM) под управлением ИИ-агента через **Model Context Protocol (FastMCP)**.

Весь разведывательный трафик (`scanner`, `searxng`, `browser`) принудительно маршрутизируется через локальный **AmneziaWG / Cloudflare WARP** шлюз с жёстким `iptables` Kill-Switch, а ИИ-оркестратор (`hermes`) полностью лишён прямого выхода в интернет и работает только через allowlist-прокси.

---

## Кому и для чего пригодится `veil-recon`

* **Инженерам ИБ / Blue Team (EASM):** автоматический мониторинг внешнего периметра по расписанию (новые поддомены, открытые порты, смена TLS-сертификатов, ослабление SPF/DMARC) с уведомлениями в Telegram только по реальной дельте изменений.
* **Пентестерам и исследователям (Recon / OSINT):** быстрый сбор поверхности атаки, веб/TLS-аудит, рендеринг SPA со скриншотами и корреляция фактов в едином графе — без ручного склеивания вывода десятка CLI-утилит.
* **Аналитикам SOC / DFIR / CTI:** пассивный триаж подозрительных IP, доменов, URL и хэшей (VirusTotal, Censys, Shodan, AbuseIPDB, OTX, abuse.ch), кластеризация C2/фишинга, офлайн-разбор PCAP (`tshark`) и CSV-логов детекторов, маппинг на **MITRE ATT&CK** и генерация пакетов блокировки (Takedown).
* **Энтузиастам self-hosted AI-агентов:** готовый эталон «агента с жёсткими границами действий» — с zero-leak маршрутизацией, защитой от SSRF/prompt-injection и подтверждением опасных операций.

---

## Чем `veil-recon` отличается от обычных сканеров

* **Непрерывный EASM и честная дельта (`delta-watch`):** агент хранит нормализованные снапшоты в `assets.db` и при периодических прогонах сравнивает текущее состояние с базовой линией. Встроенный `degraded`-гейт гарантирует, что сетевой таймаут или сбой источника никогда не вызовут ложный алерт и не будут приняты за «чистый периметр».
* **Опора на отраслевые стандарты:** методология скиллов выровнена по **PTES**, **OWASP WSTG v4.2** и **NIST SP 800-115** (для разведки и периметра), а также **NIST SP 800-61r3**, **Diamond Model** и **MITRE ATT&CK** (для DFIR/CTI). Приоритизация уязвимостей опирается на **CVSS + FIRST EPSS + CISA KEV**.
* **Двумерная дисциплина доказательств:** каждая находка разделяется по 4 ортогональным уровням воздействия (`information-disclosure` ≠ `network-reachability` ≠ `credential-access` ≠ `host-compromise`) и маркируется одним из 8 статусов достоверности (`CONFIRMED`, `SUSPICIOUS`, `POTENTIAL`, `ASSUMED`, `HISTORICAL`, `UNVERIFIED`, `PARTIAL`, `NOT TESTABLE`).
* **Контракт «пусто ≠ чисто»:** мягкие таймауты (`soft_timeout`) сохраняют частичные результаты со статусом `partial` / `degraded: true`, а реальные ошибки инструментов никогда не маскируются под отсутствие портов или уязвимостей.
* **Умный egress (WARP + окно чистого L3):** пассивный OSINT и браузер идут через Cloudflare WARP, а перед активным сканированием портов (`naabu`, `nmap`) агент с подтверждением оператора (`CNF-...`) переключает шлюз на чистый L3-профиль (`warp=off`), исключая ложнооткрытые порты, и затем возвращает базовый профиль.

---

## Режимы работы, скиллы и оркестрация

Вместо одного «универсального промпта» оркестратор `hermes` работает по карте маршрутизации (`ORCHESTRATION-MAP.md`) и разделён на **три рабочих скилла** и **три поддерживающих**:

| Слой | Скилл | За что отвечает |
| :--- | :--- | :--- |
| **Рабочая триада** | **`network-surface-recon`** | EASM, пассивный/активный периметр, порты/сервисы, веб/TLS-аудит, пентест-проверки. |
| **Рабочая триада** | **`recon-triage`** | DFIR и CTI: триаж IoC, кластеризация C2/фишинга, карточки ВПО + MITRE ATT&CK, офлайн-разбор логов и PCAP. |
| **Рабочая триада** | **`security-reporting`** | Единый стандарт отчётов (аудит, инцидент, поузловая сводка, карточка ВПО, RU/EN Takedown-пакеты) с обязательным defanging (`[.]`, `hxxp`). |
| **Поддержка** | **`security-audit`** | Staged adversarial аудит собственного деплоя (SSRF, containment, failover шлюза). |
| **Поддержка** | **`mcp-server-interaction`** | Прямая JSON-RPC диагностика `scanner:8081` и проверка контрактов инструментов. |
| **Поддержка** | **`hermes-selfhost-ops`** | Эксплуатация, диагностика и безопасное обновление контейнера Hermes. |

### Ранбуки vs Workflow-пайплайны
* **6 текстовых YAML-ранбуков (`get_runbook`):** `domain-baseline`, `delta-watch`, `ip-triage`, `quick-triage`, `perimeter`, `deep-dfir` — пошаговые контракты, которые агент читает и исполняет адаптивно, реагируя на промежуточные находки.
* **3 исполняемых YAML-воркфлоу (`workflow_run`):** `domain_triage`, `cluster_recheck`, `deep_web_audit` — автоматические пайплайны на стороне `scanner` с параллельными шагами, условиями `when`, polling фоновых задач и авто-ингестом фактов в `fact_graph.db`.

### Примеры запросов агенту (Telegram / CLI)
* `audit target example.com` — полный EASM-аудит домена с сохранением базовой линии и отчётом.
* `investigate ioc 198.51.100.24` — пассивный DFIR-триаж индикатора, пивотинг по инфраструктуре и маппинг MITRE ATT&CK.
* `проведи быстрый triage домена example.org через domain_triage` — запуск исполняемого workflow-пайплайна с записью в граф фактов.
* `проверь свой деплой на SSRF и path-containment` — регрессионная проверка гейтов безопасности контура.

---

## Ключевые возможности

* **79 типизированных MCP-инструментов (`FastMCP`):** сетевая разведка (`dnsx`, `subfinder`, `naabu`, `nmap`, `httpx`), веб/TLS-аудит (`nuclei`, `testssl`, `ffuf`, `gobuster`, `katana`, `wafw00f`), headless-браузер со скриншотами (`browser_fetch`), Threat Intelligence (`VirusTotal`, `Censys`, `Shodan`, `AbuseIPDB`, `OTX`, `URLScan`, `abuse.ch`), офлайн-криминалистика (`gitleaks`, `exiftool`, `tshark`/`pcap_triage`, `exploit_search`) и приватный метапоиск (`SearXNG`).
* **Декларативный Workflow-движок и ранбуки:** 3 исполняемых YAML-пайплайна (`domain_triage`, `cluster_recheck`, `deep_web_audit`) с поддержкой параллельных шагов, условий `when` и polling асинхронных задач, плюс 6 текстовых YAML-ранбуков для агента.
* **EASM-память и граф фактов (SQLite WAL):**
  * `assets.db` — инвентарь активов, нормализованные снапшоты, автоматический расчёт дельты изменений (`asset_diff`), экспорт отчётов в Markdown/JSON и TTL-кэш внешних API.
  * `fact_graph.db` — граф сущностей и связей с авто-ингестом результатов `dnsx`, `naabu`, `httpx` и точным diff между прогонами (`graph_diff`).
* **Zero-Leak сетевая изоляция:** все сервисные сети `internal: true`, принудительный маршрут через `vpn-gateway` (`172.30.0.2`), DNS без Docker stub (`127.0.0.11`) и fail-closed проверка маршрута перед запуском каждого инструмента.
* **Эшелонированная безопасность:** сквозная SSRF-защита и IP-пиннинг (IPv4/IPv6), одноразовые токены подтверждения (`CNF-...`) для агрессивных профилей `nmap` и переключения VPN, редактирование секретов в аудит-логах (`mcp_audit.jsonl`) и 580+ регрессионных `pytest`-тестов.

---

## Архитектура

```text
[ Оператор / Telegram Bot / CLI ]
                │
                ▼
         ┌──────────────┐
         │    hermes    │  (ИИ-оркестратор)
         └──┬─────────┬─┘
            │         │ HTTPS_PROXY (CONNECT :443, allowlist)
            │         │ сеть: hermes-egress (internal, 172.22.0.0/16)
            │         ▼
            │  ┌─────────────────────┐        ┌──────────────┐
            │  │ hermes-egress-proxy │───────►│   ИНТЕРНЕТ   │
            │  │  (tinyproxy :3128)  │        └──────────────┘
            │  └─────────────────────┘  allowlist: api.telegram.org,
            │                           openrouter.ai, anymodel.org
            │ FastMCP :8081
            │ сеть: hermes-scanner (internal, 172.18.0.0/16)
            ▼
     ┌──────────────┐        ┌─────────────┐
     │   scanner    ├───────►│   searxng   │  (Приватный метапоиск :8080)
     │  (79 MCP)    │        └──────┬──────┘  сеть: scanner-searxng (internal)
     │  + SQLite    │               │
     └──────┬───────┘               │
            │                       │
            ▼                       │
     ┌──────────────┐               │
     │   browser    │               │
     │ (Chromium)   │               │
     └──────┬───────┘               │
            │                       │
            ▼                       ▼
  ═══════════════════════════════════════════════════════════
     Docker Network: vpn-gate_vpn-internal (172.30.0.0/24, internal)
                              │
                              ▼
                    ┌──────────────────┐
                    │   vpn-gateway    │  (172.30.0.2 / AmneziaWG + Kill-Switch)
                    └─────────┬────────┘
                              │ Зашифрованный туннель (WARP / no-WARP L3)
                              ▼
                         [ ИНТЕРНЕТ ]
```

### Зачем такая сетевая архитектура и жёсткий выход через VPN

* **Изоляция `hermes` от ОС хоста, Docker и соседних сервисов:** агент не имеет доступа к `docker.sock`, работает под непривилегированным пользователем и подключён только к двум `internal`-сетям (`hermes-scanner` и `hermes-egress`). Он физически не видит ни сеть самой VPS, ни напрямую `searxng`, `browser` или `vpn-gateway` — всё взаимодействие с разведкой идёт строго через типизированный MCP-интерфейс.
* **Минимизация ущерба от prompt-injection (Blast Radius Containment):** при анализе вредоносных страниц, HTML или баннеров LLM может получить скрытую инструкцию от атакующего. Даже при таком сценарии агент не сможет эксфильтровать данные на сторонний сервер (`tinyproxy` пропустит только LLM и Telegram), просканировать внутреннюю сеть хоста (SSRF-гейт + `internal`-сети) или запустить агрессивный `nmap` / переключить VPN без одноразового токена подтверждения `CNF-...` от оператора.
* **Разделение секретов между контейнерами:** у каждого сервиса доступ только к своим ключам — `hermes` не видит OSINT API-ключей (`scanner/.env`), `VPN_API_TOKEN` и приватных `.conf`-профилей AmneziaWG (`0600` у `vpn-gateway`). Компрометация одного контейнера не раскрывает доступы остальных.
* **Нулевая внешняя поверхность атаки на VPS (Zero Published Ports):** ни один контейнер стека не публикует порты на внешний интерфейс хоста — управление идёт через исходящее подключение Telegram-бота, поэтому `veil-recon` не добавляет ни одного нового открытого порта на вашей VPS.
* **Иностранный IP для основной VPS (желательно DE / NL / SE):** упрощает установку и обновление Docker-образов, пакетов, шаблонов `nuclei` и работу с API LLM-провайдеров и OSINT-сервисов без региональных блокировок и танцев с прокси.
* **Защита IP основной (дорогой/мощной) VPS:** активное сканирование, фаззинг и частые запросы быстро приводят к жалобам (abuse) и банам IP. Вся «грязная» сетевая активность уходит через сменные VPN-узлы, поэтому адрес основного сервера с данными и ИИ-агентом нигде не светится.
* **Безопасный заход на сомнительные сайты и IP через WARP:** при триаже фишинга, C2 и неизвестных хостов трафик уходит через Cloudflare WARP — цель видит только общий пул Cloudflare, а не ваш выделенный сервер.
* **Гибкая география под разные сценарии:** можно держать набор профилей разных стран и переключать их на лету — например, проверять правила гео-блокировки своего фаервола или аудировать российские ресурсы с российского VPN-узла.
* **Разделение контуров (Control Plane ≠ Recon Plane):** даже если при парсинге вредоносной страницы сработает уязвимость или prompt-injection, агент `hermes` физически не сможет обратиться к внешним целям напрямую — его egress ограничен жёстким allowlist-прокси.
* **Мгновенная ротация и отказоустойчивость без простоя:** если один выходной узел попал под rate-limit, WAF-бан или просто упал, `vpn-gateway` автоматически переключится на резервный профиль за ~25–30 секунд — без перенастройки хоста и перезапуска сканера.
* **Почему именно AmneziaWG, а не VLESS / Hysteria2 и т.д.:** прокси-протоколы (VLESS, Hysteria2, SOCKS5) работают на L4/L7 и терминируют соединения на прокси-узле, из-за чего низкоуровневые сканеры (`naabu`, `nmap`, сырой TCP/UDP/ICMP) либо не работают, либо дают ложнооткрытые порты. AmneziaWG даёт честный L3-туннель (`wg0`) с сырым трафиком без проксирования и костылей вроде `proxychains`/`tun2socks`, а поднять серверную часть на новой VPS и выгрузить готовый `.conf` можно за пару минут через одно клиентское мастер-приложение (AmneziaVPN).
* **Чистый L3 vs WARP под задачу:** пассивный OSINT и браузер работают через WARP, а для точного сканирования портов (`naabu`, `nmap`) шлюз временно переключается на чистый L3-профиль без WARP, исключая ложнооткрытые порты.

---

## Компоненты стека

| Сервис | Внутренний IP | Назначение |
| :--- | :--- | :--- |
| **`vpn-gateway`** | `172.30.0.2` | Мультитуннельный шлюз на базе `amneziawg-go`, `dnsmasq` и FastAPI-демона (`vpnctl` / REST `:8085`). Поддерживает авторотацию при деградации канала (~25–30 с), `iptables FORWARD DROP` Kill-Switch и переключение между WARP и чистым L3-профилем (без WARP) для точного сканирования портов. |
| **`scanner`** | `172.30.0.3` | Ядро разведки: FastMCP-сервер (`:8081`, биндится только на подсеть `hermes-scanner`), внутренний REST API (`127.0.0.1:8080`), очередь асинхронных воркеров, контроль квот API, `assets.db` и `fact_graph.db`. |
| **`searxng`** | `172.30.0.4` | Локальный метапоисковый движок (JSON/HTML, боевое ядро `Bing` + `Seznam`) для инструмента `web_search`. Изолирован в отдельной сети `scanner-searxng`. |
| **`browser`** | `172.30.0.10` | Изолированный Headless Chromium (`Browserless v2`) для рендеринга SPA, извлечения трекеров и снятия скриншотов в общий volume `osint-uploads`. Защищён от WebRTC/AsyncDNS-утечек и DNS-rebinding. |
| **`hermes`** | internal only | ИИ-оркестратор с набором профильных скиллов и интерфейсом Telegram-бота. Не имеет прямого выхода в сеть. |
| **`hermes-egress-proxy`** | `tinyproxy` | Прокси-фильтр (`FilterDefaultDeny`, `ConnectPort 443`), пропускающий от `hermes` трафик только к API LLM-провайдеров и Telegram. |

---

## Системные требования

| Параметр | Минимум (проверено) | Рекомендуемо |
| :--- | :--- | :--- |
| **CPU** | 2 vCPU (`x86_64`) | 4+ vCPU |
| **RAM** | 4 GB (+ 2 GB swap) | 8+ GB |
| **Диск** | 45 GB SSD/NVMe | 60+ GB SSD/NVMe |
| **ОС** | Ubuntu 24.04 / 26.04 LTS, Debian 12+ | Ubuntu 24.04 / 26.04 LTS |
| **Ядро / сеть** | Доступный `/dev/net/tun` (KVM / dedicated) | Доступный `/dev/net/tun` |

### Реальные замеры (чистая VPS: 2 vCPU Xeon, 4 GB RAM, 45 GB NVMe, Ubuntu 26.04)

* **Холодная сборка и старт (`./install.sh --up`):** ~19 минут.
* **Диск после сборки:** ~21 GB (образы ~12.4 GB + build cache ~10.3 GB с общими слоями). После обновлений рекомендуется `docker builder prune -f`.
* **RAM в простое (все 6 контейнеров):** ~1.5 GB.
* **RAM под e2e-нагрузкой (`domain_triage` + `browser_fetch` + `searxng`):** ~1.7 GB, swap ~45 MB, OOM не зафиксировано.

> Для VPS с 4 GB RAM рекомендуется добавить 2 GB swap как страховку от пиков при одновременном запуске `nuclei` и headless-браузера:
> ```bash
> sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile
> echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
> ```

---

## Быстрый старт

### 1. Клонирование и первичная инициализация

```bash
sudo apt-get update && sudo apt-get install -y git curl nano
git clone https://github.com/s1x4evr/veil-recon.git
cd veil-recon
chmod +x install.sh
./install.sh
```

Скрипт `install.sh` установит Docker Engine (если его нет), создаст изолированные Docker-сети и правила `DOCKER-USER` через `bootstrap-networks.sh`, развернёт `.env`-файлы из шаблонов и сгенерирует общий `VPN_API_TOKEN`.

### 2. Настройка профилей VPN и ключей

1. **Профили AmneziaWG:** положите один или несколько рабочих `.conf`-файлов в `vpn-gateway/data/profiles/`.
   * *Рекомендация:* для активного сканирования портов (`naabu`, `nmap`) добавьте отдельный профиль без Cloudflare WARP (`warp=off`), так как WARP работает как L4-прокси и даёт ложнооткрытые порты.
   * *Настройка селективного WARP на вашей VPN-VPS:* если вы используете собственный сервер с `AmneziaWG`, в репозитории есть готовый скрипт [`scripts/setup-warp-split.sh`](scripts/setup-warp-split.sh). Запустите его **на самой VPN-VPS** (не на сервере с `veil-recon`) — он автоматически поднимет `wgcf`/WARP и завернёт в него трафик только указанных клиентских IP, оставив остальные клиенты на прямом выходе.

     После первого запуска на VPN-VPS создаётся файл `/etc/warp-routing.conf`. Укажите в нём внутренний IP основной VPS `veil-recon` из вашего `.conf` (например, `Address = 10.9.8.2/32`):

     ```bash
     sudo nano /etc/warp-routing.conf
     # HERMES_TUNNEL_IPS="10.9.8.2"
     ```

     После сохранения запустите `setup-warp-split.sh` повторно.

2. **Ключи ИИ-агента и Telegram:** заполните `hermes/data/.env` (`OPENROUTER_API_KEY` или ключ другого провайдера, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_OWNER_ID`).
   * *Как создать бота в Telegram:* откройте `@BotFather` → отправьте `/newbot` → задайте имя и username (должен заканчиваться на `bot`) → скопируйте выданный токен в `TELEGRAM_BOT_TOKEN`.
   * *Как узнать свой ID:* отправьте `/start` боту `@userinfobot` (или `@raw_data_bot`) и запишите числовой `Id` в `TELEGRAM_OWNER_ID` — бот будет отвечать только вам.
3. **OSINT API-ключи (опционально, но крайне желательно):** добавьте хотя бы бесплатные ключи в `scanner/.env` (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `CENSYS_API_TOKEN`, `OTX_API_KEY`, `URLSCAN_API_KEY`, `ABUSE_CH_API_KEY`). Без них стек запустится, но значительная часть инструментов пассивной сетевой разведки и Threat Intelligence будет недоступна.
4. **Опционально — другие LLM-провайдеры:** `hermes-egress-proxy` по умолчанию пропускает только `api.telegram.org`, `openrouter.ai` и `anymodel.org`. Если вы используете другой API (OpenAI, Anthropic, Google, DeepSeek и др.), раскомментируйте или добавьте его домен в `hermes/egress-proxy/allowlist` и перезапустите прокси:
```bash
   docker compose -f hermes/docker-compose.yml restart hermes-egress-proxy
```

### 3. Сборка и запуск стека

```bash
./install.sh --up
```

Скрипт соберёт образы, поднимет контейнеры в правильном порядке (`vpn-gateway` → `scanner` → `searxng` → `browser` → `hermes`), дождётся статуса `healthy` у каждого сервиса и проверит выходной IP шлюза.


### 4. Первое подключение и выбор модели в Telegram

Откройте созданного бота в Telegram и отправьте:
1. `/start` — убедитесь, что бот отвечает и видит `scanner`.
2. `/model` — выберите провайдера (например, `OpenRouter`) и нужную модель из списка. После этого можно запускать задачи (см. примеры запросов выше).

---

## Модель безопасности

* **Fail-closed VPN:** перед запуском инструментов `scanner` сверяет `/proc/net/route` с ожидаемым шлюзом `172.30.0.2`. При падении туннелей трафик блокируется `iptables FORWARD DROP` — утечка реального IP хоста исключена.
* **SSRF и DNS-rebinding:** сквозная валидация целей (`wrappers/validation.py`) блокирует loopback, RFC 1918, link-local и спецблоки IANA; веб- и сетевые инструменты закрепляют соединение за провалидированным публичным IP (IP-пиннинг).
* **Подтверждение опасных операций:** агрессивные профили `nmap` и переключение профилей VPN (`gateway_switch`, `gateway_rotate`) защищены одноразовыми SQLite-токенами `CNF-...` (TTL 300 с).
* **Файловые границы и аудит:** `exiftool` и `gitleaks` ограничены строгим allowlist-списком каталогов (без симлинков и `/tmp`). Все вызовы MCP пишутся в `mcp_audit.jsonl` с автоматическим редактированием токенов, паролей и API-ключей.
* **Минимальные привилегии:** контейнеры запускаются с `cap_drop: [ALL]`, `no-new-privileges:true` и сбросом прав на непривилегированных пользователей (`scanner`, `blessuser`, `hermes`).

---

## Эксплуатация и диагностика

```bash
# Статус VPN-шлюза, активный профиль и выходной IP
docker exec vpn-gateway vpnctl status

# Список доступных профилей AmneziaWG
docker exec vpn-gateway vpnctl list

# Ручное переключение или ротация профиля
docker exec vpn-gateway vpnctl switch <profile_name>.conf
docker exec vpn-gateway vpnctl rotate

# Проверка здоровья внутреннего API сканера
docker exec scanner curl -s http://127.0.0.1:8080/health

# Полный прогон регрессионных тестов безопасности (580+ тестов)
docker exec scanner /opt/venv/bin/python3 -m pytest /opt/scanner/tests/ -v

# Очистка build cache после пересборок
docker builder prune -f
```

---

## Подробное устройство контейнеров и оркестрация

### Схема оркестрации и жизненного цикла задачи

```text
[ Оператор (Telegram / CLI) ]
       │  Запрос (например: "проведи разведку домена")
       ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ hermes (ИИ-оркестратор)                                                 │
│  ├─ Выбор сценария по карте скиллов (ORCHESTRATION-MAP.md)              │
│  ├─ Чтение текстового ранбука (get_runbook) ИЛИ запуск YAML-воркфлоу    │
│  └─ Контроль уровня воздействия (L1–L4) и запрос CNF-... при эскалации  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ FastMCP (streamable-http :8081)
                                │ сеть: hermes-scanner (internal)
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ scanner (Ядро разведки: FastMCP :8081 → REST API 127.0.0.1:8080)        │
│                                                                         │
│  [1. Validation & Security Gates]                                       │
│   • SSRF / RFC1918 / link-local block + IP-пиннинг (IPv4/IPv6)          │
│   • Path-containment allowlist (exiftool / gitleaks)                    │
│   • Одноразовые токены подтверждения CNF-... (nmap / gateway_switch)    │
│   • Fail-closed проверка маршрута (/proc/net/route == 172.30.0.2)       │
│                                                                         │
│  [2. Execution & Concurrency]                                           │
│   • Глобальный слот execution.lock (MAX_CONCURRENT_PROCESSES=1)         │
│   • 28 NO_SLOT_TOOLS (поллеры *_status, asset_*, graph_*, workflow_*,   │
│     enrich_*, bulk_*, web_search, exploit_search, api_limits, gateway)  │
│   • Мягкие таймауты (soft_timeout → SIGTERM → grace → SIGKILL)          │
│   • Workflow Engine (configs/workflows/*.yaml: parallel, when, each)    │
│                                                                         │
│  [3. Persistence & Audit (SQLite WAL + JSONL)]                          │
│   • assets.db      — реестр активов, снапшоты, дельта events, api_cache │
│   • fact_graph.db  — сущности, связи, авто-ингест dnsx/naabu/httpx      │
│   • confirm.db     — одноразовые токены CNF-...                         │
│   • quotas.json    — квоты внешних API с refund при сбоях и UTC-сбросом │
│   • mcp_audit.jsonl — append-only аудит всех вызовов с редакцией ключей │
└───────┬──────────────────────────┬──────────────────────────┬───────────┘
        │ :8080 (scanner-searxng)  │ :3000 (vpn-internal)     │ :8085 (VPN_API_TOKEN)
        ▼                          ▼                          ▼
┌───────────────┐          ┌───────────────┐          ┌───────────────────┐
│    searxng    │          │    browser    │          │    vpn-gateway    │
│ Bing + Seznam │          │ Browserless   │          │ amneziawg-go      │
│ JSON / HTML   │          │ Chromium +    │          │ dnsmasq (:53)     │
└───────┬───────┘          │ screenshots   │          │ iptables DROP     │
        │                  └───────┬───────┘          └─────────┬─────────┘
        └──────────────────────────┴────────────────────────────┘
                         Весь egress и DNS строго через wg0
```

---

### Детальное описание контейнеров

#### 1. `scanner` — ядро разведки, EASM и MCP-сервер (`172.30.0.3`)
Контейнер на базе Ubuntu 24.04 + Python 3.12 (`/opt/venv`), запускается через `setpriv` под непривилегированным пользователем `scanner` (с сохранением только `NET_RAW` для `naabu`). Внутренний REST API (`ScannerAPI/2.0`) слушает строго `127.0.0.1:8080`, а FastMCP (`:8081`) автоматически биндится только на интерфейс подсети `hermes-scanner`.

**Основные группы инструментов (79 `@mcp.tool()`):**
* **DNS и сбор поверхности:** `dns`, `bulk_dns` (до 100 доменов), `dnsx`, `doh_dns` (Cloudflare DoH с разбором DMARC/TXT), `subfinder` (+ `findomain`), `crtsh`, `rapiddns`, `hackertarget_reverse`.
* **Порты и сервисы:** `naabu`, `nmap` (агрессивные профили закрыты `CNF-...`), `service_fingerprint`, `network`, `speedtest`.
* **Веб, TLS и фаззинг:** `httpx`, `curl`, `katana`, `wafw00f`, `jarm`, `favicon_hash`, `html_artifacts`, `testssl` (системный OpenSSL 3.x), `nuclei_audit` (информационный профиль `tech,ssl,headers,dns,misconfig`), `ffuf`, `gobuster`, `browser_fetch` (SPA + PNG-скриншоты в `osint-uploads`).
* **Threat Intelligence и обогащение:** `bulk_ip` (до 50 IP), `enrich_ip`, `enrich_domain`, `enrich_cve` / `cve_enrich` (EPSS/CVSS), `virustotal`, `abuseipdb_check`, `abuse_ch` (ThreatFox, URLhaus, MalwareBazaar), `shodan_ip`, `shodan_cve`, `censys_view`, `censys_search`, `otx`, `urlscan`, `bgpview`, `robtex_ip`, `whois`, `rdap`.
* **OSINT и офлайн-криминалистика:** `web_search` (через `searxng`), `wayback_osint`, `email_harvest`, `theharvester`, `email_breach_check` (XposedOrNot), `exiftool`, `gitleaks` (с `--redact`), `pcap_triage` (`tshark`), `exploit_search` (офлайн-индекс Exploit-DB), `usql`.
* **EASM, граф фактов, ранбуки и оркестрация:** `asset_manage` (`upsert`/`get`/`list`/`set_ownership`/`set_lifecycle`/`ack`/`maintain`/`export`/`health`), `asset_snapshot`, `asset_diff`, `graph_upsert`, `graph_query`, `graph_diff`, `get_runbook` (6 YAML-ранбуков), `workflow_list` / `workflow_run` / `workflow_status` (3 исполняемых YAML-пайплайна), `gateway_*` (5 инструментов управления шлюзом), `api_limits`.

#### 2. `vpn-gateway` — мультитуннельный шлюз и Kill-Switch (`172.30.0.2`)
Работает как L3-маршрутизатор между `vpn-gate_vpn-internal` (`172.30.0.0/24`) и `vpn-gate_vpn-egress` (`172.31.0.0/24`):
* **Туннель:** userspace `amneziawg-go` (`wg0`, `MTU=1280`, `TCPMSS --clamp-mss-to-pmtu`).
* **Kill-Switch:** `iptables -P FORWARD DROP`, транзит разрешён строго `eth1 → wg0`, прямой выход в `eth0` заблокирован. При падении всех узлов трафик клиентов полностью останавливается без утечки IP хоста.
* **DNS:** локальный `dnsmasq` на `172.30.0.2:53` с upstream `1.1.1.1, 9.9.9.9` поверх `wg0` и статическими записями сервисов.
* **Авторотация:** FastAPI-демон (`vpn_daemon.py`, REST `:8085` с обязательным `VPN_API_TOKEN`) проверяет туннель каждые 5 с через `SO_BINDTODEVICE`; при 2 провалах подряд переключается на следующий живой профиль (~25–30 с).
* **Окно без WARP:** профили с Cloudflare WARP подходят для OSINT/HTTP, но искажают сканирование портов (ложные `SYN-ACK`). Для `naabu`/`nmap` агент через `CNF-...` временно переключает шлюз на чистый L3-профиль (`warp=off`), а после скана возвращает обратно.

#### 3. `browser` — изолированный Headless Chromium (`172.30.0.10`)
Базируется на `ghcr.io/browserless/chromium:latest` (`mem_limit: 1280m`, `shm_size: 512mb`, `CONCURRENT=2`).
* При старте переопределяет `default` маршрут и `/etc/resolv.conf` на `172.30.0.2`, затем сбрасывает права на `blessuser`.
* Аргументы безопасности передаются в каждый запрос из `scanner/tools/browser.py`: `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--disable-features=AsyncDns`, IP-пиннинг `--host-resolver-rules=MAP <host> <ip>`, `stealth` и `blockAds`.
* В режиме `screenshot=True` сохраняет PNG в общий volume `osint-uploads` (retention 7 дней / 500 МБ) и возвращает метаданные (`sha256`, `viewport`, `final_url`).

#### 4. `searxng` — приватный метапоисковик (`172.30.0.4`)
Локальный инстанс SearXNG (`mem_limit: 512m`, Granian `4×4`), выдающий JSON/HTML для MCP-инструмента `web_search`.
* Изолирован в отдельной `internal: true` сети `scanner-searxng` — `hermes` не имеет к нему прямого доступа.
* Боевое ядро: `bing` (`1.5 s`) и `seznam` (`3.0 s`); нестабильные или блокируемые через WARP бэкенды отключены.

#### 5. `hermes` и `hermes-egress-proxy` — ИИ-оркестратор с нулевым прямым egress
* **`hermes`** подключён только к внутренним сетям `hermes-scanner` и `hermes-egress`. Прямого выхода в интернет и внешнего DNS у агента нет.
* **`hermes-egress-proxy`** (`tinyproxy :3128`, `ConnectPort 443`, `FilterDefaultDeny`) пропускает исходящие запросы агента строго по allowlist-доменам (`api.telegram.org`, `openrouter.ai`, `anymodel.org`).

---

## Отказ от ответственности

`veil-recon` предназначен исключительно для авторизованного аудита безопасности, мониторинга собственной инфраструктуры (EASM), расследования инцидентов (DFIR) и образовательных целей. Пользователь несёт полную ответственность за соблюдение применимого законодательства и получение явного разрешения перед проведением активного сканирования любых внешних ресурсов.