# CODE_REVIEW_INFRA — аудит `vpn-gateway`, `searxng`, `browser`, `hermes` и межконтейнерного взаимодействия

**Дата:** 2026-11-30
**Режим:** строго read-only (код не изменялся; изменён только этот отчёт)
**Репозиторий:** `/home/ubuntu/scanner/work` (git `10f4ff2`)

## 0. Методика

| Шаг | Что делалось |
| --- | --- |
| Статика | Полное чтение `Dockerfile`, `docker-compose.yml`, entrypoint/start-скриптов, `settings.yml`, `config.yaml`, `vpn_daemon.py` |
| Линтеры | `shellcheck`, `hadolint`, `yamllint` (выводы в §7) |
| Runtime-probe | Запуск одноразовых контейнеров на **реальных** образах и **реальных** сетях контура (`docker run`/`docker compose -p cr3aprod`), опрос API Browserless (`/config`, `/content`), запуск SearXNG в изолированной сети, чтение `docker network inspect` |
| Кросс-проверка | Заявления из `readme_*.md` и `docs_kb/**` против фактического поведения |

Пометка доказательности: **[V]** — подтверждено экспериментом в этом сеансе; **[I]** — вывод из кода/документации.

Ключевые пробы, на которые ссылается отчёт:

```text
# sysctl изнутри контейнера (продовый набор capabilities)
sysctl: setting key "net.ipv4.ip_forward", ignoring: Read-only file system
sysctl: setting key "net.ipv4.conf.all.src_valid_mark", ignoring: Read-only file system
sysctl: setting key "net.ipv6.conf.all.disable_ipv6", ignoring: Read-only file system
# итог: ip_forward=1 (наследие Docker), src_valid_mark=0, disable_ipv6=0

# те же ключи через --sysctl (compose sysctls:)
net.ipv4.ip_forward=1            => 1
net.ipv4.conf.all.src_valid_mark=1 => 1
net.ipv6.conf.all.disable_ipv6=1 => 1
net.netfilter.nf_conntrack_max=65536 => Error response from daemon: ... permission denied

# роли интерфейсов шлюза в продовом порядке сетей
eth0 172.31.0.99/24 (egress) | eth1 172.30.0.99/24 (internal) | EGRESS_IFACE=eth0

# контейнер в hermes-scanner + vpn-gate_vpn-internal
default via 172.18.0.1 dev eth0        # прямой интернет в обход шлюза
172.30.0.2                             # сторонний контейнер занял адрес шлюза

# Browserless v2 (запущенный образ browser-browser:latest)
"Environment variable of DEFAULT_LAUNCH_ARGS is deprecated and ignored"
"Environment variable of DEFAULT_STEALTH is deprecated and ignored"
"Environment variable of DEFAULT_BLOCK_ADS is deprecated and ignored"
/config -> {"concurrent":2,"queued":5,"timeout":30000}   # MAX_* всё ещё читаются

# SearXNG (запущенный образ searxng/searxng:latest)
[INFO] Starting granian (main PID: 1)   # uwsgi в образе нет
wget -q -O- http://127.0.0.1:8080/healthz -> OK

# hermes compose
env file /home/ubuntu/scanner/work/hermes/data/.env not found: stat ...: no such file or directory
```

## 1. Сводка

| Severity | Количество |
| --- | --- |
| CRITICAL | 3 |
| HIGH | 6 |
| MEDIUM | 24 |
| LOW | 24 |
| **Итого** | **57** |

По сервисам: `vpn-gateway` 14 · `searxng` 8 · `browser` 10 · `hermes` 11 · топология/межконтейнерное 9 · документация 5.

Топ-5 по риску: `X-01` (обход VPN на уровне сети), `SX-01` (публичный `secret_key`), `HM-01` (контур Hermes не стартует), `VG-02` (DNS-утечка при падении туннеля), `X-02` (перехват адреса шлюза).

---

## 2. vpn-gateway

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| VG-01 | HIGH | vpn-gateway | `vpn-gateway/scripts/entrypoint.sh:11-14` | Все 4 `sysctl -w` гарантированно падают: в непривилегированном контейнере `/proc/sys` смонтирован read-only **[V]**, а ошибка глушится через `>/dev/null 2>&1 \|\| true`. Итог: `src_valid_mark=0`, `disable_ipv6=0` **[V]**, хотя `readme_vpn_gateway.md:17` заявляет принудительное отключение IPv6. | Перенести в `docker-compose.yml` блок `sysctls:` (`net.ipv4.ip_forward=1`, `net.ipv4.conf.all.src_valid_mark=1`, `net.ipv6.conf.all.disable_ipv6=1`, `net.ipv6.conf.default.disable_ipv6=1`) — все четыре применяются из compose **[V]**; в entrypoint оставить fail-fast проверку значений, а не запись. |
| VG-02 | HIGH | vpn-gateway | `vpn-gateway/scripts/entrypoint.sh:67-84` | dnsmasq отправляет апстримы `1.1.1.1,9.9.9.9` через текущий маршрут по умолчанию. До подъёма `wg0` и после удаления `wg0` (`bring_down_interface()` в `vpn_daemon.py`) маршрут по умолчанию — `eth0` (`vpn-egress`) **[V]**, т.е. DNS-запросы всех клиентов уходят открытым текстом с реальным IP хоста. Kill-switch (`FORWARD DROP`) закрывает только транзит, но не трафик самого контейнера. | Добавить `iptables -A OUTPUT -o "$EGRESS_IFACE" -p udp --dport 53 -j DROP` (и `--dport 443` для DoH-апстримов) либо `ip rule`+fwmark с привязкой апстримов к `wg0`; поднимать dnsmasq только после появления туннеля. |
| VG-03 | HIGH | vpn-gateway | `vpn-gateway/app/vpn_daemon.py:79`, `vpn-gateway/docker-compose.yml:22` | `verify_auth` делает `return` при пустом `API_TOKEN` → API полностью неаутентифицирован. `VPN_API_TOKEN=${VPN_API_TOKEN:-}` даёт пустую строку, `.env` в репозитории отсутствует **[V]** (`docker compose config` для scanner даёт `VPN_API_TOKEN: ""` **[V]**). Обе сети шлюза доступны с хоста (`internal=false` **[V]**), т.е. `/switch`, `/rotate` открыты любому, кто попал в `172.30/24`, `172.31/24` или на хост. | Fail-closed: при пустом `VPN_API_TOKEN` демону не стартовать (или требовать `${VPN_API_TOKEN:?}` в compose); то же значение пробросить в `scanner/docker-compose.yml:31`. |
| VG-04 | MEDIUM | vpn-gateway | `vpn-gateway/app/vpn_daemon.py:84` | Сравнение токена через `token != API_TOKEN` — не constant-time; теоретический timing-оракл для сетевого секрета. | `hmac.compare_digest(token, API_TOKEN)`. |
| VG-05 | MEDIUM | vpn-gateway | `vpn-gateway/scripts/entrypoint.sh:17-33` | Роли «egress/internal» выводятся из «интерфейс маршрута по умолчанию». В продовом compose это работает (**[V]**: `eth0`=egress, `eth1`=internal), но при подключении тех же сетей через `docker run --network … --network …` роли и маршрут инвертируются (**[V]**: `eth0`=internal, default через `eth1`). Имя сети, порядок в compose и число сетей решают, куда пойдут `FORWARD`-правила и на какой адрес сядет dnsmasq. | Определять роли явно: `VPN_INTERNAL_SUBNET=172.30.0.0/24` / `VPN_EGRESS_SUBNET=172.31.0.0/24` или по статическому IP (`172.30.0.2`); при несовпадении — `exit 1`. |
| VG-06 | MEDIUM | vpn-gateway | `vpn-gateway/scripts/entrypoint.sh:67-76` | В конфиг dnsmasq не добавлены `stop-dns-rebind`, `bogus-priv`, `local-service`. Целевой домен с записью на `172.30.0.x`/`172.18.x` заставит `browser` и `searxng` подключиться к внутренней сети (DNS-rebinding). В `scanner` это режется на уровне приложения (`wrappers/validation.py`), у браузера и SearXNG такой защиты нет. | Добавить `stop-dns-rebind`, `bogus-priv`, `interface=`-ограничение; при необходимости `address=/172.30.0.2/`-блокировки. |
| VG-07 | MEDIUM | vpn-gateway | `vpn-gateway/docker-compose.yml:16-17`, `scripts/entrypoint.sh:68-69` | `no-new-privileges:false` — единственный сервис контура с явно отключённым NNP; dnsmasq работает с `user=root`/`group=root`, хотя `SETUID`/`SETGID` в `cap_add` уже есть. | Включить `no-new-privileges:true` (эскалация entrypoint'у не требуется) и задать `user=dnsmasq`/`group=dnsmasq`. |
| VG-08 | MEDIUM | vpn-gateway | `vpn-gateway/docker-compose.yml:1-42` | Нет `mem_limit`/`cpus`/`pids_limit`, тогда как `searxng` (512m) и `browser` (1280m) лимитированы. Деградация шлюза останавливает весь контур. | `mem_limit: 256m`, `cpus: 1`, `pids_limit: 128`. |
| VG-09 | LOW | vpn-gateway | `vpn-gateway/app/vpn_daemon.py:170` | `httpx.AsyncClient(..., verify=False)` для probe-запроса: проверка exit-IP не детектирует TLS-перехват; `VPN_PROBE_TIMEOUT`/`VPN_PROBE_URL` не заданы в compose (в коде дефолт `2.5` **[I]**). | `verify=True` с опцией явного отключения через env; добавить переменные в compose. |
| VG-10 | LOW | vpn-gateway | `vpn-gateway/app/vpn_daemon.py:357` | `/health` без аутентификации отдаёт активный профиль и публичный exit-IP любому в двух сетях (полезно для рекогносцировки самого контура). | Минимизировать payload `/health` (только `status`), детали — в `/status` под токеном. |
| VG-11 | LOW | vpn-gateway | `vpn-gateway/Dockerfile:11,16` | `git clone --depth 1` без пина commit/tag и без проверки контрольной суммы — невоспроизводимая сборка криптокомпонента (AmneziaWG) и канал подмены кода в цепочке поставок. | Пинать тег/SHA (`--branch v2.x --rev`), фиксировать digest, собирать в CI с attestation. |
| VG-12 | LOW | vpn-gateway | `vpn-gateway/Dockerfile:22,28-41` | `ubuntu:24.04` без digest; `apt-get install` без пинания версий (hadolint `DL3008`), `nftables`/`tcpdump` в runtime не используются. | Пинать версии пакетов, убрать неиспользуемые пакеты, фиксировать digest базового образа. |
| VG-13 | LOW | vpn-gateway | `vpn-gateway/docker-compose.yml:50` | Нет завершающего перевода строки (yamllint `new-line-at-end-of-file`, error). | Добавить `\n`. |
| VG-14 | LOW | vpn-gateway | `vpn-gateway/app/vpn_daemon.py:22`, `docker-compose.yml:25` | Расхождение дефолтов: `CHECK_INTERVAL` 15 в коде против 5 в compose; `VPN_PROBE_TIMEOUT`, `VPN_MTU` частично дублируются без единого источника. | Один источник истины: compose + явный вывод эффективных значений на старте демона. |

---

## 3. searxng

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| SX-01 | CRITICAL | searxng | `searxng/searxng/settings.yml:8` | `secret_key: secret_key` — публичный плейсхолдер, закоммичен в репозиторий; `SEARXNG_SECRET` в compose не задан **[V]**. Ключ подписывает сессии/CSRF, публично известен из репозитория. | Сгенерировать случайный значение и задавать через `SEARXNG_SECRET` (env/secret-file), значение в `settings.yml` убрать; ротация после ротации репозитория. |
| SX-02 | MEDIUM | searxng | `searxng/docker-compose.yml:19-20` | `UWSGI_WORKERS=4`, `UWSGI_THREADS=4` — мёртвые переменные: образ запускает **Granian** **[V]** (`[INFO] Starting granian`), uwsgi в образе отсутствует. Реальное число воркеров — дефолт Granian, а не 4. | Заменить на `GRANIAN_WORKERS`/`GRANIAN_THREADS` (имена подтвердить в образе) либо удалить блок. |
| SX-03 | MEDIUM | searxng | `searxng/searxng/settings.yml:9-11`, `searxng/docker-compose.yml:18` | `base_url` продублирован в `settings.yml` и `SEARXNG_BASE_URL`; два источника истины расходятся при смене порта/имени → битые ссылки и `/healthz`. `bind_address: 0.0.0.0` при `internal=false` у обеих сетей **[V]** делает инстанс доступным с хоста. | Оставить только env-переменную; `bind_address` сузить или закрыть доступ правилами на шлюзе. |
| SX-04 | MEDIUM | searxng | `searxng/searxng/settings.yml:12` | `limiter: false` + сеть `hermes-scanner` (`172.18.0.0/16`, `internal=false` **[V]**) → любой контейнер этой сети получает анонимный search-прокси без rate-limit от имени контура (публичный IP шлюза). | Включить `limiter: true` (или ограничить источник на шлюзе/`FORWARD`-правилами), либо вынести SearXNG в изолированную сеть. |
| SX-05 | LOW | searxng | `searxng/searxng/settings.yml:32-34` | Движок `google cse` включён (`disabled: false`) без `tokens` → гарантированно падающий движок, шум в `sources_status` и лишние задержки. Из 13 движков 8 отключены. | Либо задать `tokens` через env, либо `disabled: true`. |
| SX-06 | LOW | searxng | `searxng/docker-compose.yml:3` | `docker.io/searxng/searxng:latest` — плавающий тег; смена WSGI-сервера (uwsgi → granian) уже ломала предположения конфигов **[V]**. | Пинать тег релиза + digest, обновление — через тест в изолированной сети. |
| SX-07 | LOW | searxng | `searxng/start-searxng.sh:13` | Маршрут через шлюз подменяется только на старте контейнера; при пересоздании шлюза/смене IP контейнер продолжает «чёрную дыру» без алерта. | Проверять доступность `172.30.0.2` в healthcheck-сайте или периодическим re-assert маршрута. |
| SX-08 | LOW | searxng | `searxng/docker-compose.yml:61` | Нет завершающего перевода строки (yamllint error). | Добавить `\n`. |

---

## 4. browser

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| BR-01 | HIGH | browser | `browser/docker-compose.yml:26` | `DEFAULT_LAUNCH_ARGS` **игнорируется** запущенным образом Browserless v2: лог контейнера — `Environment variable of DEFAULT_LAUNCH_ARGS is deprecated and ignored` **[V]**. Значит `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` и `--disable-features=AsyncDns` не применяются, хотя `readme_browser.md:16-17` объявляет это защитой от WebRTC/DNS-утечек. | Передавать launch-арги в payload запроса (`/content`, `/screenshot`: `args`/`launch` по v2-схеме) либо в `--headless`-конфиг образа; после правки — проверить через `chrome://version`-дамп или `/json/version`. |
| BR-02 | MEDIUM | browser | `browser/docker-compose.yml:24-25` | `DEFAULT_BLOCK_ADS=true`, `DEFAULT_STEALTH=true` тоже deprecated-and-ignored **[V]** → ad-block и stealth-патчи фактически выключены; `readme_browser.md:29` утверждает обратное. | Использовать per-request `blockAds`/`stealth` из v2-схемы (в query они не принимаются **[V]**) и обновить `scanner/tools/browser.py` + каталог инструментов. |
| BR-03 | MEDIUM | browser | `browser/docker-compose.yml:19-21` | `MAX_CONCURRENT_SESSIONS`/`MAX_QUEUE_LENGTH`/`CONNECTION_TIMEOUT` ещё работают (**[V]**: `/config` → `concurrent:2, queued:5, timeout:30000`), но образ сам подсказывает `CONCURRENT`/`QUEUED`/`TIMEOUT` → сломаются на следующем мажоре. | Переименовать в `CONCURRENT`/`QUEUED`/`TIMEOUT`, зафиксировать версию образа. |
| BR-04 | MEDIUM | browser | `browser/docker-compose.yml:22` | `REJECT_UNAUTHORIZED=false` — браузер не проверяет TLS-сертификаты цели; в отчётах это выглядит как «живой HTTPS-сервис», хотя цепочка может быть невалидной. | `true` по умолчанию; исключения — только per-request с явной пометкой в отчёте. |
| BR-05 | MEDIUM | browser | `browser/docker-compose.yml:10-15`, `browser/Dockerfile:3` | Нет `security_opt: no-new-privileges:true` (в `scanner`/`searxng` есть) и последний `USER root` в Dockerfile (hadolint `DL3002`) — привилегии сбрасываются только в entrypoint через `su`. | Добавить NNP; выполнять `USER blessuser` в образе, а привилегированную часть вынести в init-скрипт с `CAP_NET_ADMIN`. |
| BR-06 | MEDIUM | browser | `browser/docker-compose.yml:16-17,21` | `shm_size: 512mb` + `mem_limit: 1280m` при 2 конкурентных сессиях и очереди 5; `--disable-dev-shm-usage` задать нечем (см. BR-01) → риск OOM/`SIGBUS` под нагрузкой. | Поднять `shm_size` до 1g или добавить tmpfs `/dev/shm`; пересчитать `mem_limit` от числа сессий. |
| BR-07 | LOW | browser | `browser/Dockerfile:1,4` | `ghcr.io/browserless/chromium:latest` — плавающий тег (hadolint `DL3007`); `apt-get install -y iproute2` без `--no-install-recommends` и без пинания версии (`DL3015`, `DL3008`). | Пинать тег+digest образа browserless, `--no-install-recommends`, пин версии. |
| BR-08 | LOW | browser | `browser/entrypoint.sh:9-17` | Маршрут и `/etc/resolv.conf` настраиваются однократно; `exit 1` происходит только если маршрут до `172.30.0.2` не найден, но не если шлюз живёт, а туннель упал. | Добавить проверку отклика шлюза (`/health`) и периодический re-assert. |
| BR-09 | LOW | browser | `browser/entrypoint.sh:34` | `su -s /bin/bash blessuser -c "export PATH='$PATH'; …"` — PATH подставляется в одинарных кавычках внутри двойных; путь с пробелом сломает команду; нет разделителя `--`. | Запуск через `chpst`/`setpriv` с `execve`-массивом аргументов. |
| BR-10 | LOW | browser | `browser/docker-compose.yml:40` | Нет завершающего перевода строки (yamllint error). | Добавить `\n`. |

---

## 5. hermes

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| HM-01 | CRITICAL | hermes | `hermes/docker-compose.yml:12,18` | Раскладка регистра: в репозитории каталог `Data/` **[V]**, а compose ссылается на `./data`. `docker compose config` падает сразу: `env file …/hermes/data/.env not found` **[V]**. Даже без `env_file` bind-mount создал бы пустой `data/`, и `HERMES_HOME=/opt/data` (из образа **[V]**) остался бы без `config.yaml`, `SOUL.md` и `skills/` → агент стартует с дефолтами. | Переименовать `Data/` → `data/` (или исправить обе ссылки в compose); добавить CI-проверку `docker compose config` для всех проектов. |
| HM-02 | HIGH | hermes | `hermes/docker-compose.yml:11-12`, `hermes/Data/config.yaml:5,24` | Ни одного `.env`/`.env.example` в репозитории **[V]**, при этом `env_file: ./data/.env` обязателен, а конфиг требует `OPENROUTER_API_KEY` и `ANYMODEL_API_KEY`. Сервис невоспроизводим на свежем хосте. | Завести `hermes/data/.env.example` с именами ключей (без значений) + раздел в README; `.gitignore` уже покрывает `.env` **[V]**. |
| HM-03 | MEDIUM | hermes | `hermes/Data/config.yaml:331-335` | `home_channel.chat_id: 'chat_id'`, `user_id: 'user_id'`, `name: name` — литеральные плейсхолдеры вместо значений; Telegram-платформа включена (`enabled: true`). | Заполнить реальными ID либо убрать блок; добавить валидацию конфига перед стартом. |
| HM-04 | MEDIUM | hermes | `hermes/Data/config.yaml:37` | Персона инструктирует агента, что `exiftool`/`gitleaks` принимают пути «внутри `/opt/data` или `/tmp` сканера», тогда как allowlist'ы сканера `/tmp` запрещают (инвариант №3 проекта) → предсказуемые отказы инструментов и ложные «инструмент сломан». | Убрать `/tmp` из формулировки; перечислить разрешённые корни (`/opt/data/uploads`, `/opt/data/scanner`). |
| HM-05 | MEDIUM | hermes | `hermes/docker-compose.yml:18`, `scanner/docker-compose.yml:57` | «Общий каталог обмена `./data`» (config.yaml:37) фактически не общий: монтируются разные хост-каталоги — `hermes/data` и `scanner/data` **[V]**. Файл, положенный Hermes, невидим `exiftool`/`gitleaks` внутри сканера. | Общее именованное volume-соединение (`osint-shared`) для обоих контейнеров или симлинк на один хост-путь; обновить текст персоны. |
| HM-06 | MEDIUM | hermes | `hermes/Data/config.yaml:54,292-301,37` | `terminal.backend: local` при отсутствующем `tirith` **[V]** → pre-exec security scanning не активен, хотя комментарий в конфиге заявляет «enabled by default». Персона также отправляет агента в `tshark`/`tcpdump`, которых в образе нет **[V]**. | Либо доставить `tirith`/`tshark`/`tcpdump` в образ, либо убрать ссылки из конфига и персоны; явно задокументировать `tirith_enabled: false`. |
| HM-07 | MEDIUM | hermes | `hermes/docker-compose.yml:25-28` | `gw_priority: 100` на `hermes_default` — обычной NAT-сети (`internal=false` **[V]**) → у оркестратора есть прямой интернет в обход VPN, а `curl` в образе присутствует **[V]**. Инвариант «весь внешний трафик через шлюз» к агенту не применяется. | Либо задокументировать исключение (только LLM-API), либо оставить агенту лишь `hermes-scanner` + белый список прокси на шлюзе. |
| HM-08 | MEDIUM | hermes | `hermes/docker-compose.yml:1-28` | Нет `cap_drop: [ALL]`, лимитов CPU/RAM/pids, `healthcheck`, `read_only`/`tmpfs` — самый слабый hardening-профиль в контуре при образе 4.66 GB и полном доступе к терминалу. | Добавить `cap_drop`, `mem_limit`/`cpus`, `healthcheck` (`hermes gateway status`), `tmpfs /tmp`. |
| HM-09 | LOW | hermes | `hermes/Data/config.yaml:20-23` | `fallback_providers` ведёт на `https://anymodel.org/v1` (стороннее зеркало) с `key_env: ANYMODEL_API_KEY` — промпты OSINT-расследований уходят третьему сервису при fallback. | Убрать или явно классифицировать как доверенный канал; включить `data_collection: deny` и там же. |
| HM-10 | LOW | hermes | `hermes/docker-compose.yml:3`, `hermes/Data/config.yaml:269` | Плавающий `nousresearch/hermes-agent:latest` при захардкоженном `_config_version: 54` — схема конфига и CLI могут уехать под пином конфига. | Пинать тег (`:2026.9.24`/digest), сверять `_config_version` при обновлении. |
| HM-11 | LOW | hermes | `hermes/Data/config.yaml:261-262` | `command_allowlist: [execute_code]` без соседней секции `approvals`/`security` — семантика (разрешено/запрещено) нигде не задокументирована, при `terminal.backend: local` это потенциально «шиок» вместо «защелки». | Задокументировать и явно задать `security.approvals`/политику подтверждений. |

---

## 6. Межконтейнерное взаимодействие и топология

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| X-01 | CRITICAL | topology | `vpn-gateway/docker-compose.yml:44-50`, `hermes/docker-compose.yml:30-37` | Ни одна из четырёх сетей не `internal: true` (**[V]**: `docker network inspect` → `Internal=false` для `vpn-gate_vpn-internal`, `vpn-gate_vpn-egress`, `hermes-scanner`, `hermes_default`). Контейнер, подключённый к `hermes-scanner`, получает `default via 172.18.0.1` **[V]** → прямой интернет в обход `vpn-gateway`. Инвариант «весь egress через VPN» держится только на `ip route replace` в start-скриптах и на прикладном guard'е сканера. | Сделать `vpn-gate_vpn-internal` и `hermes-scanner` со `internal: true`; egress — только через `vpn-gateway`. Проверка: `docker network inspect -f '{{.Internal}}'`. |
| X-02 | HIGH | topology | `vpn-gateway/docker-compose.yml:36-37` | Адрес шлюза `172.30.0.2` ничем не зарезервирован: тестовый контейнер без статического IP получил именно `172.30.0.2` **[V]**, когда шлюз не запущен. Все клиенты (`dns: [172.30.0.2]`, `default via 172.30.0.2`) уходят на чужой контейнер → полный перехват DNS и трафика. | Не запускать клиентов без шлюза (`depends_on` + healthcheck-гейт), зарезервировать IP (отдельная сеть только для шлюза / `com.docker.network.*`-политика), мониторинг ARP на `172.30.0.2`. |
| X-03 | MEDIUM | browser ↔ scanner | `scanner/tools/browser.py` (контракт), `browser/docker-compose.yml:18-26` | Контракт Browserless v2 сломан: `waitForSelector` строкой в v2 даёт HTTP 400 **[V]**; `blockAds`/`stealth` как query-параметры не принимаются **[V]**. Инструмент сканера работает по v1-схеме против v2-образа. | Перевести `tools/browser.py` на v2-payload (`waitForSelector` объектом, `blockAds`/`stealth` в теле) и синхронизировать `data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md` + `ORCHESTRATION-MAP.md` (инвариант №1). |
| X-04 | MEDIUM | topology | `vpn-gateway/scripts/entrypoint.sh:67-82`, `scanner/start-scanner.sh:67-68` | dnsmasq шлюза не знает имён сервисов: внутри контейнеров `searxng`/`browser` резолвятся только Docker DNS и записями `/etc/hosts`, которые пишет `start-scanner.sh`. Любой инструмент, резолвящий через `172.30.0.2`, имя сервиса не получит **[V]**. | Добавить в dnsmasq `addn-hosts=/etc/amnezia/service-hosts` (или `address=`) со статическими именами контура. |
| X-05 | MEDIUM | vpn-gateway ↔ hermes | `vpn-gateway/data/profiles/` (содержимое), `hermes/Data/skills/.../scan-profile-selection.md:3,53-55` | Скиллы и персона императивно требуют окно `06_awg_swe_no_WARP.conf`, но на диске единственный профиль — `01_awg_fr.conf` **[V]**, да и тот с плейсхолдерами (`PrivateKey = PrivateKey`) → `gateway_switch` вернёт ошибку, а туннель не поднимется. Профили корректно скрыты `.gitignore:7` **[V]**, но рабочего набора нет. | Поставить недостающие профили (или убрать их из регламента), добавить предстартовую проверку `gateway_profiles`/`/profiles` в скиллы. |
| X-06 | MEDIUM | topology | `vpn-gateway/docker-compose.yml:44-50`, `searxng/docker-compose.yml:54-61`, `browser/docker-compose.yml:37-40`, `hermes/docker-compose.yml:30-37` | Все четыре проекта ссылаются на `external: true`-сети, но в репозитории нет ни одной команды/скрипта, который их создаёт (для `vpn-gateway` и `hermes` нет и `start-*.sh` **[V]**). На свежем хосте — `network not found`. | Добавить `bootstrap-networks.sh` (с подсетями и `internal: true`) либо объявить сети не-external в проекте-шлюзе. |
| X-07 | LOW | vpn-gateway | `vpn-gateway/docker-compose.yml` (отсутствие блока) | `net.netfilter.nf_conntrack_max` нельзя задать из контейнера (**[V]**: `permission denied`), а при активном NAT-шлюзе лимит ядра хоста становится узким местом. В репозитории нет ни хостового скрипта, ни документации. | Настроить `sysctl` на хосте (`/etc/sysctl.d/`) и задокументировать в `readme_vpn_gateway.md`. |
| X-08 | LOW | scanner ↔ vpn-gateway | `scanner/docker-compose.yml:31` | `VPN_API_TOKEN: "${VPN_API_TOKEN:-}"` разворачивается в пустую строку **[V]** → клиент шлёт пустой Bearer, сервер (VG-03) авторизацию не требует. Двойная «мягкость» с обеих сторон. | Требовать токен в обоих compose (`:?`), в сканере — отказ при пустом значении. |
| X-09 | LOW | topology | `browser/docker-compose.yml:33-35`, `searxng/docker-compose.yml:44-50`, `scanner/docker-compose.yml:59-65` | Нет `depends_on`/healthcheck-гейта на шлюз: клиенты стартуют раньше `vpn-gateway`, их entrypoint'ы это терпят, но деградация незаметна (маршрут есть, туннеля нет). | Сетевой health-чек шлюза (`/health`) как условие старта клиентов + алерт. |

---

## 7. Документация против фактов

| ID | Severity | Service | File:Line | Problem | Fix |
| --- | --- | --- | --- | --- | --- |
| DOC-01 | MEDIUM | docs_kb | `docs_kb/vpn-gateway/runtime.md:78-81` | Утверждение «`net.ipv4.ip_forward` и `net.ipv4.conf.all.src_valid_mark` — не-namespaced, их нельзя задать через compose `sysctls:`» **опровергнуто**: `docker run --sysctl net.ipv4.ip_forward=1` и `…src_valid_mark=1` применяются, значение читается как `1` **[V]**. Из-за этого ремедиация VG-01 была бы выбрана неверно. | Исправить запись в KB: все три ключа namespaced и задаются из compose; не-namespaced — только `net.netfilter.*` **[V]**. |
| DOC-02 | LOW | searxng | `readme_searxng.md:55` | Документируются `UWSGI_WORKERS=4`/`UWSGI_THREADS=4` как настройки воркеров (фактически Granian, **[V]**). | Переписать раздел под Granian. |
| DOC-03 | LOW | vpn-gateway | `readme_vpn_gateway.md:17` | «IPv6 принудительно отключён на уровне ядра контейнера» — не выполняется (VG-01, **[V]**: `disable_ipv6=0`). | Снять утверждение до появления `sysctls:` в compose. |
| DOC-04 | LOW | browser | `readme_browser.md:16-17,29` | Заявленные «защита WebRTC на уровне Chromium», `DEFAULT_STEALTH`, `DEFAULT_BLOCK_ADS` не применяются (BR-01/BR-02, **[V]**). | Переписать под v2-контракт (per-request параметры). |
| DOC-05 | LOW | docs/AGENTS | `AGENTS.md` (раздел «Architecture & Stack») | Упомянуты `start-*.sh` как общий паттерн; для `vpn-gateway` и `hermes` таких скриптов нет **[V]** — запуск только через compose. | Актуализировать список. |

---

## 8. Что проверено и подтверждено как корректное

| Область | Результат |
| --- | --- |
| `shellcheck` | Чисто: `vpn-gateway/scripts/entrypoint.sh`, `searxng/start-searxng.sh`, `browser/entrypoint.sh`. Единственное замечание — `scanner/start-scanner.sh:101` `SC2016` (info, намеренные одинарные кавычки). |
| Kill-switch до подъёма туннеля | `iptables -A FORWARD -i eth0 -o wg0 -j ACCEPT` принимается при несуществующем `wg0` (**[V]**, rc=0) → правила корректно ставятся до `awg-quick up`; `FORWARD DROP` + `-o $EGRESS DROP` закрывают транзит при падении туннеля. |
| MSS-clamping | `mangle/FORWARD --clamp-mss-to-pmtu` присутствует и не конфликтует с `MTU=1280` **[I]**. |
| Разграничение профилей | `./data/profiles:/etc/amnezia/profiles:ro` (read-only) + `validate_and_prepare_conf()` в `vpn_daemon.py` режет path-traversal **[I]**; секреты профилей в git не попадают (`.gitignore:7` **[V]**). |
| SearXNG healthcheck | `wget --spider http://127.0.0.1:8080/healthz` → `OK`, rc=0 **[V]**; busybox `wget` в образе есть. |
| Browser healthcheck | `curl` в образе присутствует **[V]**, `/json/version` отвечает. |
| Pydantic/FastAPI в `vpn-gateway` | Образ: Python 3.12.3, FastAPI 0.101.0, **pydantic 1.10.14**, httpx 0.26.0 **[V]**. `BaseModel`-модели `vpn_daemon.py` и `lifespan`-хуки совместимы; признаков поломки на v1 нет. |
| Бинарники шлюза | `awg`, `awg-quick`, `amneziawg-go`, `dnsmasq`, `iptables`, `ip`, `sysctl` — все на месте **[V]** (предположение KB об отсутствии `procps` не подтвердилось). |
| Hermes-образ | `HERMES_HOME=/opt/data`, `HERMES_WRITE_SAFE_ROOT=/opt/data` **[V]** → путь монтирования `/opt/data` выбран верно (проблема только в регистре хост-каталога, HM-01). |
| `data_collection: deny`, `ENABLE_DEBUGGER=false` | Корректные защитные значения **[V]**. |

## 9. Линтеры — полный вывод

```text
$ yamllint (line-length/document-start/trailing-spaces/indentation/comments отключены)
vpn-gateway/docker-compose.yml   50:30  error  no new line character at the end of file
searxng/docker-compose.yml       61:25  error  no new line character at the end of file
browser/docker-compose.yml       40:32  error  no new line character at the end of file
scanner/docker-compose.yml       76:25  error  no new line character at the end of file
hermes/docker-compose.yml        (чисто)

$ hadolint vpn-gateway/Dockerfile
   4 DL3008 warning  Pin versions in apt get install
  11 DL3003 warning  Use WORKDIR to switch directory
  16 DL3003 warning  Use WORKDIR to switch directory
  28 DL3008 warning  Pin versions in apt get install
  56 DL3025 warning  Use JSON notation for CMD/ENTRYPOINT

$ hadolint browser/Dockerfile
   1 DL3007 warning  Using latest is prone to errors
   3 DL3002 warning  Last USER should not be root
   3 DL3066 info    Non-numeric user-id may not be resolvable by host
   4 DL3015 info    Avoid additional packages (--no-install-recommends)
   4 DL3008 warning  Pin versions in apt get install

$ shellcheck
  vpn-gateway/scripts/entrypoint.sh  (чисто)
  searxng/start-searxng.sh           (чисто)
  browser/entrypoint.sh              (чисто)
  scanner/start-scanner.sh:101       SC2016 (info)
```

## 10. Команды воспроизведения ключевых проб

```bash
# VG-01: sysctl изнутри контейнера недоступен
docker run --rm --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW \
  --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID ubuntu:24.04 \
  sh -c 'sysctl -w net.ipv6.conf.all.disable_ipv6=1; sysctl -n net.ipv6.conf.all.disable_ipv6'

# VG-01/DOC-01: те же ключи через compose sysctls работают
docker run --rm --sysctl net.ipv4.conf.all.src_valid_mark=1 --entrypoint sh ubuntu:24.04 -c 'sysctl -n net.ipv4.conf.all.src_valid_mark'

# X-01: сети не изолированы + маршрут по умолчанию мимо шлюза
docker network inspect -f '{{.Name}} {{.Internal}}' vpn-gate_vpn-internal vpn-gate_vpn-egress hermes-scanner hermes_default
docker run --rm --network hermes-scanner --network vpn-gate_vpn-internal --entrypoint sh scanner-scanner:latest -c 'ip route'

# BR-01/BR-02/BR-03: deprecated-переменные Browserless v2
docker run -d --name bl -e MAX_CONCURRENT_SESSIONS=2 -e DEFAULT_LAUNCH_ARGS='["--x"]' browser-browser:latest
docker logs bl | grep -i deprecated
docker exec bl curl -s http://127.0.0.1:3000/config

# SX-02: WSGI-сервер образа
docker run -d --name sx searxng/searxng:latest && docker logs sx | head -5

# HM-01: compose Hermes не валиден
docker compose -f hermes/docker-compose.yml config
```
