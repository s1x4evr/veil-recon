# `vpn-gateway` — Мультитуннельный AmneziaWG + Cloudflare WARP шлюз с авторотацией и Kill-Switch

Изолированный сетевой шлюз на базе userspace-реализации **AmneziaWG (`amneziawg-go`)**, **dnsmasq** и управляющего REST/CLI-демона на **FastAPI (`vpn_daemon.py` / `vpnctl`)**. Обеспечивает весь исходящий трафик и DNS-запросы внутренних сервисов (`scanner`, `searxng`, `browser`) через пул из **6 зарубежных профилей** (5 WARP-узлов + 1 выделенный чистый L3-профиль `no_WARP` для активного сканирования портов), с жёсткой защитой от утечек и автоматическим переключением при деградации канала.

---

## 1. Архитектура и сетевая топология

Контейнер работает как L3-маршрутизатор между изолированной внутренней подсетью и внешним интерфейсом хоста:

* **Внешняя сеть (`vpn-gate_vpn-egress`):** интерфейс `eth0`, IP `172.31.0.2`. Используется исключительно для инкапсулированного UDP-трафика AmneziaWG до удалённых VPS.
* **Внутренняя сеть (`vpn-gate_vpn-internal`):** интерфейс `eth1`, IP `172.30.0.2`. Выступает шлюзом по умолчанию (`default gateway`) и DNS-сервером (`172.30.0.2:53`) для клиентских контейнеров:
  * `scanner` → `172.30.0.3`
  * `searxng` → `172.30.0.4`
  * `browser` → `172.30.0.10`
* **Туннельный интерфейс (`wg0`):** userspace-туннель `amneziawg-go` с `MTU=1280` и автоматическим `TCPMSS --clamp-mss-to-pmtu`.
* **IPv6:** в контейнере **включён** (`net.ipv6.conf.all.disable_ipv6=0` в блоке `sysctls:` `docker-compose.yml`) — профили AmneziaWG содержат `AllowedIPs = ::/0`, и `awg-quick` при подъёме туннеля падает на `ip -6 route add ::/0 dev wg0` с ошибкой «IPv6 is disabled on this device» (обнаружено в живую при stage-5 проверке). Защита от утечек строится не на отключении стека, а на маршрутизации: маршрут `::/0` существует только через `wg0`, а `entrypoint.sh` fail-fast проверяет, что sysctl действительно равен `0` (иначе туннель не поднимется), и что `net.ipv4.ip_forward` / `net.ipv4.conf.all.src_valid_mark` равны `1`. При падении туннеля маршрут `::/0` снимается вместе с `wg0` — IPv6-трафик наружу не уходит.

### Схема прохождения трафика

```text
[scanner / searxng / browser]
        │  (default gw: 172.30.0.2, DNS: 172.30.0.2:53)
        ▼
┌────────────────────────────────────────────────────────┐
│ vpn-gateway (172.30.0.2)                               │
│  ├─ dnsmasq (172.30.0.2:53) ──► 1.1.1.1 / 9.9.9.9      │
│  ├─ iptables FORWARD POLICY DROP + -o eth0 DROP        │
│  └─ wg0 (AmneziaWG, MTU 1280, MSS clamp)               │
└────────────────────────────────────────────────────────┘
        │  (UDP obfuscated tunnel via eth0 / 172.31.0.2)
        ▼
[VPS Node (FR / DE2 / SE / PL / DE)] ──► [WARP (01–05) | Bare L3 (06)] ──► Internet
```

---

## 2. Механизм Kill-Switch (No-Leak)

Защита от утечки реального IP-адреса хоста реализована в `scripts/entrypoint.sh` на уровне `iptables`:

1. Политика по умолчанию для цепочки `FORWARD` установлена в `DROP` (`iptables -P FORWARD DROP`) ещё до старта демона и поднятия `wg0`.
2. Транзит с внутренних интерфейсов (`eth1`) разрешён **только** в интерфейс `wg0` (`-A FORWARD -i eth1 -o wg0 -j ACCEPT`).
3. Добавлено явное блокирующее правило на выход в `eth0` (`iptables -A FORWARD -o eth0 -j DROP`).
4. Локальный `dnsmasq` слушает `127.0.0.1,172.30.0.2` и маршрутизирует DNS-запросы через `wg0`, полностью исключая обращение к Docker embedded DNS (`127.0.0.11`).

**Результат проверок:** при обрыве активного туннеля и даже при одновременном падении всех VPS-узлов (total outage) исходящий трафик клиентов блокируется (`ERR`), реальный IP сервера не появляется ни при каких условиях.

---

## 3. Пул профилей и ранжирование

Профили монтируются в `/etc/amnezia/profiles` в режиме `ro` из `./data/profiles` и отсортированы по приоритету:

| Приоритет | Файл профиля | Локация / CF PoP | Exit IP | WARP | Скорость (DL / UL) | Роль в кластере |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **1 (Default)** | `01_awg_fr.conf` | FR (`CDG`) | `104.28.211.192` | `on` | 67–185 / 35–114 Mbps | Основной штатный канал (OSINT, HTTP, браузер) |
| **2** | `02_awg_de2.conf` | DE (`FRA`) | `104.28.197.9` | `on` | 98–100 / 93–104 Mbps | Первый резерв (стабильный 100/100 + новый IP) |
| **3** | `03_awg_swe.conf` | SE (`ARN`) | `104.28.225.221` | `on` | 141–154 / 48–132 Mbps | Второй резерв (высокий DL, 3-й IP) |
| **4** | `04_awg_pl.conf` | PL (`WAW`) | `104.28.244.231` | `on` | 109–115 / 55–82 Mbps | Глубокий резерв (4-й IP) |
| **5** | `05_awg_de.conf` | DE (`FRA`) | `104.28.197.9` | `on` | 35–38 / 10–12 Mbps | Аварийный (shared IP с `de2`) |
| **6 (Active Window)** | `06_awg_swe_no_WARP.conf` | SE (`ARN`) | `193.148.59.163` | **`off`** | ~42.9 / ~26.6 Mbps | **Окно активного скана (bare L3):** `naabu`, `nmap`, `service_fingerprint`, `usql`, не-HTTP TCP |

### Зачем нужен профиль `06_awg_swe_no_WARP.conf`
Cloudflare WARP (`01`–`05`) работает как прозрачный L4 TCP-прокси и возвращает ранний `SYN-ACK` с edge-узла, из-за чего сканеры портов (`naabu`, `nmap`) выдают ложнооткрытые порты (например, 1–36 подряд), а не-HTTP протоколы (`SMTP 25`, `SMB 445`, прямые порты СУБД) блокируются. Перед активным сканированием портов агент переключается на `06_awg_swe_no_WARP.conf` (подтверждая `warp=off` через `gateway_check()` / `speedtest()`), а после завершения **обязательно возвращает** шлюз на `01_awg_fr.conf` (`warp=on`).

---

## 4. Авторотация (Failover) и тайминги

Демон `app/vpn_daemon.py` контролирует живость канала через сокет, жёстко привязанный к интерфейсу `wg0` (`SO_BINDTODEVICE`), опрашивая по очереди:

1. `https://1.1.1.1/cdn-cgi/trace` (извлекает `ip=`, `loc=`, `warp=`)
2. `https://ifconfig.me/ip`
3. `https://api.ipify.org`

### Параметры здоровья и переключения

* `VPN_CHECK_INTERVAL=5` — интервал опроса активного туннеля (секунд).
* `VPN_FAIL_THRESHOLD=2` — количество подряд идущих провалов для запуска ротации.
* `VPN_PROBE_TIMEOUT=2.5` — таймаут одного HTTP-запроса проверки (секунд).
* `VPN_DEFAULT_PROFILE=01_awg_fr.conf` — профиль, поднимаемый при старте/перезапуске контейнера.
* **Фактическое время failover (подтверждено тестами):** **~24–30 секунд** (среднее **~27 с**) от момента обрыва узла до переключения data-plane и status-plane на следующий живой профиль.

---

## 5. Переменные окружения (`docker-compose.yml`)

| Переменная | Значение по умолчанию | Описание |
| :--- | :--- | :--- |
| `VPN_API_PORT` | `8085` | Порт управления REST API внутри сети |
| `VPN_API_TOKEN` | обязателен (`${VPN_API_TOKEN:?...}`) | Bearer-токен для авторизации запросов к API. Один и тот же секрет нужен в `vpn-gateway/.env` и `scanner/.env`; без него compose не поднимает стек (VG-03), а `tools/vpn_ctl.py` всё равно отказал бы валидацией |
| `VPN_DNS_UPSTREAMS` | `1.1.1.1,9.9.9.9` | Upstream DNS-серверы для `dnsmasq` |
| `VPN_MTU` | `1280` | MTU интерфейса `wg0` |
| `VPN_CHECK_INTERVAL` | `5` | Пауза между циклами healthcheck (сек) |
| `VPN_FAIL_THRESHOLD` | `2` | Порог ошибок до запуска `rotate_to_next_profile()` |
| `VPN_PROBE_TIMEOUT` | `2.5` | Таймаут каждой probe-попытки (сек) |
| `VPN_PROBE_URLS` | `https://1.1.1.1/cdn-cgi/trace,https://ifconfig.me/ip,https://api.ipify.org` | Точки проверки живости туннеля и фиксировании exit IP (VG-09/VG-14) |
| `VPN_TLS_VERIFY` | `1` | Проверка TLS-цепочки при probe-запросах и вызовах API |
| `VPN_INTERNAL_SUBNET` | `172.30.0.0/24` | Явная роль внутренней сети (вместо вывода из «маршрута по умолчанию», VG-05) |
| `VPN_EGRESS_SUBNET` | `172.31.0.0/24` | Явная роль egress-сети к пиру AmneziaWG |
| `VPN_GATEWAY_IP` | `172.30.0.2` | Адрес шлюза во внутренней сети: его ожидает `EXPECTED_VPN_GATEWAY` в `scanner` и его же использует `VPN_GATEWAY_IP` на стороне сканера |
| `VPN_SERVICE_HOSTS` | `scanner=172.30.0.3,searxng=172.30.0.4,browser=172.30.0.10` | Статические A-записи контура в `dnsmasq` (X-04) |
| `VPN_DEFAULT_PROFILE` | `01_awg_fr.conf` | Стартовый профиль при инициализации контейнера |
| `VPN_PROFILES_DIR` | `/etc/amnezia/profiles` | Директория с `.conf` файлами AmneziaWG |
| `VPN_STATE_FILE` | `/var/lib/amnezia/state.json` | Файл персистентного состояния (в volume `vpn-gateway-state`) |

---

## 6. Управление (CLI, REST API и MCP)

### Из агента Hermes (`scanner` MCP)

Управление шлюзом выполняется через семейство MCP-инструментов `gateway_*` (внутренний модуль `tools/vpn_ctl.py`):
* Чтение/диагностика: `gateway_status()`, `gateway_profiles()`, `gateway_check()`.
* Мутации (требуют согласия оператора и одноразового SQLite-токена `CNF-...`): `gateway_switch(profile="...", confirm_token="CNF-...")`, `gateway_rotate(confirm_token="CNF-...")`.

### Утилита `vpnctl`

```bash
# Текущий статус, активный профиль, exit IP, локация, RTT и метрики handshake
docker exec vpn-gateway vpnctl status

# Список всех профилей и их последнее проверенное состояние
docker exec vpn-gateway vpnctl list

# Принудительное переключение на конкретный профиль
docker exec vpn-gateway vpnctl switch 06_awg_swe_no_WARP.conf

# Ручная ротация на следующий профиль по кругу
docker exec vpn-gateway vpnctl rotate

# Внеочередная проверка связности текущего туннеля
docker exec vpn-gateway vpnctl check
```

### REST API (`http://172.30.0.2:8085`)

* `GET /health` — Docker healthcheck (`200 OK` при активном здоровом туннеле, `503` при сбое).
* `GET /status` — полная телеметрия туннеля (`wg0` rx/tx, `handshake_age_sec`, `exit_ip`, `rtt_ms`).
* `GET /profiles` — реестр всех `.conf` профилей с кешированными результатами проверок.
* `POST /switch` — тело `{"profile": "01_awg_fr.conf"}`.
* `POST /rotate` — переход на следующий живой профиль.
* `POST /check` — мгновенный запуск `probe_tunnel()`.

---

## 7. Обслуживание и эксплуатация

```bash
# Пересборка и перезапуск после правки кода или docker-compose.yml
cd /home/hermes07/hermes-infra/vpn-gateway && docker compose up -d --build

# Просмотр логов переключений и healthcheck
docker logs -f vpn-gateway

# Добавление нового профиля:
# 1. Положить файл NN_name.conf (без директивы DNS= или она будет вырезана автоматически) в ./data/profiles/
# 2. Проверить через: docker exec vpn-gateway vpnctl switch NN_name.conf
```