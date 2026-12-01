# `browser` — Изолированный Headless Chromium (Browserless) с маршрутизацией через VPN

Контейнер на базе `ghcr.io/browserless/chromium:latest`, предназначенный для рендеринга SPA-страниц, извлечения DOM и трекеров (включая ожидание гидратации через `wait_selector`), снятия скриншотов и веб-автоматизации через CDP / Puppeteer / Playwright. Весь браузерный трафик, DNS-запросы и WebRTC-соединения изолированы от реального хоста и проходят исключительно через `vpn-gateway` (`172.30.0.2`).

---

## 1. Сетевая архитектура и защита от утечек

Контейнер находится только в изолированной сети `vpn-gate_vpn-internal` (статический IP `172.30.0.10`, порт `3000` доступен только внутри Docker-сети без публикации на хост):

* **Перехват маршрута по умолчанию (`entrypoint.sh`):**
  1. На этапе запуска под `root` скрипт вычисляет интерфейс до `172.30.0.2` и перенаправляет весь исходящий трафик через VPN-шлюз:
     `ip route replace default via 172.30.0.2 dev <iface>`.
  2. Жёстко прописывает `/etc/resolv.conf` на `nameserver 172.30.0.2` (`options ndots:0`), исключая резолвинг через Docker DNS (`127.0.0.11`).
  3. Сбрасывает привилегии (`su -s /bin/bash blessuser`) и запускает приложение через `/usr/bin/dumb-init -- node build/index.js`.
* **Защита от WebRTC и DNS-утечек на уровне Chromium:** Browserless v2 игнорирует `DEFAULT_LAUNCH_ARGS` (`Environment variable of DEFAULT_LAUNCH_ARGS is deprecated and ignored`), поэтому аргументы Chromium передаются в payload каждого запроса из `scanner/tools/browser.py` (`?launch={...}`):
  * `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` — запрещает WebRTC отправлять UDP-пакеты в обход прокси/системного маршрута и раскрывать локальные адреса (более строгая политика, чем `default_public_interface_only`, которая оставляла UDP-утечку наружу).
  * `--disable-features=AsyncDns` — отключает встроенный асинхронный DNS-клиент Chromium, заставляя браузер использовать системный резолвер (`/etc/resolv.conf` → `172.30.0.2`).
  * `--host-resolver-rules=MAP <host> <ip>` — IP-пиннинг провалидированного адреса цели (защита от DNS-rebinding). Заголовок `Host` через `setExtraHTTPHeaders` запрещён самим Chromium, поэтому для http-целей хост подставляется через резолвер-правило.
  * В том же `launch` передаются `stealth: true` и `blockAds: true` (`?blockAds=true`) — единственные рабочие способы включить эти режимы в v2.

---

## 2. Параметры окружения и производительность (`docker-compose.yml`)

| Параметр | Значение | Назначение |
| :--- | :--- | :--- |
| `CONCURRENT` | `2` | Максимум одновременных браузерных сессий (в v2 имя `MAX_CONCURRENT_SESSIONS` не читается) |
| `QUEUED` | `5` | Очередь ожидания при пиковой нагрузке |
| `TIMEOUT` | `30000` | Таймаут сессии (30 секунд) |
| `REJECT_UNAUTHORIZED` | `false` | Осознанно: аудит TLS-цепочек цели делает сканер (`httpx`/`nmap`), браузер обязан доставить и самоподписанный ответ |
| `ENABLE_DEBUGGER` | `false` | Отключение публичного UI-отладчика |
| `shm_size` | `512mb` | Увеличенный `/dev/shm` для предотвращения падений вкладок Chromium |
| `mem_limit` | `1280m` | Жёсткий лимит оперативной памяти контейнера |

> **BR-01/BR-02:** `DEFAULT_LAUNCH_ARGS`, `DEFAULT_STEALTH`, `DEFAULT_BLOCK_ADS` из compose удалены — образ Browserless v2 их игнорирует. Реальные аргументы Chromium и режимы `stealth`/`blockAds` передаются в payload запроса (`?launch={...}`), иначе они молча не применялись.

---

## 3. Безопасность, политика применения и Docker Healthcheck

* **Привилегии:** `cap_drop: [ALL]`, оставлены только `NET_ADMIN` (настройка `ip route` в `entrypoint.sh`), `SETUID` и `SETGID` (сброс прав на `blessuser`). `security_opt: no-new-privileges:true` включён (BR-05); `USER root` в Dockerfile сохранён осознанно — root + `NET_ADMIN` нужны для `ip route replace`, а привилегии сбрасываются (`setpriv`/`blessuser`, uid `999`) перед запуском `node`.
* **Контракт ответа `browser_fetch` (Batch 3B/4):** Browserless всегда отвечает `200` сам, поэтому реальный код цели берётся из заголовка `X-Response-Code` → поле `http_status`. При `4xx`/`5xx` результат получает `status: error` (антибот-страница — `blocked`), и в нём сохраняются `http_status`, `title` и фрагмент `html_preview` (`<=4000` символов, флаг `html_preview_truncated`) — без этого диагностика WAF/Cloudflare-блокировок терялась.
* **Интеграция со `scanner` (`browser_fetch`):** Контейнер `scanner` обращается к сервису по внутреннему имени `http://browser:3000` (прописывается в `/etc/hosts` в `start-scanner.sh`), предварительно валидируя целевой URL против SSRF и внутренних адресов (`tools/browser.py`). Поддерживается опциональный параметр `wait_selector` для ожидания рендеринга элементов SPA.
* **Политика антибот-страниц:** Контейнер используется для анализа DOM, извлечения счётчиков аналитики (`ym`, `GA4`, `GTM`) и фиксации типа защиты (`Cloudflare Turnstile`, `DDoS-Guard`, `Qrator`), но **не** для автоматического обхода CAPTCHA (при жёсткой защите применяется пивотинг Origin IP или эскалация оператору).
* **Healthcheck:** `curl -fsS http://127.0.0.1:3000/json/version` каждые `30s` (таймаут `5s`, `3` попытки).

---

## 4. Подключение и проверка

### Подключение из клиентов (`scanner` / `hermes`)

* **HTTP / REST API:** `http://172.30.0.10:3000` (из `scanner` также `http://browser:3000`)
* **WebSocket (CDP / Playwright / Puppeteer):** `ws://172.30.0.10:3000`

### Команды диагностики

```bash
# Проверка статуса Browserless и версии Chromium
docker exec browser curl -s [http://127.0.0.1:3000/json/version](http://127.0.0.1:3000/json/version)

# Проверка, что внешний IP браузера совпадает с активным профилем vpn-gateway
docker exec browser curl -s [https://1.1.1.1/cdn-cgi/trace](https://1.1.1.1/cdn-cgi/trace) | grep -E 'ip=|loc='

# Проверка маршрута и resolv.conf
docker exec browser sh -c 'ip route && cat /etc/resolv.conf'

# Пересборка и перезапуск контейнера
cd /home/hermes07/hermes-infra/browser && docker compose up -d --build
```