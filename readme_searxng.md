# `searxng` — Приватный метапоисковый движок для агента Hermes и OSINT-сканера

Локальный инстанс **SearXNG** (`Hermes SearXNG`), настроенный на выдачу структурированных поисковых результатов в форматах **JSON** и **HTML**. Весь исходящий поисковый трафик и DNS-резолвинг принудительно завернуты через `vpn-gateway` (`172.30.0.2`), а доступ к API открыт исключительно внутри изолированной сети сканера без публикации портов на внешний интерфейс хоста.

---

## 1. Сетевая архитектура и маршрутизация

Контейнер подключён к двум изолированным Docker-сетям и не имеет проброшенных портов наружу (`ports: []`):

* **Выход в интернет (`vpn-gate_vpn-internal`):** статический IP `172.30.0.4`.
* **Сервисная шина (`hermes-scanner`):** сетевые алиасы `searxng` и `searxng-api` (порт `8080`), по которым к движку обращается инструмент `web_search` контейнера `scanner` (имя `searxng` дополнительно прописывается в `/etc/hosts` в `start-scanner.sh`).
* **Обе сети `external: true`:** их создаёт `bootstrap-networks.sh` (`hermes-scanner` — `172.18.0.0/16`, `internal: true`). Это не формальность: если сеть соберётся не-internal, контейнеры получат маршрут `default via 172.18.0.1` и прямой egress в обход `vpn-gateway` (X-01).
* **Принудительная маршрутизация (`start-searxng.sh`):**
  1. Динамически определяет интерфейс до `172.30.0.2` и заменяет маршрут по умолчанию: `ip route replace default via 172.30.0.2 dev <iface>`.
  2. Перезаписывает `/etc/resolv.conf` напрямую на `nameserver 172.30.0.2` (`options ndots:0`), отключая Docker stub DNS (`127.0.0.11`).
  3. Полностью отключает IPv6 через `sysctls`.
  4. Передаёт управление штатному `/usr/local/searxng/entrypoint.sh`.

---

## 2. Поисковый профиль (`searxng/settings.yml`)

Конфигурация оптимизирована для стабильной машинной выдачи (`default_lang: "ru"`, форматы `html` и `json`).

### Rate-limiting и антибот (`server.limiter`)

* **`limiter: false` — осознанное решение (SX-04), а не забытая настройка.** Встроенный limiter SearXNG считает запросы по IP источника и отвечает `429` (HTML) вместо JSON, что ломает машинный клиент `web_search`. Сеть `hermes-scanner` делается `internal: true` (см. `bootstrap-networks.sh`), то есть доступ к `:8080` возможен только из контейнеров контура.
* **Реальное ограничение источника — `request_interval` по каждому движку** (`1.5 s` bing/yahoo, `2.0 s` seznam, `3.5 s` yandex) плюс суточные квоты сканера (`wrappers/quotas.py`) и kill-switch на `vpn-gateway`.
* **`server_image_cache`/bot detection (`server.botdetection`)** не включаются: запросы приходят из одной внутренней подсети, и эвристики по IP начали бы отбраковывать легитимный трафик сканера. Антибот-защита на уровне поисковых бэкендов обеспечивается ядром `google_cse` и отключением проблемных движков (см. ниже).

### Активные поисковые бэкенды (боевое ядро)

| Движок | Идентификатор | Задержка (`request_interval`) | Назначение |
| :--- | :--- | :--- | :--- |
| **Google CSE** | `google_cse` | стандартная | Основная англоязычная и глобальная выдача без капчи |
| **Bing** | `bing` | `1.5 s` | Веб-индекс Microsoft, техническая документация |
| **Yahoo** | `yahoo` | `1.5 s` | Дополнительный западный индекс |
| **Seznam** | `seznam` | `2.0 s` | Европейский индекс |
| **Yandex** | `yandex` (`general`) | `3.5 s` | Релевантная выдача по рунету и СНГ |

### Отключённые бэкенды

Чтобы исключить блокировки со стороны Cloudflare WARP exit-нод и пустые ответы при массовых запросах, отключены: `duckduckgo`, `duckduckgo_web`, `google` (прямой парсинг), `brave`, `qwant`, `startpage`, `wikipedia`, `wikidata`.

### Сетевые параметры исходящих запросов (`outgoing`)

* **User-Agent:** `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36`
* **Таймауты:** `request_timeout: 10.0`, `max_request_timeout: 15.0`
* **HTTP/2:** отключён (`enable_http2: false`) для максимальной совместимости поверх туннеля с `MTU=1280`.

### Интеграция с `scanner` MCP (`web_search`)

* Вызывается агентом через `web_search(query, max_results=10)` (`max_results <= 30`, валидация максимальной длины запроса, минимальный интервал между вызовами `2.5 s`).
* Входит в `NO_SLOT_TOOLS` (не блокируется работающими фоновыми сканерами `naabu`/`nmap`).

---

## 3. Ресурсы и безопасность контейнера

* **Лимит памяти:** `mem_limit: 512m`
* **Воркеры приложения:** `GRANIAN_WORKERS=4`, `GRANIAN_THREADS=4` (SX-02: образ запускает Granian, `UWSGI_WORKERS`/`UWSGI_THREADS` были мёртвыми переменными и ничего не настраивали).
* **Секрет подписи:** `SEARXNG_SECRET` обязателен и берётся только из `searxng/.env` (compose с `:?`); в `settings.yml` `secret_key` отсутствует намеренно (SX-01) — публичный плейсхолдер в репозитории подписывал сессии и CSRF известным значением.
* **Привилегии:** `cap_drop: [ALL]`, выданы только минимально необходимые `NET_ADMIN` (смена маршрута), `SETUID`, `SETGID`, `CHOWN` и флаг `no-new-privileges:true`.
* **Healthcheck:** `wget -q --spider http://127.0.0.1:8080/healthz` каждые `30s`.

---

## 4. Использование и проверка

### Запрос из контейнеров сети `hermes-scanner`

```bash
# JSON-поиск через внутренний алиас
curl -s "http://searxng:8080/search?q=openwrt+amneziawg&format=json" | jq '.results[:3] | .[] | {title, url, engine}'
```

### Диагностика маршрутизации и здоровья

```bash
# Проверка, что трафик SearXNG уходит строго через активный узел vpn-gateway
docker exec searxng wget -qO- [https://1.1.1.1/cdn-cgi/trace](https://1.1.1.1/cdn-cgi/trace) | grep -E 'ip=|loc='

# Проверка таблицы маршрутизации и DNS внутри контейнера
docker exec searxng sh -c 'ip route && cat /etc/resolv.conf'

# Перезапуск после изменения searxng/settings.yml
cd /home/hermes07/hermes-infra/searxng && docker compose restart searxng
```