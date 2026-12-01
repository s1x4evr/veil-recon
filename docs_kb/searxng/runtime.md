# searxng — фактический состав образа (runtime probe)

**Источник:** `docker pull searxng/searxng:latest` + `docker run --rm --entrypoint /bin/sh …` + живой HTTP-тест.
**Образ:** `searxng/searxng:latest`, image ID `sha256:7d1e975e820c560e7779ed6b6e60d813027211b43114f2cc2b41ce4b065f5f23`,
создан `2026-11-30T07:01:08Z`.

## 1. Runtime

| Пункт | Факт |
| --- | --- |
| Python | **3.14.8** (`python3 --version`) |
| Venv | `/usr/local/searxng/.venv` |
| Пакетный менеджер в venv | **pip отсутствует** (`python -m pip list` не работает) — версии снимать через `importlib.metadata` |
| ASGI-сервер | **`granian` 2.8.9** (`exec /usr/local/searxng/.venv/bin/granian searx.webapp:app`) |
| `uwsgi` | ❌ **нет** |
| Flask / Werkzeug | 3.1.3 / 3.1.9 |
| pydantic | 2.14.4 |
| valkey (клиент) | 6.1.1 (`redis` — нет) |
| babel / setproctitle / markdown-it-py | 2.18.0 / 1.3.8 / 4.3.0 |
| `httpx` | ❌ нет в venv searxng |
| Прочее в `.venv/bin` | `flask`, `granian`, `curl-cffi`, `cffi-gen-src` |

✅ **Исправлено (Batch 3B, SX-02):** `UWSGI_WORKERS=4` / `UWSGI_THREADS=4` из `searxng/docker-compose.yml` удалены —
образ запускает granian, uwsgi в нём отсутствует, переменные были мёртвыми. Реальные имена:
`GRANIAN_WORKERS=4`, `GRANIAN_THREADS=4` (проверено: `which granian` → `/usr/local/searxng/.venv/bin/granian`,
uwsgi в образе нет).

## 2. Entrypoint / конфигурация образа

```sh
# /usr/local/searxng/entrypoint.sh (фрагменты)
SearXNG $__SEARXNG_VERSION          # версия печатается при старте
volume_handler "$__SEARXNG_CONFIG_PATH"   # /etc/searxng
volume_handler "$__SEARXNG_DATA_PATH"     # /etc/searxng/data
if [ "$(id -u)" -eq 0 ]; then update-ca-certificates; fi
case "${SEARXNG_PORT:-}" in … *) export GRANIAN_PORT="$SEARXNG_PORT" ;; esac
exec /usr/local/searxng/.venv/bin/granian searx.webapp:app
```

- Дефолтный `settings.yml` образа: **3550 строк**, **369** описаний движков (`- name:`),
  `server.port: 8888`, `bind_address: "127.0.0.1"`, `limiter: false`, `formats: [html]`,
  `secret_key: "ultrasecretkey"` (переопределяется `SEARXNG_SECRET`).
- Поддерживаемые env-алиасы из комментариев: `SEARXNG_PORT`, `SEARXNG_BIND_ADDRESS`, `SEARXNG_BASE_URL`,
  `SEARXNG_LIMITER`, `SEARXNG_PUBLIC_INSTANCE`, `SEARXNG_SECRET`, `SEARXNG_IMAGE_PROXY`, `SEARXNG_METHOD`,
  `SEARXNG_VALKEY_URL`.

## 3. Наш контур (`searxng/docker-compose.yml` + `start-searxng.sh`)

| Пункт | Значение |
| --- | --- |
| entrypoint | переопределён: `/bin/sh /start-searxng.sh` → правит default route на `172.30.0.2`, пишет `/etc/resolv.conf` (`nameserver 172.30.0.2`, `ndots:0`), затем `exec /usr/local/searxng/entrypoint.sh` |
| IP | `172.30.0.4` в `vpn-gate_vpn-internal`; алиасы `searxng`, `searxng-api` в `hermes-scanner` |
| `ports` | `[]` — наружу ничего не публикуется |
| healthcheck | `wget -q --spider http://127.0.0.1:8080/healthz` (wget в образе **есть**) |
| mem_limit | 512m |
| cap_drop ALL + cap_add | `NET_ADMIN, SETUID, SETGID, CHOWN` |
| security_opt | `no-new-privileges:true` |
| sysctls | `net.ipv6.conf.all.disable_ipv6=1`, `net.ipv6.conf.default.disable_ipv6=1` |
| volume | `./searxng:/etc/searxng:rw` |

Наш `searxng/searxng/settings.yml`: `bind_address: "0.0.0.0"`, `port: 8080`,
`limiter: false`, `formats: [html, json]`,
`search.safe_search: 0`, `search.default_lang: "ru"`,
`outgoing.useragent` (Chrome 131 desktop), `request_timeout: 10.0`, `max_request_timeout: 15.0`,
`pool_connections: 50`.

## 4. Что изменилось после фиксов (Batch 3B, пересборка 2026-12-01)

| Пункт | Было | Стало (проверено) |
| --- | --- | --- |
| `secret_key` в нашем `settings.yml` | захардкожен `ultrasecretkey-CHANGE-ME-IN-PRODUCTION` | ключа в файле нет; значение приходит только из `SEARXNG_SECRET` (в `searxng/.env`, mode `0600`); compose падает без него |
| `base_url` | `http://searxng:8080/` в `settings.yml` | удалён из файла — рантайм подставляет из `SEARXNG_BASE_URL` |
| `limiter` | `false` без пояснения | осталось `false` осознанно: контейнер не публикует порт наружу, вход только из `vpn-gate_vpn-internal` / `hermes-scanner`; публичного инстанса нет |
| workers/threads | `UWSGI_*` (мёртвые) | `GRANIAN_WORKERS=4`, `GRANIAN_THREADS=4` |
| публичный хост | — | `SEARXNG_PUBLIC_INSTANCE` обязателен (compose требует) |

## 5. Инструменты внутри образа

`ip` (iproute2) — есть; `wget` — есть; `curl` — есть. Отладочных сетевых утилит (`dig`, `nc`, `nmap`) нет.

## 6. См. также

`docs_kb/searxng/api.md` — проверенное поведение HTTP API (JSON, коды ошибок, параметры).
