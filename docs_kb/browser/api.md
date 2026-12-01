# browserless 2.64.4 — маршруты и проверенные ответы (образ `browser`)

**Источник:** живой запуск контейнера `browser` в `vpn-gate_vpn-internal` + чтение лога роутера
(`browserless.io:router:trace Registering …`) + `curl` изнутри контейнера.

## Зарегистрированные HTTP-маршруты (из лога старта)

```text
POST /chromium/bql?(/)
POST /chromium/content?(/), /content?(/)
POST /chromium/download?(/), /download?(/)
POST /chromium/function?(/), /function?(/)
POST /chromium/pdf?(/),     /pdf?(/)
POST /chromium/performance?(/), /performance?(/)
POST /chromium/scrape?(/),  /scrape?(/)
POST /chromium/screenshot?(/), /screenshot?(/)
GET  /json/list?(/)
PUT  /json/new?(/)
GET  /json/protocol?(/)
GET  /json/version?(/)
GET  /active?(/)
GET  /config?(/)
GET  /kill/+([0-9a-zA-Z-_])?(/)
GET  /meta?(/)
GET  /metrics/total?(/)
GET  /metrics?(/)
GET  /
```

## Зарегистрированные WebSocket-маршруты

```text
/chromium/bql?(/)
/devtools/browser/*
/chromium?(/), ?(/)
/function/connect/*
/devtools/page/*
/chromium/playwright?(/), /playwright/chromium?(/)
```

## Проверенные коды ответов

| Запрос | Код | Тело / примечание |
| --- | --- | --- |
| `GET /json/version` | **200** | JSON с `Browser: Chrome/159.0.8154.6`, `webSocketDebuggerUrl` |
| `GET /json/protocol` | 200 | CDP-протокол |
| `GET /config` (без TOKEN) | 200 | JSON конфигурации |
| `GET /config` (TOKEN=kbx, без токена) | **401** | `Bad or missing authentication.` |
| `GET /config?token=kbx` | 200 | JSON конфигурации |
| `GET /metrics` | 200 | `[]` |
| `GET /json` | **404** | такого маршрута нет — есть `/json/list` |
| `GET /status` | **404** | в v2 этого маршрута нет |
| `GET /ws` | **404** | WS-эндпоинт — `/chromium` или `/playwright/chromium`, не `/ws` |
| `GET /documentation` | 404 | OpenAPI в этой сборке не отдаётся |
| `GET /` | **404** | маршрут зарегистрирован, но статика playground в образе отсутствует |
| `POST /content` body `{"content":[{…}]}` | **400** | `POST Body validation failed: must NOT have additional properties` |
| `POST /content` body `[{…}]` | **400** | `POST Body validation failed: must be object` |
| `POST /content` body `{"url":"http://example.com"}` | **500** | `Internal Server Error` через **5.7 с** — цель недоступна (VPN-шлюз не поднят) |

## `POST /content` — контракт, используемый обёрткой `browser_fetch` (актуально после BR-02/BR-03)

Запрос, который реально отправляет `scanner/tools/browser.py` (прочитано в коде, проведено живыми пробами):

```text
POST {BROWSER_API_URL}/content?launch=<url-encoded JSON>&blockAds=true
Content-Type: application/json
body: {"url": "https://target/", "gotoOptions": {…}}
launch = {"args": ["--force-webrtc-ip-handling-policy=disable_non_proxied_udp", …],
           "ignoreHTTPSErrors": true, "stealth": true}
```

| Факт | Значение |
| --- | --- |
| `launch`, `blockAds` | **query-параметры** v2 (`content.post.query.json`), не поля тела; в теле — только `url`/`gotoOptions` |
| `stealth` | принимается внутри `launch` (в v1 был顶层-флагом) |
| HTTP-код самого запроса к browserless | **200**, даже если цель вернула 4xx/5xx |
| Реальный код цели | в заголовке ответа **`X-Response-Code`** (обёртка берёт его в `http_status`) |
| Тело ответа | HTML цели (обёртка сохраняет превью при 4xx/5xx — `html_preview`, ≤ 4000 символов) |
| Недоступность цели (vpn-gateway не поднят) | **500** от browserless — неотличимо от «сайт упал» без разбора лога |

⚠️ `--disable-setuid-sandbox` в `launch.args` ломает запуск (`Running as root without
--no-sandbox is not supported`); `--no-sandbox` обязателен (контейнер запускает Chromium от `blessuser`).

## Практические выводы для ревью

- Схема тела POST-ручек — **объект** (`{"url": …}`), не массив и не обёртка `{"content": [...]}`.
  Валидация строгая: лишние свойства → 400.
- ⚠️ Ошибка сети/недоступность цели приходит как **HTTP 500**, а не 502/504 и не пустой результат.
  Отличить «VPN не поднят» от «сайт упал» по коду нельзя — нужен разбор лога/тайминга.
- `allowGetCalls: false` → GET-варианты ручек (`/content?url=…`) недоступны: только POST.
- При установленном `TOKEN` **все** защищаемые ручки требуют `?token=…`; `/json/version` остаётся
  публичным — на нём висит healthcheck, поэтому токен healthcheck не ломает.
- WS-клиентам (Playwright/Puppeteer/CDP) нужны пути из списка WS-маршрутов; `ws://browser:3000/ws` — нерабочий путь.
