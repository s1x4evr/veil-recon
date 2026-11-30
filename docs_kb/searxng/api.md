# SearXNG HTTP API — проверено вживую (наш settings.yml, образ `searxng:latest`)

Метод получения факта: контейнер на нашем `searxng/searxng/settings.yml` + `curl` (порт временно
опубликован на `127.0.0.1:8899`). Все коды ниже — реальные ответы, не из документации.

## GET /search

| Запрос | Код | Ответ |
| --- | --- | --- |
| `/search?q=test&format=json` | **200** | JSON |
| `/search?q=test` (без format) | 200 | `text/html; charset=utf-8` |
| `/search?format=json` (без `q`) | **400** | `{"error": "No query"}` |
| `/search?q=test&format=csv` | **403** | `csv` не входит в `search.formats` нашего settings.yml |
| `/search?q=test&format=invalid` | **200** | HTML (неизвестный формат → откат на html, ошибки нет) |
| `/search?q=` (пустой запрос) | 200 | HTML |

⚠️ `format=csv`/`rss` вернут **403**, пока их нет в `search.formats`. В нашем конфиге только `[html, json]`.

## Структура JSON-ответа

```text
верхний уровень: answers, corrections, infoboxes, query, results, suggestions, unresponsive_engines
ключи результата: category, content, engine, engines, iframe_src, img_src, parsed_url,
                  positions, priority, publishedDate, score, template, thumbnail, title, url
```

Пример (сокращённо):

```json
{"query": "test",
 "results": [{"url": "https://www.speedtest.net/",
              "title": "Speedtest by Ookla - The Global Broadband Speed Test",
              "content": "Test your internet speed ...",
              "engine": "bing", "template": "default.html", ...}],
 "unresponsive_engines": []}
```

- `unresponsive_engines` — список пар вида `["duckduckgo", "CAPTCHA"]`; это **штатный** сигнал,
  а не HTTP-ошибка (пример: `engines=duckduckgo` → 200, `results: []`, `unresponsive_engines: [["duckduckgo","CAPTCHA"]]`).
- `results: []` при HTTP 200 — нормальный случай; обёртка не должна считать его сбоем.

## Параметры запроса (проверено)

| Параметр | Проверка | Наблюдение |
| --- | --- | --- |
| `q` | обязателен для json | без него 400 |
| `format` | `json` | требует разрешения в `search.formats` |
| `categories` | `categories=it` | 200, 130 результатов |
| `engines` | `engines=duckduckgo` | 200, 0 результатов + CAPTCHA в `unresponsive_engines` |
| `language` | `language=ru` | 200, 46 |
| `time_range` | `time_range=day` | 200, 37 |
| `p` | `p=2` | 200, 45 |
| `safesearch` | `safesearch=2` | 200, 46 |

## GET /config (200, JSON)

```text
ключи: autocomplete, brand, categories, default_doi_resolver, default_locale, default_theme,
       doi_resolvers, engines, instance_name, limiter, locales, plugins, public_instance,
       safe_search, version
engines: 258 (в нашем рантайме; у каждого name/enabled/categories/languages/regions/
           safesearch/paging/language_support)
categories: general, videos, stock images, other, social media, packages, it, files, books,
            news, apps, software wikis, …
locales: 62
```

⚠️ В дефолтном `settings.yml` образа **369** описаний движков, а `/config` отдаёт **258** —
часть движков не попадает в список (недоступные/отключённые). Для инвентаря движков использовать
`/config`, а не парсинг `settings.yml`.

## GET /healthz

`200` — используется healthcheck'ом compose (`wget -q --spider`).

## Риски для ревью

- `limiter: false` в нашем конфиге → SearXNG не отдаёт 429; защита от частых запросов лежит
  на `wrappers/quotas.py` и `api/jobs.py` (очередь `MAX_QUEUE_SIZE=8`).
- `unresponsive_engines` содержит CAPTCHA/Timeout — при построении отчётов это надо показывать,
  иначе «пусто» будет выглядеть как «в интернете ничего нет».
- `base_url: http://127.0.0.1:8080/` в нашем конфиге, тогда как контейнер слушает `0.0.0.0:8080`
  и вызывается из scanner по имени `searxng:8080` — расхождение влияет на генерацию абсолютных ссылок
  и на per-engine rate limiter.
