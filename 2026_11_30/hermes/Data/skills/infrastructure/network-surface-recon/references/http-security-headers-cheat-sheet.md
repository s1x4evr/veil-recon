# HTTP Security Headers, Cookies & Info Leakage Reference (`OWASP WSTG`)

Справочник для оценки защитных заголовков, политик изоляции и утечек метаданных в ответах `curl(url=..., head_only=True)`, `httpx` и `nuclei_audit`.

## 1. Обязательные заголовки безопасности (Security Headers)

### 1.1 `Strict-Transport-Security` (HSTS)
- **Назначение:** принуждает браузер работать с доменом исключительно по HTTPS и блокирует обход предупреждений о невалидном сертификате.
- **Эталон:** `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- **Дефекты (`HARDENING DEFECT`):** отсутствие заголовка на HTTPS-ресурсе, `max-age < 15768000` (менее 6 месяцев), отсутствие `includeSubDomains`.

### 1.2 `Content-Security-Policy` (CSP)
- **Назначение:** ограничение доверенных источников загрузки скриптов, стилей, фреймов и подключений (защита от XSS и внедрения стороннего кода).
- **Опасные директивы, ослабляющие защиту:**
  - `'unsafe-inline'` в `script-src` / `default-src` — разрешает выполнение встроенных `<script>` и обработчиков событий.
  - `'unsafe-eval'` — разрешает динамическое выполнение строк через `eval()` / `Function()`.
  - `*` (wildcard) или `http:` в `script-src` — допускает загрузку JS с произвольных или нешифрованных ресурсов.
  - `data:` в `script-src` — разрешает выполнение base64-скриптов.
  - Отсутствие директивы `frame-ancestors` при отсутствии `X-Frame-Options`.

### 1.3 `X-Frame-Options` (XFO)
- **Назначение:** защита от Clickjacking (встраивания сайта в сторонний `<iframe>`).
- **Валидные значения:** `DENY` или `SAMEORIGIN` (либо современная замена `Content-Security-Policy: frame-ancestors 'none'` / `'self'`).

### 1.4 `X-Content-Type-Options`
- **Назначение:** запрет браузеру переопределять MIME-тип ответа (защита от MIME-sniffing атак).
- **Единственное валидное значение:** `X-Content-Type-Options: nosniff`.

### 1.5 `Referrer-Policy`
- **Назначение:** контроль объёма URL (включая чувствительные GET-параметры и токены), передаваемого в заголовке `Referer` при переходах на внешние сайты.
- **Рекомендуемые значения:** `strict-origin-when-cross-origin`, `no-referrer` или `same-origin`.

### 1.6 `Permissions-Policy`
- **Назначение:** отключение неиспользуемых браузерных API (камера, микрофон, геолокация, USB) для снижения риска при XSS или компрометации сторонних виджетов.
- **Пример эталона:** `Permissions-Policy: geolocation=(), microphone=(), camera=()`

### 1.7 Заголовки кросс-доменной изоляции (`COOP` / `CORP`)
- **`Cross-Origin-Opener-Policy: same-origin`** — изолирует контекст окна от сторонних вкладок (защита от атак класса Spectre / XS-Leaks).
- **`Cross-Origin-Resource-Policy: same-origin` (или `same-site`)** — запрещает сторонним сайтам встраивать статику и API-ответы.

---

## 2. Атрибуты сессионных Cookie (`Set-Cookie`)

Проверять каждый заголовок `Set-Cookie`, устанавливающий идентификатор сессии или токен авторизации:
- **`Secure`:** обязателен для всех HTTPS-ресурсов (запрещает передачу cookie по открытому HTTP).
- **`HttpOnly`:** обязателен для сессионных cookie (блокирует чтение через `document.cookie` при XSS).
- **`SameSite=Lax` или `SameSite=Strict`:** защита от межсайтовой подделки запросов (CSRF). Использование `SameSite=None` без `Secure` отклоняется браузерами и является дефектом конфигурации.

---

## 3. Заголовки утечки информации (`Information Leakage`)

Раскрытие точных версий ПО упрощает подбор эксплойтов и целевой фишинг. Рекомендуется скрывать или обобщать на уровне веб-сервера / балансировщика:

| Заголовок | Пример небезопасного значения | Риск и рекомендация |
| :--- | :--- | :--- |
| `Server` | `Apache/2.4.49 (Ubuntu)`, `nginx/1.18.0` | Раскрытие ПО, ветки и ОС (`server_tokens off;` в Nginx, `ServerTokens Prod` в Apache) |
| `X-Powered-By` | `PHP/7.4.33`, `Express`, `ASP.NET` | Раскрытие языка и версии фреймворка (`expose_php = Off` в `php.ini`) |
| `X-AspNet-Version` / `X-AspNetMvc-Version` | `4.0.30319` | Точный билд .NET Framework (отключать в `web.config`) |
| `X-Generator` | `WordPress 6.4`, `Drupal 7`, `1C-Bitrix` | Раскрытие движка CMS и версии |
| `Via` / `X-Backend-Server` / `X-Varnish` | `1.1 varnish (Varnish/6.0)`, внутренние имена хостов | Утечка внутренней архитектуры кеширования и имён бэкенд-серверов |
