#!/usr/bin/env python3
"""Historical OSINT via web.archive.org: CDX index + selective snapshot harvesting."""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target, validate_hostname

DEFAULT_TIMEOUT = 60
CDX_API = "https://web.archive.org/cdx/search/cdx"
ARCHIVE_RAW = "https://web.archive.org/web/{timestamp}id_/{original}"

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
DEFAULT_FETCH = 0
MAX_FETCH = 5

# Batch 13A (дефект 2): бюджет таймаутов. CDX-индекс читается долго на крупных
# доменах, snapshot-выгрузка — 15s на снимок. Policy timeout для wayback_osint
# должен быть >= 120s.
# Batch 13A.5: цепочка https+collapse(12s) -> пауза 4s -> http no-collapse(22s)
# -> пауза 5s -> повтор http no-collapse(22s). Худший бюджет CDX:
# 12 + 4 + 22 + 5 + 22 = 65s < policy timeout 120s.
CDX_PRIMARY_TIMEOUT = 12
CDX_FALLBACK_TIMEOUT = 22
CDX_BACKOFF_AFTER_PRIMARY = 4.0
CDX_BACKOFF_AFTER_FALLBACK = 5.0
SNAPSHOT_TIMEOUT = 15
SNAPSHOT_DELAY_SECONDS = 1.5
ARCHIVE_HOST = "web.archive.org"
MAX_SNAPSHOT_REDIRECTS = 2

CDX_MAX_BYTES = 8 * 1024 * 1024  # 8 MB
SNAPSHOT_MAX_BYTES = 2 * 1024 * 1024  # 2 MB
# Batch 13A.5: нейтральный стандартный UA — слово "Scanner"/"Audit" триггерит
# 503-тарпит archive.org на автоматизированный трафик.
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"

SNAPSHOT_MIMETYPES = ("text/html", "text/plain", "application/javascript", "text/javascript")

# --- Извлечение сущностей из архивных снимков -------------------------------
EMAIL_RE = re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+")
PHONE_RE = re.compile(r"(?:\+7|8)[\s\-()]*\d{3}[\s\-()]*\d{3}[\s\-()]*\d{2}[\s\-()]*\d{2}")
METRIKA_RE = re.compile(r"(?:ym\(\s*|mc\.yandex\.ru/(?:watch|metrika/tag\.js\?id=))(\d{6,10})")
GA_RE = re.compile(r"\b(G-[A-Z0-9]{6,22}|UA-\d{4,10}-\d{1,3})\b")
GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{4,10}\b")
VK_PIXEL_RE = re.compile(r"VK\.Retargeting\.Init\(\s*['\"]([A-Za-z0-9_-]{4,})['\"]")


def validate(args: list) -> list:
    """Usage: wayback_osint <domain_or_url> [limit] [fetch_snapshots] [match_prefix]"""
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: wayback_osint <domain_or_url> [limit] [fetch_snapshots] [match_prefix]")

    raw_target = str(args[0]).strip()
    if not raw_target:
        raise ValidationError("Target cannot be empty")

    parsed = urllib.parse.urlparse(raw_target if "://" in raw_target else f"https://{raw_target}")
    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise ValidationError("Target has no host")
    # SSRF-гейт: приватные/loopback/link-local цели отклоняются до первого запроса.
    hostname = validate_hostname(hostname)
    ok, _ips, error = check_target(hostname)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    limit = DEFAULT_LIMIT
    if len(args) > 1 and args[1] not in (None, ""):
        try:
            limit = int(str(args[1]))
        except (TypeError, ValueError):
            raise ValidationError("limit must be an integer") from None
    if limit < 1:
        raise ValidationError("limit must be >= 1")
    if limit > MAX_LIMIT:
        raise ValidationError(f"limit exceeds maximum allowed ({MAX_LIMIT})")

    fetch_snapshots = DEFAULT_FETCH
    if len(args) > 2 and args[2] not in (None, ""):
        try:
            fetch_snapshots = int(str(args[2]))
        except (TypeError, ValueError):
            raise ValidationError("fetch_snapshots must be an integer") from None
    if fetch_snapshots < 0:
        raise ValidationError("fetch_snapshots must be >= 0")
    if fetch_snapshots > MAX_FETCH:
        raise ValidationError(f"fetch_snapshots exceeds maximum allowed ({MAX_FETCH})")

    match_prefix = True
    if len(args) > 3 and args[3] not in (None, ""):
        match_prefix = str(args[3]).strip().lower() not in {"false", "0", "no"}

    return [hostname, limit, fetch_snapshots, match_prefix]


def _build_cdx_url(hostname: str, limit: int, match_prefix: bool, collapse: bool = True) -> str:
    """CDX URL с жёсткими &limit= и (опционально) &collapse=urlkey: без них
    web.archive.org сканирует все 133+ страниц архива для крупных доменов и
    рвёт соединение.

    matchType: prefix при match_prefix=True (поддомены+пути), domain при False.
    limit всегда положительное целое 1..200 (клампинг); отрицательные значения
    не отправляются апстриму.
    """
    limit = int(limit)
    effective_limit = max(1, min(limit, MAX_LIMIT))
    params = {
        "url": hostname,
        "matchType": "prefix" if match_prefix else "domain",
        "output": "json",
        "fl": "timestamp,original,statuscode,mimetype,digest",
        "limit": str(effective_limit),
    }
    if collapse:
        params["collapse"] = "urlkey"
    # Batch 13A.5: для fl= запятые не кодируем в %2C (апстрим капризен к
    # закодированному списку колонок).
    query = "&".join(
        f"{k}={urllib.parse.quote(str(v), safe=',' if k == 'fl' else '')}" for k, v in params.items() if v is not None
    )
    return f"{CDX_API}?{query}"


def _fetch_url_bytes(
    url: str, timeout: int, max_bytes: int, allow_archive_redirects: bool = False
) -> tuple[int, bytes]:
    """GET c URL через read_limited_response (fail fast на oversized payload).

    Редиректы: по умолчанию полностью запрещены (SSRF-гейт). Для snapshot-
    запросов к web.archive.org разрешены максимум MAX_SNAPSHOT_REDIRECTS
    редиректов, и только пока Location остаётся на том же хосте.
    """
    opener = _build_opener(allow_archive_redirects=allow_archive_redirects)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    with opener.open(req, timeout=timeout) as resp:
        status = getattr(resp, "status", 200)
        return status, read_limited_response(resp, max_bytes)


def _is_fetchable(mimetype: str) -> bool:
    mime = (mimetype or "").split(";", 1)[0].strip().lower()
    return mime.startswith(SNAPSHOT_MIMETYPES)


def _parse_cdx_rows(raw: bytes) -> list[dict]:
    """CDX JSON в любом из форматов:

    - 5 колонок с fl=timestamp,original,statuscode,mimetype,digest (без urlkey);
    - 6-7 колонок с leading urlkey/query (legacy, "com,example)").

    Если data[0] — заголовок (содержит "timestamp" и "original"), индексация
    идёт по именам колонок; иначе смещение определяется по позиции числового
    timestamp (item[0] числовой -> 5 колонок; item[1] числовой -> с urlkey).
    """
    try:
        data = json.loads(raw.decode("utf-8", errors="ignore"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed CDX JSON from upstream: {exc}") from exc
    if not isinstance(data, list) or not data:
        return []

    # Карта индексов колонок по именам — если первая строка является заголовком.
    col_index: dict[str, int] | None = None
    items = data
    if isinstance(data[0], list):
        first = [str(cell).strip().lower() for cell in data[0]]
        if "timestamp" in first and "original" in first:
            col_index = {name: idx for idx, name in enumerate(first)}
            items = data[1:]

    rows: list[dict] = []
    for item in items:
        if not isinstance(item, list) or len(item) < 3:
            continue
        if col_index is not None:

            def _cell(name: str, cells: list = item) -> str:
                idx = col_index.get(name)
                return str(cells[idx]).strip() if idx is not None and idx < len(cells) else ""

            row = {
                "timestamp": _cell("timestamp"),
                "original": _cell("original"),
                "statuscode": _cell("statuscode"),
                "mimetype": _cell("mimetype"),
                "digest": _cell("digest"),
            }
        else:
            # Смещение по позиции числового timestamp: 0 — формат без urlkey,
            # 1 — формат с urlkey/query. Ни то, ни другое не число -> заголовок
            # полей внутри тела — пропускаем.
            if str(item[0]).strip().isdigit():
                offset = 0
            elif len(item) > 1 and str(item[1]).strip().isdigit():
                offset = 1
            else:
                continue
            row = {
                "timestamp": str(item[offset]).strip(),
                "original": str(item[offset + 1]).strip(),
                "statuscode": str(item[offset + 2]).strip() if len(item) > offset + 2 else "",
                "mimetype": str(item[offset + 3]).strip() if len(item) > offset + 3 else "",
                "digest": str(item[offset + 4]).strip() if len(item) > offset + 4 else "",
            }
        if row["timestamp"] and row["original"]:
            rows.append(row)
    return rows


def extract_entities(text: str) -> dict:
    """Emails, phones и аналитика (Метрика, GA4/GA3, GTM, VK Pixel) из архивного снимка."""
    return {
        "emails": sorted(set(EMAIL_RE.findall(text)))[:20],
        "phones": sorted(set(PHONE_RE.findall(text)))[:10],
        "analytics_ids": sorted(
            set(METRIKA_RE.findall(text))
            | set(GA_RE.findall(text))
            | set(GTM_RE.findall(text))
            | set(VK_PIXEL_RE.findall(text))
        )[:20],
    }


def _connect_ipv4(host: str, port: int | None, timeout, source_address) -> socket.socket:
    """Строгий IPv4-резолв (socket.AF_INET) и перебор адресов — общий для
    HTTP/HTTPS-соединений (egress-контур без IPv6)."""
    infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"No IPv4 addresses for {host}")
    last_error: OSError | None = None
    for info in infos:
        sockaddr = info[4]
        try:
            return socket.create_connection((str(sockaddr[0]), int(sockaddr[1])), timeout, source_address)
        except OSError as exc:
            last_error = exc
    raise last_error or OSError(f"Cannot connect to {host}")


class _IPv4OnlyHTTPConnection(http.client.HTTPConnection):
    """HTTP-соединение, резолвящее хост строго в IPv4 (фоллбэк-канал http://
    для web.archive.org: 443 висит, 80 отвечает)."""

    def connect(self):
        # Имя хелпера — module-level _connect_ipv4: instance-атрибут
        # _create_connection, выставляемый HTTPConnection.__init__, не мешает.
        self.sock = _connect_ipv4(self.host, self.port, self.timeout, getattr(self, "source_address", None))


class _IPv4OnlyHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_IPv4OnlyHTTPConnection, req)


class _IPv4OnlyHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS-соединение, резолвящее хост строго в IPv4 (egress-контур без IPv6).

    Обязательно оборачивает IPv4-сокет в TLS через
    ``self._context.wrap_socket(sock, server_hostname=self.host)`` — иначе на
    порт 443 уходит plaintext и апстрим отвечает
    "400 The plain HTTP request was sent to HTTPS port".
    Валидация сертификата — дефолтная (ssl.create_default_context()).
    """

    # Выставляется http.client.HTTPSConnection.__init__ (через do_open(context=...)).
    _context: ssl.SSLContext

    def connect(self):
        # ВАЖНО: в CPython 3.14 HTTPConnection.__init__ присваивает self._create_connection
        # = socket.create_connection как INSTANCE-атрибут, поэтому наш хелпер
        # обязан называться иначе (иначе override молча затеняется).
        sock = self._connect_ipv4(self.host, self.port, self.timeout, getattr(self, "source_address", None))
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)

    def _connect_ipv4(self, host, port, timeout, source_address):
        return _connect_ipv4(host, port, timeout, source_address)


class _IPv4OnlyHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_IPv4OnlyHTTPSConnection, req, context=ssl.create_default_context())


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Редиректы блокируются: цель зафиксирована на момент валидации (SSRF)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _ArchiveOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Для snapshot-запросов: максимум MAX_SNAPSHOT_REDIRECTS редиректов, и
    только если Location ведёт на тот же хост web.archive.org (host+port).

    Любой редирект на внешний/приватный/посторонний хост — немедленный отказ
    (HTTPError), иначе SSRF через 30x от компрометированного snapshot-узла.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        visited = getattr(req, "redirect_dict", None) or {}
        if len(visited) >= MAX_SNAPSHOT_REDIRECTS:
            raise urllib.error.HTTPError(
                newurl,
                code,
                f"snapshot redirect limit ({MAX_SNAPSHOT_REDIRECTS}) exceeded",
                headers,
                fp,
            )
        host = (urllib.parse.urlparse(newurl).hostname or "").lower()
        if host != ARCHIVE_HOST:
            raise urllib.error.HTTPError(
                newurl,
                code,
                f"redirect to non-archive host {host!r} refused (allowed: {ARCHIVE_HOST} only)",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(allow_archive_redirects: bool = False) -> urllib.request.OpenerDirector:
    redirect_handler = _ArchiveOnlyRedirectHandler() if allow_archive_redirects else _NoRedirectHandler()
    return urllib.request.build_opener(
        _IPv4OnlyHTTPHandler,
        _IPv4OnlyHTTPSHandler,
        redirect_handler,
    )


def _snapshot_url(timestamp: str, original: str) -> str:
    return ARCHIVE_RAW.format(timestamp=timestamp, original=urllib.parse.quote(original, safe=":/?&=%#~+,-.@"))


def _http_scheme(url: str) -> str:
    """https://... -> http://... (фоллбэк канала при сбое TLS/таймауте https)."""
    return "http://" + url[len("https://") :] if url.startswith("https://") else url


# HTTP-статусы первичного запроса, при которых апстрим "занят/перегружен":
# деградируем без collapse вместо немедленного падения.
CDX_DEGRADE_HTTP_CODES = frozenset({429, 503})


def _is_degradable(exc: Exception) -> bool:
    """503/429 -> деградация; прочие HTTP-ошибки — фатальны (канал исправен)."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in CDX_DEGRADE_HTTP_CODES
    return True  # TimeoutError / OSError / URLError — транспорт деградировал


def _fetch_cdx_bytes(cdx_url: str, no_collapse_url: str, timeout: int, attempts: list[dict]) -> tuple[bytes, str]:
    """Выгрузка CDX-ответа с цепочкой деградации; каждая попытка пишется в `attempts`.

    Возвращает (body, scheme_used); финальные сбои пробрасываются наверх —
    таймаут/сбой канала НИКОГДА не маскируется под пустой успешный ответ.

    Batch 13A.5 — 3 шага с паузами (бэкофф):
    1. https + collapse=urlkey, таймаут `timeout` (CDX_PRIMARY_TIMEOUT = 12s);
    2. при деградирующем сбое (429/503/таймаут/транспорт) — пауза 4.0s,
       затем http:// БЕЗ collapse (тот же положительный effective_limit),
       таймаут CDX_FALLBACK_TIMEOUT = 22s (лишний http+collapse убран);
    3. при сбое п.2 — пауза 5.0s, повтор http:// без collapse, 22s.
    Худший бюджет CDX: 12 + 4 + 22 + 5 + 22 = 65s < policy timeout 120s.
    """

    def _attempt(url: str, collapse: bool, step_timeout: int) -> bytes:
        scheme = urllib.parse.urlparse(url).scheme
        started = time.monotonic()
        try:
            _status, body = _fetch_url_bytes(url, step_timeout, CDX_MAX_BYTES)
        except urllib.error.HTTPError as exc:
            attempts.append(
                {
                    "scheme": scheme,
                    "collapse": collapse,
                    "duration_s": round(time.monotonic() - started, 2),
                    "outcome": f"http_{exc.code}",
                }
            )
            raise
        except TimeoutError:
            attempts.append(
                {
                    "scheme": scheme,
                    "collapse": collapse,
                    "duration_s": round(time.monotonic() - started, 2),
                    "outcome": "timeout",
                }
            )
            raise
        except (OSError, urllib.error.URLError):
            attempts.append(
                {
                    "scheme": scheme,
                    "collapse": collapse,
                    "duration_s": round(time.monotonic() - started, 2),
                    "outcome": "transport",
                }
            )
            raise
        attempts.append(
            {
                "scheme": scheme,
                "collapse": collapse,
                "duration_s": round(time.monotonic() - started, 2),
                "outcome": "success",
            }
        )
        return body

    try:
        body = _attempt(cdx_url, True, timeout)
        return body, "https"
    except Exception as exc:
        if not _is_degradable(exc):
            raise  # напр. 400/404: канал исправен, запрос отклонён — не деградируем
    # Бэкофф: апстрим деградировал — не долбим сразу, даём передышку.
    time.sleep(CDX_BACKOFF_AFTER_PRIMARY)
    try:
        body = _attempt(_http_scheme(no_collapse_url), False, CDX_FALLBACK_TIMEOUT)
        return body, "http"
    except Exception as exc:
        if not _is_degradable(exc):
            raise
    # Второй бэкофф и последний рубеж: повтор http без collapse.
    time.sleep(CDX_BACKOFF_AFTER_FALLBACK)
    body = _attempt(_http_scheme(no_collapse_url), False, CDX_FALLBACK_TIMEOUT)
    return body, "http"


def _upstream_error(prefix: str, exc: Exception, *, code: str = "upstream_error", degraded: bool = True) -> dict:
    """Честная ошибка апстрима: пустой `historical_urls`, без ложного clean.

    Структурированный контракт (релизный патч): `code` — машинночитаемый код
    (`upstream_http_<n>`, `upstream_transport_error`, `empty_cdx_response`),
    `degraded` — был ли использован (или доступен) фоллбэк-канал без collapse:
    True для 429/503/таймаутов/транспорта, False для отклонённого запроса
    (напр. 400/404), где канал исправен и деградация бессмысленна.
    """
    return {
        "status": "error",
        "code": code,
        "degraded": degraded,
        "target": prefix,
        "historical_urls": [],
        "error": f"Wayback upstream request failed: {type(exc).__name__}: {exc}",
    }


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    hostname, limit, fetch_snapshots, match_prefix = validate(list(args))

    effective_timeout = max(1, int(timeout))
    # Batch 13A.5: бюджет первой CDX-попытки; фоллбэк-цепочка использует
    # CDX_FALLBACK_TIMEOUT + паузы (см. _fetch_cdx_bytes).
    cdx_timeout = min(CDX_PRIMARY_TIMEOUT, effective_timeout)

    cdx_url = _build_cdx_url(hostname, limit, match_prefix)
    # Batch 13A.4: фоллбэк без collapse — тот же положительный effective_limit
    # (без limit*4), чтобы не тянуть лишний объём с медленного индекса.
    no_collapse_url = _build_cdx_url(hostname, limit, match_prefix, collapse=False)
    # Batch 13A.4: журнал попыток CDX (scheme/collapse/duration_s/outcome) —
    # в метаданные успеха и в текст ошибки при финальном сбое.
    cdx_attempts: list[dict] = []
    cdx_fallback = False
    cdx_scheme = "https"
    try:
        raw_body, cdx_scheme = _fetch_cdx_bytes(cdx_url, no_collapse_url, cdx_timeout, cdx_attempts)
    except urllib.error.HTTPError as exc:
        return _upstream_error(
            hostname,
            RuntimeError(f"HTTP {exc.code}: {exc.reason} while requesting CDX ({exc.url}); attempts={cdx_attempts}"),
            code=f"upstream_http_{exc.code}",
            degraded=exc.code in CDX_DEGRADE_HTTP_CODES,
        )
    except Exception as exc:
        return _upstream_error(
            hostname,
            RuntimeError(
                f"{type(exc).__name__} while requesting CDX "
                f"({cdx_url}; no-collapse fallback {no_collapse_url}); "
                f"attempts={cdx_attempts}: {exc}"
            ),
            code="upstream_transport_error",
            degraded=True,
        )
    cdx_fallback = any(a.get("collapse") is False and a.get("outcome") == "success" for a in cdx_attempts)

    # Пустое тело при 200 — деградация апстрима, а не "архив пуст": честная
    # ошибка вместо тихого ложного негатива total: 0.
    if not raw_body.strip():
        return _upstream_error(
            hostname,
            RuntimeError(f"Empty CDX response body from {cdx_url}"),
            code="empty_cdx_response",
            degraded=True,
        )

    try:
        rows = _parse_cdx_rows(raw_body)
    except (ValueError, json.JSONDecodeError) as exc:
        return {
            "status": "error",
            "code": "malformed_cdx_response",
            "degraded": False,
            "target": hostname,
            "historical_urls": [],
            "error": f"Malformed CDX response from upstream: {exc}",
        }

    # Дедупликация: collapse=urlkey на стороне CDX не гарантирует уникальность
    # original-URI (регистр/query), поэтому фильтруем ещё и локально.
    seen: set[str] = set()
    historical: list[dict] = []
    for row in rows:
        key = row["original"].lower()
        if key in seen:
            continue
        seen.add(key)
        historical.append(
            {
                "url": row["original"],
                "timestamp": row["timestamp"],
                "statuscode": str(row.get("statuscode", "")),
                "mimetype": str(row.get("mimetype", "")),
            }
        )
        if len(historical) >= limit:
            break

    result: dict = {
        "status": "success",
        "target": hostname,
        "historical_urls": historical,
        "total_historical_urls": len(historical),
    }
    # Batch 13A.4: журнал попыток CDX в метаданных ответа.
    result["cdx_attempts"] = cdx_attempts
    if cdx_fallback:
        result["cdx_fallback_no_collapse"] = True
        # Прозрачная деградация: индекс получен без collapse=urlkey — объём
        # выборки может быть неполным (аппстрим в перегрузе).
        result["degraded"] = True
    if cdx_scheme == "http":
        # Прозрачно: канал CDX пошёл по plain HTTP (фоллбэк при сбое https).
        result["cdx_transport_scheme"] = "http"

    if fetch_snapshots <= 0:
        return result

    # --- Выборочная выгрузка последних уникальных текстовых снимков -----------
    candidates = [row for row in reversed(historical) if _is_fetchable(row.get("mimetype", ""))]
    targets = candidates[:fetch_snapshots]

    snapshots: list[dict] = []
    errors: list[str] = []
    emails: set[str] = set()
    phones: set[str] = set()
    analytics: set[str] = set()
    snapshot_http_used = False

    # Batch 13A.5: пауза перед загрузкой снимков (вежливый бэкофф к апстриму).
    if targets:
        time.sleep(SNAPSHOT_DELAY_SECONDS)

    for row in targets:
        # historical-строки используют ключ "url" (не "original" из CDX-rows).
        original = row["url"]
        https_url = _snapshot_url(row["timestamp"], original)
        # Batch 13A.5: если CDX прошёл по http — снимки тоже начинаем с
        # http://web.archive.org/ (с фоллбэком на https:// при сбое).
        if cdx_scheme == "http":
            primary_url, fallback_url = _http_scheme(https_url), https_url
        else:
            primary_url, fallback_url = https_url, _http_scheme(https_url)
        try:
            status, body = _fetch_url_bytes(
                primary_url,
                SNAPSHOT_TIMEOUT,
                SNAPSHOT_MAX_BYTES,
                allow_archive_redirects=True,
            )
            snapshot_http_used = snapshot_http_used or primary_url.startswith("http://")
        except (TimeoutError, OSError, urllib.error.URLError):
            # Таймаут/транспортный сбой основного канала -> один фоллбэк на
            # противоположную схему (same-host редирект-гейт сохраняется).
            try:
                status, body = _fetch_url_bytes(
                    fallback_url,
                    SNAPSHOT_TIMEOUT,
                    SNAPSHOT_MAX_BYTES,
                    allow_archive_redirects=True,
                )
                snapshot_http_used = snapshot_http_used or fallback_url.startswith("http://")
            except Exception as exc2:
                errors.append(f"{row['timestamp']} {original}: {type(exc2).__name__}: {exc2}")
                continue
        except Exception as exc:
            errors.append(f"{row['timestamp']} {original}: {type(exc).__name__}: {exc}")
            continue

        text = body.decode("utf-8", errors="ignore")
        entities = extract_entities(text)
        emails.update(entities["emails"])
        phones.update(entities["phones"])
        analytics.update(entities["analytics_ids"])
        snapshots.append(
            {
                "url": original,
                "timestamp": row["timestamp"],
                "http_status": status,
                "bytes": len(body),
            }
        )

    result.update(
        {
            "snapshots_requested": len(targets),
            "snapshots_fetched": len(snapshots),  # счётчик, не список
            "snapshots_failed": len(errors),  # счётчик, не список
            "snapshot_details": snapshots,
            "snapshot_errors": errors,  # ошибки частичного сбоя — без ложного clean
            "emails": sorted(emails),
            "phones": sorted(phones),
            "analytics_ids": sorted(analytics),
        }
    )
    if snapshot_http_used:
        result["snapshot_transport_scheme"] = "http"

    # Ложный clean запрещён: если ни один снимок не выгрузился — это ошибка апстрима.
    if not snapshots and errors:
        result["status"] = "error"
        result["code"] = "snapshot_fetch_failed"
        result["degraded"] = True
        result["error"] = f"Wayback snapshot fetch failed ({len(errors)} of {len(targets)} attempted): {errors[0]}"

    return result
