#!/usr/bin/env python3
"""Safe headless browser scraper using Browserless sidecar API."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from datetime import datetime, timezone
from pathlib import Path

from wrappers.common import read_limited_response
from wrappers.validation import (
    ValidationError,
    parse_and_validate_url,
    parse_literal,
)

DEFAULT_TIMEOUT = 15
MAX_BROWSER_HTML_BYTES = 2 * 1024 * 1024  # 2 MB
# Batch 4: при 4xx/5xx и антибот-страницах сохраняем фрагмент сырого HTML — иначе
# диагностика Cloudflare/WAF-блокировок теряется (текстовая выжимка не содержит
# `cf-ray`, `data-captcha`, классов WAF).
MAX_ERROR_HTML_CHARS = 4000
BROWSER_API_URL = os.environ.get("BROWSER_API_URL", "http://browser:3000")

# Сколько адресов отдаём Chromium в host-resolver-rules (ограничение длины query).
MAX_PINNED_IPS = 8

# BR-01/BR-02: аргументы Chromium передаёт scanner — browserless сам их не подставляет.
# SC-13: к списку добавлены защиты от утечки реального IP мимо HTTP-запроса:
#  --force-webrtc-ip-handling-policy=disable_non_proxied_udp: WebRTC ICE не получает
#    host-адреса хоста и не открывает UDP мимо прокси/маршрута (более строгая политика,
#    чем default_public_interface_only, которая всё ещё разрешает local/privet-кандидаты);
#  --disable-features=AsyncDns: Chromium не резолвит цель в обход --host-resolver-rules
#    (AsyncDNS ходит напрямую в системный DNS, а не через dnsmasq с stop-dns-rebind).
CHROMIUM_LAUNCH_ARGS: tuple[str, ...] = (
    "--no-sandbox",
    "--disable-setuid-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--disable-features=AsyncDns",
    # Batch 9.2: headless-дефолт Chromium в browserless даёт viewport 780×493,
    # что обрезало страницу на скриншотах. Фиксируем 1280×800 (эквивалент
    # page.setViewportSize) через launch arg — v2 /screenshot не принимает
    # width/height в query и не поддерживает viewport в body.options.
    "--window-size=1280,800",
)

# ---------------------------------------------------------------------------
# Batch 8: screenshot mode (browser_fetch screenshot=true)
# ---------------------------------------------------------------------------
# PNG-артефакт сохраняется в общий volume `osint-uploads` (в контейнере
# /opt/data/uploads, у Hermes — тот же путь), чтобы агент забирал артефакт
# с диска, а не гонял base64 через JSON-ответ. BASE_DIR здесь — SCANNER_DATA_DIR
# (/opt/data/scanner), его родитель — корень /opt/data.
_DATA_ROOT = Path(os.environ.get("SCANNER_DATA_DIR", str(Path(__file__).resolve().parents[1])))
SCREENSHOT_DIR = Path(os.environ.get("SCREENSHOT_DIR", str(_DATA_ROOT.parent / "uploads" / "screenshots")))

# Лимит одного PNG: read_limited_response валит ответ раньше, чем он сядет в диск.
MAX_BROWSER_SCREENSHOT_BYTES = 5 * 1024 * 1024  # 5 MB
# Retention: файлы старше N дней и превышение суммарного объёма вычищаются
# (старые — первыми), чтобы скриншоты не забили disk на volume обмена.
SCREENSHOT_RETENTION_DAYS = 7
SCREENSHOT_MAX_TOTAL_BYTES = 500 * 1024 * 1024  # 500 MB


# Batch 8.1: browserless v2 /screenshot принимает в query ТОЛЬКО `launch` и
# `blockAds` (width/height/type → 400 "must NOT have additional properties"),
# а puppeteer-опции — в JSON body через объект `options` (fullPage/type/quality;
# viewport в схеме отсутствует). Реальный размер PNG читается из IHDR-заголовка.
def _png_ihdr_size(png: bytes) -> tuple[int, int] | None:
    """(width, height) из PNG IHDR; None если заголовок не распознан."""
    if len(png) >= 24 and png[12:16] == b"IHDR":
        width = int.from_bytes(png[16:20], "big")
        height = int.from_bytes(png[20:24], "big")
        if width > 0 and height > 0:
            return width, height
    return None


BROWSER_FETCH_OPTION_KEYS = {"screenshot", "full_page"}

CHALLENGE_PATTERNS = [
    r"just a moment\.\.\.",
    r"attention required!\s*\|\s*cloudflare",
    r"cloudflare\s*ray\s*id",
    r"cf-turnstile",
    r"ddos-guard",
    r"qrator",
    r"captcha\s*-\s*brave\s*search",
    r"robot\s*check",
    r"доступ\s*ограничен",
    r"проверка\s*безопасности",
]


def _host_resolver_rules(
    hostname: str,
    public_ips: list[str],
) -> str:
    """BR-03: IP pinning через Chromium `--host-resolver-rules`.

    Домен остаётся в URL (SNI/Host/сертификат не ломаются, `setExtraHTTPHeaders`
    не нужен), но резолвится только валидированный публичный IP — DNS rebinding и
    приватные цели из браузера невозможны.
    """
    if not hostname or not public_ips:
        return ""

    return " ".join(f"MAP {hostname} {ip}" for ip in public_ips[:MAX_PINNED_IPS])


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2, 3}:
        raise ValidationError("Usage: browser_fetch <url> [wait_selector] [options_json]")

    raw_url = str(args[0]).strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = f"https://{raw_url}"

    parsed = urllib.parse.urlsplit(raw_url)
    hostname = parsed.hostname or ""

    try:
        host_ascii = hostname.encode("idna").decode("ascii")
        if host_ascii and host_ascii != hostname:
            new_netloc = f"{host_ascii}:{parsed.port}" if parsed.port else host_ascii
            raw_url = urllib.parse.urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))
    except Exception:
        pass

    parse_and_validate_url(raw_url)

    wait_selector = None
    # Batch 20A (P1.5): >= 2 — иначе wait_selector терялся при 3 аргументах
    # (options_json с screenshot=True затирал позицию selector'а).
    if len(args) >= 2 and args[1]:
        wait_selector = str(args[1]).strip()

    # Batch 8: третий аргумент — JSON-объект опций {"screenshot": bool, "full_page": bool}.
    options: dict = {}
    if len(args) == 3 and args[2] not in (None, ""):
        try:
            parsed_options = json.loads(str(args[2]))
        except (json.JSONDecodeError, TypeError):
            raise ValidationError(
                "Third argument must be a JSON object, e.g. '{\"screenshot\": true}'".replace("'", '"')
            ) from None
        if not isinstance(parsed_options, dict):
            raise ValidationError("browser_fetch options must be a JSON object")
        unknown = set(parsed_options) - BROWSER_FETCH_OPTION_KEYS
        if unknown:
            raise ValidationError(f"Unknown browser_fetch options: {sorted(unknown)}")
        for key in BROWSER_FETCH_OPTION_KEYS:
            if key in parsed_options and not isinstance(parsed_options[key], bool):
                raise ValidationError(f"Option '{key}' must be a boolean")
        options = parsed_options

    return [raw_url, wait_selector, options]


def _extract_title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        return re.sub(r"\s+", " ", match.group(1)).strip()
    return ""


def _extract_trackers(html: str) -> dict:
    ym_raw = re.findall(r"(?:yaCounter|ym\(\s*|counter/|watch/)(\d{6,10})\b", html, flags=re.IGNORECASE)
    ga_raw = re.findall(r"\b(UA-\d+-\d+|G-[A-Z0-9]{8,12})\b", html, flags=re.IGNORECASE)
    gtm_raw = re.findall(r"\b(GTM-[A-Z0-9]{5,10})\b", html, flags=re.IGNORECASE)

    return {
        "yandex_metrika": sorted(list(set(ym_raw))),
        "google_analytics": sorted(list(set(ga_raw))),
        "google_tag_manager": sorted(list(set(gtm_raw))),
    }


def _detect_challenge(html: str, title: str) -> bool:
    check_str = f"{title} {html[:5000]}".lower()
    return any(re.search(pat, check_str) for pat in CHALLENGE_PATTERNS)


def _strip_html(html: str, max_chars: int = 3500) -> str:
    text = re.sub(r"<(script|style|svg)[^>]*>.*?</\1>", " ", html, flags=re.IGNORECASE | re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_chars]


def _sanitize_host_for_path(hostname: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", hostname or "").strip("._-")[:80]
    return safe or "host"


def _enforce_screenshot_retention() -> dict:
    """Batch 8: автоочистка каталога скриншотов (age + суммарный размер + мусор)."""
    stats = {"removed_by_age": 0, "removed_by_size": 0, "removed_stale_tmp": 0}
    root = SCREENSHOT_DIR
    if not root.is_dir():
        return stats

    now_ts = time.time()
    cutoff = now_ts - SCREENSHOT_RETENTION_DAYS * 86400
    pngs: list[tuple[Path, os.stat_result]] = []
    for path in root.rglob("*"):
        try:
            if not path.is_file():
                continue
            st = path.stat()
        except OSError:
            continue
        if path.suffix == ".png":
            pngs.append((path, st))
        elif path.suffix == ".tmp" and st.st_mtime < now_ts - 3600:
            # осиротевшие tempfile.mkstemp-хвосты от прерванной записи
            try:
                path.unlink()
                stats["removed_stale_tmp"] += 1
            except OSError:
                pass

    keep: list[tuple[Path, os.stat_result]] = []
    for path, st in pngs:
        if st.st_mtime < cutoff:
            try:
                path.unlink()
                stats["removed_by_age"] += 1
            except OSError:
                pass
        else:
            keep.append((path, st))

    total = sum(st.st_size for _, st in keep)
    if total > SCREENSHOT_MAX_TOTAL_BYTES:
        for path, st in sorted(keep, key=lambda item: item[1].st_mtime):
            if total <= SCREENSHOT_MAX_TOTAL_BYTES:
                break
            try:
                path.unlink()
                total -= st.st_size
                stats["removed_by_size"] += 1
            except OSError:
                pass

    for day_dir in sorted(root.glob("*")):
        try:
            if day_dir.is_dir() and not any(day_dir.iterdir()):
                day_dir.rmdir()
        except OSError:
            pass

    return stats


def _save_screenshot(png: bytes, hostname: str) -> dict:
    """Атомарно кладёт PNG в <SCREENSHOT_DIR>/<YYYY-MM-DD>/<sha256[:12]>_<host>.png."""
    digest = hashlib.sha256(png).hexdigest()
    day_dir = SCREENSHOT_DIR / datetime.now(timezone.utc).strftime("%Y-%m-%d")
    day_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{digest[:12]}_{_sanitize_host_for_path(hostname)}.png"
    target = day_dir / filename
    # Batch 8.2: общий volume osint-uploads читают и другие uid (Hermes — 10000);
    # mkstemp даёт 0600 и mkdir — 0700/0755 по umask, поэтому права выставляются явно.
    day_dir.chmod(0o755)
    fd, tmp_path = tempfile.mkstemp(prefix=".shot_", suffix=".tmp", dir=str(day_dir))
    try:
        with os.fdopen(fd, "wb") as tmp_f:
            tmp_f.write(png)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    # best-effort: ошибка retention не должна терять только что снятый кадр
    try:
        _enforce_screenshot_retention()
    except Exception:
        pass
    return {
        "path": str(target.resolve()),
        "sha256": digest,
        "bytes": len(png),
    }


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if not args:
        return {"status": "error", "error": "No URL provided"}

    url = args[0]
    wait_selector = args[1] if len(args) > 1 else None
    options = args[2] if len(args) > 2 and isinstance(args[2], dict) else {}
    screenshot = bool(options.get("screenshot", False))
    full_page = bool(options.get("full_page", False))

    try:
        norm_url, _, _, public_ips = parse_and_validate_url(url)
    except ValidationError as exc:
        return {
            "status": "error",
            "url": url,
            "error": str(exc),
        }

    parsed = urllib.parse.urlsplit(norm_url)
    target_host = parsed.hostname or ""
    literal_ip = parse_literal(target_host) is not None

    launch_args = list(CHROMIUM_LAUNCH_ARGS)
    resolver_rules = ""
    pinning_applied = False

    if not literal_ip:
        resolver_rules = _host_resolver_rules(target_host, public_ips)
        if resolver_rules:
            launch_args.append(f"--host-resolver-rules={resolver_rules}")
            pinning_applied = True

    launch: dict = {
        "args": launch_args,
        # BR-04: TLS цели не верифицируется (у sidecar self-signed сертификаты).
        # В v2 это launch-опция, а не deprecated ?ignoreHTTPSErrors.
        "acceptInsecureCerts": True,
        "protocolTimeout": int((timeout + 5) * 1000),
        # SC-13: `stealth` принимается внутри `launch` (content.post.query.json),
        # а не как deprecated top-level shim-параметр ?stealth=true.
        "stealth": True,
    }

    payload: dict = {
        "url": norm_url,
        "gotoOptions": {
            "waitUntil": "domcontentloaded",
            "timeout": int(timeout * 1000),
        },
    }

    if wait_selector:
        # Browserless v2: waitForSelector — объект {selector, timeout}.
        payload["waitForSelector"] = {
            "selector": wait_selector,
            "timeout": 5000,
        }

    if screenshot:
        # Batch 8: PNG-режим идёт через /screenshot того же browserless с тем же
        # launch-контрактом (SSRF-валидация и host-resolver-rules уже выполнены выше).
        return _screenshot_request(
            url=url,
            norm_url=norm_url,
            target_host=target_host,
            launch=launch,
            payload=payload,
            full_page=full_page,
            timeout=timeout,
        )

    # SC-13: `launch` и `blockAds` — query-параметры v2 (см. content.post.query.json);
    # DEFAULT_BLOCK_ADS/DEFAULT_STEALTH в образе игнорируются (BR-01/BR-02).
    query = urllib.parse.urlencode(
        {
            "launch": json.dumps(launch, separators=(",", ":")),
            "blockAds": "true",
        }
    )
    endpoint = f"{BROWSER_API_URL.rstrip('/')}/content?{query}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "text/html",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout + 3) as resp:
            html = read_limited_response(resp, MAX_BROWSER_HTML_BYTES).decode("utf-8", errors="replace")

            # SC-20 analogue: browserless always answers 200 even when the target
            # returned 4xx/5xx — the real status is in the `X-Response-Code` header.
            raw_status = resp.headers.get("X-Response-Code")
            target_status: int | None
            try:
                target_status = int(raw_status) if raw_status is not None else None
            except ValueError:
                target_status = None

            title = _extract_title(html)
            is_challenge = _detect_challenge(html, title)
            trackers = _extract_trackers(html)
            text_preview = _strip_html(html)

            if is_challenge:
                overall = "blocked"
            elif target_status is not None and target_status >= 400:
                overall = "error"
            else:
                overall = "success"

            result = {
                "status": overall,
                "challenge_detected": is_challenge,
                "url": url,
                "pinned_ip": public_ips[0],
                "pinned_ips": public_ips,
                "pinning_applied": pinning_applied,
                "host_resolver_rules": resolver_rules or None,
                "tls_verification": "disabled",
                "http_status": target_status,
                "title": title,
                "trackers": trackers,
                "text_content": text_preview,
                "html_length": len(html),
            }
            # Batch 4: страницы блокировок (403 WAF/Cloudflare, 404, 500) остаются
            # диагностируемыми: `http_status`, `title` и фрагмент сырого HTML
            # не вырезаются вместе со статусом `error`/`blocked`.
            if overall != "success":
                result["html_preview"] = html[:MAX_ERROR_HTML_CHARS]
                result["html_preview_truncated"] = len(html) > MAX_ERROR_HTML_CHARS
            if overall == "error":
                result["error"] = f"Target responded HTTP {target_status}"
            return result

    except urllib.error.HTTPError as exc:
        body = exc.read(1024).decode("utf-8", errors="replace")
        return {
            "status": "error",
            "url": url,
            "error": f"Browser rendering HTTP {exc.code}: {body[:150]}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "url": url,
            "error": f"Browser fetch error: {type(exc).__name__}: {exc}",
        }


def _screenshot_request(
    *,
    url: str,
    norm_url: str,
    target_host: str,
    launch: dict,
    payload: dict,
    full_page: bool,
    timeout: int,
) -> dict:
    """Batch 8: PNG-снимок цели через browserless /screenshot.

    Запуск Chromium — с тем же launch-контрактом, что и /content (SC-13/BR-01..04):
    URL уже прошёл parse_and_validate_url, IP-пиннинг задан через
    --host-resolver-rules, так что screenshot-режим не даёт обхода SSRF-контроля.
    """
    shot_payload = dict(payload)
    if full_page:
        # Batch 8.1: browserless v2 — puppeteer-опции только внутри объекта
        # `options` в теле; top-level fullPage → 400, query width/height → 400.
        shot_payload["options"] = {"fullPage": True}

    # Batch 8.1: валидные query-параметры /screenshot в v2 — только launch и
    # blockAds (см. schema-проверку живого browserless: width/height/type → 400).
    query = urllib.parse.urlencode(
        {
            "launch": json.dumps(launch, separators=(",", ":")),
            "blockAds": "true",
        }
    )
    endpoint = f"{BROWSER_API_URL.rstrip('/')}/screenshot?{query}"

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(shot_payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "image/png",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout + 3) as resp:
            # Лимит размера: oversized PNG → ValueError до записи на диск.
            png = read_limited_response(resp, MAX_BROWSER_SCREENSHOT_BYTES)

            raw_status = resp.headers.get("X-Response-Code")
            target_status: int | None
            try:
                target_status = int(raw_status) if raw_status is not None else None
            except ValueError:
                target_status = None

            if not png.startswith(b"\x89PNG\r\n\x1a\n"):
                return {
                    "status": "error",
                    "url": url,
                    "http_status": target_status,
                    "error": "Browserless /screenshot did not return a PNG payload",
                }

            saved = _save_screenshot(png, target_host)

            # Batch 11: метаданные момента съёмки и итоговый URL после редиректов.
            # browserless может вернуть итоговый адрес в заголовке ответа;
            # если редиректов не было (или заголовка нет) — исходный url.
            captured_at_utc = datetime.now(timezone.utc).isoformat()
            final_url = resp.headers.get("X-Final-Url") or resp.headers.get("X-FinalURL") or norm_url

            if target_status is not None and target_status >= 400:
                overall = "error"
            else:
                overall = "success"

            result = {
                "status": overall,
                "mode": "screenshot",
                "url": url,
                "final_url": final_url,
                "captured_at_utc": captured_at_utc,
                "http_status": target_status,
                "screenshot_path": saved["path"],
                "screenshot_sha256": saved["sha256"],
                "screenshot_bytes": saved["bytes"],
                "screenshot_full_page": full_page,
                "viewport": (
                    {"width": size[0], "height": size[1]}
                    if (size := _png_ihdr_size(png))
                    else {"width": None, "height": None}
                ),
                "artifact_note": (
                    "PNG лежит в общем volume osint-uploads: в контейнере scanner "
                    "/opt/data/uploads/screenshots/..., у Hermes — /opt/data/uploads/screenshots/... "
                    "(тот же путь). В ответе намеренно только метаданные, без base64."
                ),
            }
            if overall == "error":
                result["error"] = f"Target responded HTTP {target_status}"
            return result

    except urllib.error.HTTPError as exc:
        body = exc.read(1024).decode("utf-8", errors="replace")
        return {
            "status": "error",
            "url": url,
            "error": f"Browser screenshot HTTP {exc.code}: {body[:150]}",
        }
    except Exception as exc:
        return {
            "status": "error",
            "url": url,
            "error": f"Browser screenshot error: {type(exc).__name__}: {exc}",
        }
