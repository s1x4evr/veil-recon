#!/usr/bin/env python3
"""Safe headless browser scraper using Browserless sidecar API."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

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
)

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
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: browser_fetch <url> [wait_selector]")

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
    if len(args) == 2 and args[1]:
        wait_selector = str(args[1]).strip()

    return [raw_url, wait_selector]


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


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if not args:
        return {"status": "error", "error": "No URL provided"}

    url = args[0]
    wait_selector = args[1] if len(args) > 1 else None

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
