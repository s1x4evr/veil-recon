#!/usr/bin/env python3
"""Deterministic extractor for web artifacts, trackers, CMS signals, and schemas."""

from __future__ import annotations

import http.client
import io
import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
from bs4 import BeautifulSoup  # type: ignore[import-not-found]

from wrappers.common import PinnedHTTPSConnection, order_pins
from wrappers.validation import ValidationError, parse_and_validate_url

DEFAULT_TIMEOUT = 15
MAX_BODY_SIZE = 2 * 1024 * 1024  # 2 MB
MAX_REDIRECTS = 3
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)


def _host_header(hostname: str, port: int, scheme: str) -> str:
    """Host по RFC 7230: порт указывается только если он не дефолтный для схемы."""
    default_port = 443 if scheme == "https" else 80
    return f"{hostname}:{port}" if port != default_port else hostname


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: html_artifacts <url>")
    url = str(args[0]).strip()

    # HA-04: явная схема сохраняется как есть: http:// НЕ поднимается в https://
    # (схема меняется только при реальном редиректе от сервера). Голый хост
    # трактуется как https://, регистр схемы нормализуется, чтобы HTTP://example
    # не превращался в «https://HTTP://example».
    scheme_match = re.match(r"^(https?)://(.*)$", url, re.IGNORECASE | re.DOTALL)
    if scheme_match:
        url = f"{scheme_match.group(1).lower()}://{scheme_match.group(2)}"
    else:
        url = f"https://{url}"

    norm_url, _, _, _ = parse_and_validate_url(url)
    return [norm_url]


def extract_from_html(html: str, base_url: str = "") -> dict:
    soup = BeautifulSoup(html, "html.parser")
    raw_text = html

    # 1. Трекеры и аналитика (Primary Anchors)
    metrika_ids = list(
        set(re.findall(r"(?:ym\(\s*|mc\.yandex\.ru/(?:watch|metrika/tag\.js\?id=))(\d{7,10})", raw_text))
    )
    ga_gtm_ids = list(set(re.findall(r"\b(G-[A-Z0-9]+|UA-\d+-\d+|GTM-[A-Z0-9]+)\b", raw_text)))
    vk_pixels = list(set(re.findall(r"VK\.Retargeting\.Init\(['\"]([A-Za-z0-9_-]+)['\"]\)", raw_text)))
    telegram_links = list(set(re.findall(r"https?://t\.me/([A-Za-z0-9_]+)", raw_text)))

    # 2. CMS-сигналы и фреймворки
    cms_signals = {}

    # Drupal detection
    drupal_hints = []
    if "advagg_" in raw_text or "/sites/default/files/" in raw_text:
        drupal_hints.append("Drupal AdvAgg static paths (/sites/default/files/)")
    body_class = soup.body.get("class") if soup.body else None
    body_classes = " ".join(body_class) if isinstance(body_class, list) else str(body_class or "")
    if re.search(r"\b(page-node|node-type-|not-logged-in)\b", body_classes):
        drupal_hints.append(f"Drupal body classes ({body_classes[:80]}...)")
    if "Drupal.settings" in raw_text:
        drupal_hints.append("Drupal.settings JS object")
    if drupal_hints:
        cms_signals["Drupal"] = drupal_hints

    # Bitrix detection
    bitrix_hints = []
    if "/bitrix/templates/" in raw_text or "/bitrix/js/" in raw_text:
        themes = set(re.findall(r"/bitrix/templates/([a-zA-Z0-9_]+)/", raw_text))
        bitrix_hints.append(f"Bitrix template static files: {list(themes)}")
    if "/upload/CNext/" in raw_text:
        bitrix_hints.append("Aspro CNext asset directory (/upload/CNext/)")
    if "bitrix_sessid" in raw_text:
        bitrix_hints.append("bitrix_sessid token")
    if bitrix_hints:
        cms_signals["1C-Bitrix"] = bitrix_hints

    # Meta generator
    gen_tag = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    gen_content = gen_tag.get("content") if gen_tag else None
    generator = str(gen_content).strip() if gen_content else None

    # 3. Контакты и Schema.org
    emails = list(set(re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", raw_text)))
    phones = list(set(re.findall(r"(?:\+7|8)[\s\-(]?\d{3}[\s\-)]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}", raw_text)))

    schemas = []
    for s in soup.find_all("script", attrs={"type": "application/ld+json"}):
        try:
            if s.string:
                schemas.append(json.loads(s.string))
        except Exception:
            pass

    # 4. Формы (куда уходят данные)
    forms = []
    for f in soup.find_all("form"):
        forms.append(
            {
                "action": str(f.get("action") or ""),
                "method": str(f.get("method") or "GET").upper(),
                "inputs": [inp.get("name") for inp in f.find_all("input") if inp.get("name")],
            }
        )

    return {
        "status": "success",
        "primary_anchors": {
            "yandex_metrika": metrika_ids,
            "google_analytics": ga_gtm_ids,
            "vk_pixel": vk_pixels,
            "telegram_channels": telegram_links,
        },
        "cms_attribution": {
            "meta_generator": generator,
            "signals": cms_signals,
            "verdict": "Hybrid (Drupal core + Bitrix theme)"
            if "Drupal" in cms_signals and "1C-Bitrix" in cms_signals
            else list(cms_signals.keys()),
        },
        "extracted_entities": {"phones": phones[:5], "emails": emails[:5], "forms": forms[:5], "schema_org": schemas},
    }


def _fetch_pinned(
    url: str,
    timeout: int,
    insecure: bool = False,
) -> tuple[str, str, str | None]:
    norm_url, hostname, port, public_ips = parse_and_validate_url(url)
    # HA-01: pin выбирается с приоритетом IPv4 — при отсутствии IPv6-egress
    # AAAA-пин даёт мгновенный отказ, который читается как «сайт лежит».
    ordered = order_pins(public_ips)
    if not ordered:
        raise ValidationError("Host has no validated public IP addresses")

    parsed = urllib.parse.urlsplit(norm_url)
    scheme = parsed.scheme.lower()
    target_ip = ordered[0]
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        # HA-03: Host и SNI несут настоящее имя хоста, хотя TCP-соединение
        # идёт на pinned IP — иначе виртуальный хост не может выбрать сертификат.
        "Host": _host_header(hostname, port, scheme),
        "Connection": "close",
    }

    if scheme == "https":
        ctx = ssl.create_default_context()
        # HA-03: сертификат сверяется с hostname (а не с IP-литералом), поэтому
        # check_hostname остаётся включённым; insecure-проход отключает только
        # проверку цепочки (HA-02), но не SNI.
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = PinnedHTTPSConnection(hostname, port, pinned_ip=target_ip, timeout=timeout, context=ctx)
    else:
        literal = f"[{target_ip}]" if ipaddress.ip_address(target_ip).version == 6 else target_ip
        conn = http.client.HTTPConnection(literal, port, timeout=timeout)

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        reason = resp.reason or ""
        location = resp.getheader("Location")
        content_type = resp.getheader("Content-Type", "")
        headers_map = resp.headers
        raw_body = resp.read(MAX_BODY_SIZE)
    finally:
        conn.close()

    # Схема меняется только здесь — по реальному 3xx от сервера.
    if 300 <= status < 400:
        if location:
            return "", "", urllib.parse.urljoin(norm_url, location)
        raise urllib.error.HTTPError(norm_url, status, reason, headers_map, io.BytesIO(raw_body))

    if status >= 400:
        raise urllib.error.HTTPError(norm_url, status, reason, headers_map, io.BytesIO(raw_body))

    return raw_body.decode("utf-8", errors="ignore"), content_type, None


def _tls_verification_error(exc: Exception) -> str | None:
    """HA-02: причина, если ошибка вызвана проверкой сертификата, иначе None."""
    candidates = [exc, getattr(exc, "reason", None)]
    for candidate in candidates:
        if isinstance(candidate, ssl.SSLCertVerificationError):
            message = (
                getattr(candidate, "verify_message", None)
                or getattr(candidate, "reason", None)
                or candidate.strerror
                or str(candidate)
            )
            return str(message)
        if isinstance(candidate, ssl.SSLError):
            text = str(candidate)
            if "certificate" in text.lower() or "CERT_" in text.upper():
                return text
    return None


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    current_url = args[0]
    insecure = False
    tls_verified = True
    tls_error: str | None = None

    try:
        for _ in range(MAX_REDIRECTS + 1):
            try:
                raw, content_type, redirect_url = _fetch_pinned(current_url, timeout=timeout, insecure=insecure)
            except (ssl.SSLError, urllib.error.URLError) as tls_exc:
                reason = _tls_verification_error(tls_exc) if not insecure else None
                if reason is None:
                    raise
                # HA-02: self-signed / просроченный сертификат — контент всё
                # равно забирается, но результат помечается tls_verified: false.
                # SSRF-валидация и IP-pinning при этом не ослабляются.
                insecure = True
                tls_verified = False
                tls_error = reason
                continue

            if redirect_url:
                current_url = redirect_url
                continue

            res = extract_from_html(raw, base_url=current_url)
            res["status"] = "success"
            res["target_url"] = current_url
            res["content_type"] = content_type
            res["tls_verified"] = tls_verified
            res["tls_error"] = tls_error
            return res

        return {
            "status": "error",
            "target_url": current_url,
            "error": f"Exceeded maximum redirect limit ({MAX_REDIRECTS})",
            "tls_verified": tls_verified,
        }
    except ValidationError as exc:
        return {"status": "error", "target_url": current_url, "error": str(exc), "tls_verified": tls_verified}
    except urllib.error.HTTPError as exc:
        return {
            "status": "error",
            "target_url": current_url,
            "error": f"HTTP {exc.code}: {exc.reason}",
            "tls_verified": tls_verified,
        }
    except Exception as exc:
        return {"status": "error", "target_url": current_url, "error": str(exc), "tls_verified": tls_verified}
