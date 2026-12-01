#!/usr/bin/env python3
"""Deterministic extractor for web artifacts, trackers, CMS signals, and schemas."""

from __future__ import annotations

import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from bs4 import BeautifulSoup  # type: ignore[import-not-found]

from wrappers.validation import ValidationError, parse_and_validate_url

DEFAULT_TIMEOUT = 15
MAX_BODY_SIZE = 2 * 1024 * 1024  # 2 MB
MAX_REDIRECTS = 3
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"


def _pin_url(url: str, target_ip: str) -> tuple[str, str]:
    parsed = urllib.parse.urlsplit(url)
    host_header = parsed.netloc
    ip_obj = ipaddress.ip_address(target_ip)
    ip_host = f"[{target_ip}]" if ip_obj.version == 6 else target_ip
    pinned_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urllib.parse.urlunsplit(
        (parsed.scheme, pinned_netloc, parsed.path, parsed.query, parsed.fragment)
    )
    return pinned_url, host_header


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: html_artifacts <url>")
    url = str(args[0]).strip()
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    norm_url, _, _, _ = parse_and_validate_url(url)
    return [norm_url]


def extract_from_html(html: str, base_url: str = "") -> dict:
    soup = BeautifulSoup(html, "html.parser")
    raw_text = html

    # 1. Трекеры и аналитика (Primary Anchors)
    metrika_ids = list(set(re.findall(r"(?:ym\(\s*|mc\.yandex\.ru/(?:watch|metrika/tag\.js\?id=))(\d{7,10})", raw_text)))
    ga_gtm_ids = list(set(re.findall(r"\b(G-[A-Z0-9]+|UA-\d+-\d+|GTM-[A-Z0-9]+)\b", raw_text)))
    vk_pixels = list(set(re.findall(r"VK\.Retargeting\.Init\(['\"]([A-Za-z0-9_-]+)['\"]\)", raw_text)))
    telegram_links = list(set(re.findall(r"https?://t\.me/([A-Za-z0-9_]+)", raw_text)))

    # 2. CMS-сигналы и фреймворки
    cms_signals = {}

    # Drupal detection
    drupal_hints = []
    if "advagg_" in raw_text or "/sites/default/files/" in raw_text:
        drupal_hints.append("Drupal AdvAgg static paths (/sites/default/files/)")
    body_classes = " ".join(soup.body.get("class", [])) if soup.body else ""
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
    generator = gen_tag.get("content", "").strip() if gen_tag else None

    # 3. Контакты и Schema.org
    emails = list(set(re.findall(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", raw_text)))
    phones = list(set(re.findall(r"(?:\+7|8)[\s\-(]?\d{3}[\s\-)]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}", raw_text)))

    schemas = []
    for s in soup.find_all("script", attrs={"type": "application/ld+json"}):
        try:
            schemas.append(json.loads(s.string))
        except Exception:
            pass

    # 4. Формы (куда уходят данные)
    forms = []
    for f in soup.find_all("form"):
        forms.append({
            "action": f.get("action", ""),
            "method": f.get("method", "GET").upper(),
            "inputs": [inp.get("name") for inp in f.find_all("input") if inp.get("name")]
        })

    return {
        "status": "success",
        "primary_anchors": {
            "yandex_metrika": metrika_ids,
            "google_analytics": ga_gtm_ids,
            "vk_pixel": vk_pixels,
            "telegram_channels": telegram_links
        },
        "cms_attribution": {
            "meta_generator": generator,
            "signals": cms_signals,
            "verdict": "Hybrid (Drupal core + Bitrix theme)" if "Drupal" in cms_signals and "1C-Bitrix" in cms_signals else list(cms_signals.keys())
        },
        "extracted_entities": {
            "phones": phones[:5],
            "emails": emails[:5],
            "forms": forms[:5],
            "schema_org": schemas
        }
    }


class _StopRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch_pinned(url: str, timeout: int) -> tuple[str, str, str | None]:
    norm_url, _, _, public_ips = parse_and_validate_url(url)
    pinned_url, host_header = _pin_url(norm_url, public_ips[0])

    req = urllib.request.Request(
        pinned_url,
        headers={
            "User-Agent": USER_AGENT,
            "Host": host_header,
        },
    )
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    opener = urllib.request.build_opener(_StopRedirect, urllib.request.HTTPSHandler(context=ctx))

    try:
        with opener.open(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            raw = resp.read(MAX_BODY_SIZE).decode("utf-8", errors="ignore")
            return raw, content_type, None
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            location = exc.headers.get("Location")
            if location:
                return "", "", urllib.parse.urljoin(norm_url, location)
        raise


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    current_url = args[0]

    try:
        for _ in range(MAX_REDIRECTS + 1):
            raw, content_type, redirect_url = _fetch_pinned(current_url, timeout=timeout)
            if redirect_url:
                current_url = redirect_url
                continue

            res = extract_from_html(raw, base_url=current_url)
            res["status"] = "success"
            res["target_url"] = current_url
            res["content_type"] = content_type
            return res

        return {
            "status": "error",
            "target_url": current_url,
            "error": f"Exceeded maximum redirect limit ({MAX_REDIRECTS})",
        }
    except ValidationError as exc:
        return {"status": "error", "target_url": current_url, "error": str(exc)}
    except urllib.error.HTTPError as exc:
        return {"status": "error", "target_url": current_url, "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "target_url": current_url, "error": str(exc)}