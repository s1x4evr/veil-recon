#!/usr/bin/env python3

"""Safe Certificate Transparency (CT logs) OSINT wrapper with fallback providers."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import (
    ValidationError,
    validate_dns_name,
)

DEFAULT_TIMEOUT = 30
DEFAULT_CACHE_TTL = 21600  # 6h
MAX_CT_NAMES = 2000
MAX_CT_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MB
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"


def _extract_no_cache(args: list) -> bool:
    return any(str(item).strip().lower() in {"--no-cache", "no-cache", "nocache"} for item in args)


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: crtsh <domain> [--no-cache]")

    no_cache = _extract_no_cache(args)
    clean_args = [
        str(item).strip()
        for item in args
        if str(item).strip() and str(item).strip().lower() not in {"--no-cache", "no-cache", "nocache"}
    ]

    if len(clean_args) != 1:
        raise ValidationError("Usage: crtsh <domain> [--no-cache]")

    domain = validate_dns_name(clean_args[0])
    return [domain, no_cache]


def _fetch_certspotter(domain: str, timeout: int) -> set[str]:
    """Fetch DNS names from CertSpotter free API."""
    url = f"https://api.certspotter.com/v1/issuances?domain={urllib.parse.quote(domain)}&include_subdomains=true&expand=dns_names"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    names: set[str] = set()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(read_limited_response(resp, MAX_CT_RESPONSE_BYTES).decode("utf-8"))
        for item in data:
            for dns_name in item.get("dns_names", []):
                cleaned = dns_name.strip().lower()
                if cleaned and not cleaned.startswith("*."):
                    names.add(cleaned)
    return names


def _fetch_crtsh(domain: str, timeout: int) -> set[str]:
    """Fetch DNS names from crt.sh."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    names: set[str] = set()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(read_limited_response(resp, MAX_CT_RESPONSE_BYTES).decode("utf-8"))
        for item in data:
            name_value = item.get("name_value", "")
            for sub in name_value.split("\n"):
                cleaned = sub.strip().lower()
                if cleaned and not cleaned.startswith("*."):
                    names.add(cleaned)
    return names


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]
    no_cache = bool(args[1]) if len(args) > 1 else False

    cache_ttl = get_tool_cache_ttl("crtsh", DEFAULT_CACHE_TTL)
    # Ключ кэша — нормализованный домен (strip/lower/trim trailing dot): регистр
    # и хвостовая точка не должны плодить дубли записей.
    norm_domain = domain.strip().lower().rstrip(".")
    cache_key = f"domain:{norm_domain}"

    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("crtsh", cache_key)
        if cached is not None:
            return cached

    discovered_names: set[str] = set()
    used_provider = None
    errors: list[str] = []

    try:
        discovered_names = _fetch_certspotter(domain, timeout=min(timeout, 15))
        used_provider = "certspotter"
    except Exception as exc:
        errors.append(f"certspotter: {exc}")

    if not discovered_names:
        try:
            crt_names = _fetch_crtsh(domain, timeout=min(timeout, 15))
            discovered_names.update(crt_names)
            used_provider = "crt.sh" if not used_provider else f"{used_provider}+crt.sh"
        except Exception as exc:
            errors.append(f"crt.sh: {exc}")

    if not discovered_names and errors:
        return {
            "domain": domain,
            "status": "error",
            "error": " | ".join(errors),
            "names": [],
            "provider": None,
        }

    sorted_names = sorted(list(discovered_names))
    truncated = len(sorted_names) > MAX_CT_NAMES
    returned_names = sorted_names[:MAX_CT_NAMES]

    res = {
        "domain": domain,
        "provider": used_provider or "none",
        "count": len(sorted_names),
        "returned_count": len(returned_names),
        "truncated": truncated,
        "names": returned_names,
        "status": "success",
    }

    # В api_cache попадают только успешные ответы: ошибки апстрима (status=error)
    # и деградированные выборки не кэшируются.
    if cache_ttl > 0 and res["status"] == "success" and res["provider"]:
        set_cached_response("crtsh", cache_key, norm_domain, res, cache_ttl)

    return res
