#!/usr/bin/env python3
"""Passive host lookup via Censys Platform API v3 (Global Asset Host View) with SQLite TTL cache."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.quotas import check_and_deduct, refund
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import ValidationError, check_target, validate_ip_literal

DEFAULT_TIMEOUT = 15
DEFAULT_CACHE_TTL = 604800  # 7 days
API_URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"
COST_PER_QUERY = 1


def get_auth_header() -> str:
    """Resolve authentication header for Censys Platform API v3."""
    api_token = os.getenv("CENSYS_API_TOKEN", "").strip()
    if not api_token:
        raw_secret = os.getenv("CENSYS_API_SECRET", "").strip()
        if raw_secret.startswith("censys_"):
            api_token = raw_secret

    if api_token:
        return f"Bearer {api_token}"

    raise ValidationError(
        "Censys API token missing. Set CENSYS_API_TOKEN in environment (starts with censys_)."
    )


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: censys_view <ip_or_domain> [--no-cache]")

    no_cache = False
    clean_args = []
    for item in args:
        val = str(item).strip()
        if val.lower() in {"--no-cache", "nocache", "no-cache"}:
            no_cache = True
        elif val:
            clean_args.append(val)

    if len(clean_args) != 1:
        raise ValidationError("Usage: censys_view <ip_or_domain> [--no-cache]")

    get_auth_header()

    target = (
        clean_args[0]
        .replace("https://", "")
        .replace("http://", "")
        .split("/")[0]
        .split(":")[0]
    )

    if not target:
        raise ValidationError("Target is empty")

    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target
    target_ip = validate_ip_literal(raw_ip)

    return [target, target_ip, no_cache]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    raw_target, target_ip = args[0], args[1]
    no_cache = bool(args[2]) if len(args) > 2 else False

    cache_ttl = get_tool_cache_ttl("censys_view", DEFAULT_CACHE_TTL)
    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("censys_view", target_ip)
        if cached is not None:
            cached["target"] = raw_target
            return cached

    try:
        auth_header = get_auth_header()
    except ValidationError as exc:
        return {"status": "error", "target": raw_target, "error": str(exc)}

    req = urllib.request.Request(
        API_URL.format(ip=urllib.parse.quote(target_ip, safe="")),
        headers={
            "Authorization": auth_header,
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        },
    )

    allowed, quota_info = check_and_deduct("censys", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "target": raw_target,
            "ip": target_ip,
            "error": "Censys monthly budget exhausted (100 credits/month).",
            "quota_info": quota_info,
        }

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8")).get("result", {}).get("resource", {})

            services = [
                {
                    "port": s.get("port"),
                    "protocol": s.get("protocol"),
                    "transport_protocol": s.get("transport_protocol"),
                }
                for s in data.get("services", [])
            ]

            dns_info = data.get("dns", {})
            co_hosted_domains = dns_info.get("names", [])

            result = {
                "status": "success",
                "target": raw_target,
                "ip": target_ip,
                "services": services,
                "co_hosted_domains": co_hosted_domains[:50],
                "location": data.get("location", {}),
                "autonomous_system": data.get("autonomous_system", {}),
                "quota_info": quota_info,
                "source": "censys_platform_v3",
            }
            if cache_ttl > 0:
                set_cached_response("censys_view", target_ip, target_ip, result, cache_ttl)
            return result

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            not_found = {
                "status": "success",
                "target": raw_target,
                "ip": target_ip,
                "services": [],
                "message": "Host not indexed in Censys database",
                "quota_info": quota_info,
                "note": "The budget was already deducted before the API call.",
                "source": "censys_platform_v3",
            }
            if cache_ttl > 0:
                set_cached_response("censys_view", target_ip, target_ip, not_found, min(cache_ttl, 86400))
            return not_found

        refund("censys", cost=COST_PER_QUERY)
        if exc.code == 401:
            return {
                "status": "error",
                "target": raw_target,
                "error": "HTTP 401 Unauthorized: Invalid or revoked Censys token.",
            }

        if exc.code == 429:
            return {
                "status": "error",
                "target": raw_target,
                "error": "HTTP 429 Rate Limit: Censys API quota exhausted.",
            }

        return {
            "status": "error",
            "target": raw_target,
            "error": f"HTTP {exc.code}: {exc.reason}",
        }

    except Exception as exc:
        refund("censys", cost=COST_PER_QUERY)
        return {"status": "error", "target": raw_target, "error": f"{type(exc).__name__}: {exc}"}