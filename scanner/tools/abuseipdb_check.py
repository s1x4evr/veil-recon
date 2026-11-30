#!/usr/bin/env python3
"""Check IP reputation and malicious activity reports via AbuseIPDB API with SQLite TTL cache."""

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

DEFAULT_TIMEOUT = 10
DEFAULT_CACHE_TTL = 43200  # 12h
API_URL = "https://api.abuseipdb.com/api/v2/check"
COST_PER_QUERY = 1


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: abuseipdb_check <ip_or_domain> [--no-cache]")

    no_cache = False
    clean_args = []
    for item in args:
        val = str(item).strip()
        if val.lower() in {"--no-cache", "nocache", "no-cache"}:
            no_cache = True
        elif val:
            clean_args.append(val)

    if len(clean_args) != 1:
        raise ValidationError("Usage: abuseipdb_check <ip_or_domain> [--no-cache]")

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        raise ValidationError("ABUSEIPDB_API_KEY environment variable is missing.")

    target = clean_args[0].replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target
    target_ip = validate_ip_literal(raw_ip)

    return [target, target_ip, no_cache]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    raw_target, target_ip = args[0], args[1]
    no_cache = bool(args[2]) if len(args) > 2 else False

    cache_ttl = get_tool_cache_ttl("abuseipdb_check", DEFAULT_CACHE_TTL)
    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("abuseipdb_check", target_ip)
        if cached is not None:
            cached["target"] = raw_target
            return cached

    allowed, quota_info = check_and_deduct("abuseipdb", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "target": raw_target,
            "ip": target_ip,
            "error": "AbuseIPDB daily query limit exhausted (1000 queries/day).",
            "quota_info": quota_info,
        }

    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    params = urllib.parse.urlencode({"ipAddress": target_ip, "maxAgeInDays": "90", "verbose": ""})
    req = urllib.request.Request(
        f"{API_URL}?{params}",
        headers={
            "Key": api_key,
            "Accept": "application/json",
            "User-Agent": "ScannerSecurityResearch/2.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8")).get("data", {})
            score = data.get("abuseConfidenceScore", 0)

            result = {
                "status": "success",
                "target": raw_target,
                "ip": target_ip,
                "abuse_score": score,
                "is_malicious": score > 20,
                "total_reports": data.get("totalReports", 0),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "country": data.get("countryCode"),
                "quota_info": quota_info,
                "source": "abuseipdb",
            }
            if cache_ttl > 0:
                set_cached_response("abuseipdb_check", target_ip, target_ip, result, cache_ttl)
            return result
    except urllib.error.HTTPError as exc:
        updated_quota = refund("abuseipdb", cost=COST_PER_QUERY)
        return {
            "status": "error",
            "target": raw_target,
            "error": f"AbuseIPDB API HTTP {exc.code}: {exc.reason}",
            "quota_info": updated_quota or quota_info,
        }
    except Exception as exc:
        updated_quota = refund("abuseipdb", cost=COST_PER_QUERY)
        return {
            "status": "error",
            "target": raw_target,
            "error": f"{type(exc).__name__}: {exc}",
            "quota_info": updated_quota or quota_info,
        }