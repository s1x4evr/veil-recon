#!/usr/bin/env python3
"""Passive host reconnaissance using free Shodan InternetDB API with SQLite TTL cache."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import ValidationError, check_target, validate_ip_literal

DEFAULT_TIMEOUT = 10
DEFAULT_CACHE_TTL = 86400  # 24h
INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"


def validate(args: list) -> list:
    """Validate target IP or domain."""
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: shodan_ip <ip_or_domain> [--no-cache]")

    no_cache = False
    clean_args = []
    for item in args:
        val = str(item).strip()
        if val.lower() in {"--no-cache", "nocache", "no-cache"}:
            no_cache = True
        elif val:
            clean_args.append(val)

    if len(clean_args) != 1:
        raise ValidationError("Usage: shodan_ip <ip_or_domain> [--no-cache]")

    target = clean_args[0]
    target_clean = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    ok, resolved_ips, error = check_target(target_clean)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target_clean
    target_ip = validate_ip_literal(raw_ip)

    return [target_clean, target_ip, no_cache]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_raw, target_ip = args[0], args[1]
    no_cache = bool(args[2]) if len(args) > 2 else False

    cache_ttl = get_tool_cache_ttl("shodan_ip", DEFAULT_CACHE_TTL)
    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("shodan_ip", target_ip)
        if cached is not None:
            cached["target_query"] = target_raw
            return cached

    req_url = INTERNETDB_URL.format(ip=urllib.parse.quote(target_ip, safe=""))
    headers = {
        "User-Agent": "Defensive-Audit-Framework/1.0",
        "Accept": "application/json",
    }

    req = urllib.request.Request(req_url, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.status == 200:
                payload = json.loads(read_limited_response(response).decode("utf-8"))
                result = {
                    "status": "success",
                    "target_query": target_raw,
                    "ip": target_ip,
                    "open_ports": sorted(payload.get("ports", [])),
                    "cpes": payload.get("cpes", []),
                    "hostnames": payload.get("hostnames", []),
                    "tags": payload.get("tags", []),
                    "vulns": payload.get("vulns", []),
                    "ports_count": len(payload.get("ports", [])),
                    "source": "shodan_internetdb",
                }
                if cache_ttl > 0:
                    set_cached_response("shodan_ip", target_ip, target_ip, result, cache_ttl)
                return result
            return {"status": "error", "error": f"Unexpected HTTP status {response.status}"}

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            not_found = {
                "status": "success",
                "target_query": target_raw,
                "ip": target_ip,
                "open_ports": [],
                "cpes": [],
                "hostnames": [],
                "tags": [],
                "vulns": [],
                "ports_count": 0,
                "message": "No records found in Shodan InternetDB for this IP",
                "source": "shodan_internetdb",
            }
            if cache_ttl > 0:
                set_cached_response("shodan_ip", target_ip, target_ip, not_found, min(cache_ttl, 21600))
            return not_found
        return {"status": "error", "error": f"HTTP Error {exc.code}: {exc.reason}"}

    except urllib.error.URLError as exc:
        return {"status": "error", "error": f"Connection error: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}