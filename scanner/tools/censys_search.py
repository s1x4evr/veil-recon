#!/usr/bin/env python3
"""Passive search via Censys Platform API v3 (Global Search Query) with SQLite TTL cache."""

from __future__ import annotations

import hashlib
import json
import urllib.error
import urllib.request

from tools.censys_view import get_auth_header
from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.quotas import check_and_deduct, refund
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import ValidationError

DEFAULT_TIMEOUT = 15
DEFAULT_CACHE_TTL = 86400  # 24h
SEARCH_URL = "https://api.platform.censys.io/v3/global/search/query"
COST_PER_QUERY = 1


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: censys_search <query_string> [--no-cache]")

    no_cache = False
    clean_args = []
    for item in args:
        val = str(item).strip()
        if val.lower() in {"--no-cache", "nocache", "no-cache"}:
            no_cache = True
        elif val:
            clean_args.append(val)

    if len(clean_args) != 1:
        raise ValidationError("Usage: censys_search <query_string> [--no-cache]")

    get_auth_header()
    return [clean_args[0], no_cache]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    query = args[0]
    no_cache = bool(args[1]) if len(args) > 1 else False

    cache_ttl = get_tool_cache_ttl("censys_search", DEFAULT_CACHE_TTL)
    query_hash = hashlib.sha256(query.encode("utf-8")).hexdigest()[:32]
    cache_key = f"query:{query_hash}"

    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("censys_search", cache_key)
        if cached is not None:
            return cached

    try:
        auth_header = get_auth_header()
    except ValidationError as exc:
        return {"status": "error", "query": query, "error": str(exc)}

    payload = json.dumps({"query": query, "page_size": 20}).encode("utf-8")

    req = urllib.request.Request(
        SEARCH_URL,
        data=payload,
        headers={
            "Authorization": auth_header,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        },
    )

    allowed, quota_info = check_and_deduct("censys", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "query": query,
            "error": "Censys monthly budget exhausted (100 credits/month).",
            "quota_info": quota_info,
        }

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8")).get("result", {})

            hits = data.get("hits", [])
            total = data.get("total_hits", len(hits))

            results = []
            for item in hits:
                resource = item.get("resource", {})
                results.append({
                    "ip": resource.get("ip"),
                    "name": resource.get("name"),
                    "autonomous_system": resource.get("autonomous_system", {}),
                    "location": resource.get("location", {}),
                })

            res_payload = {
                "status": "success",
                "query": query,
                "total": total,
                "results": results,
                "quota_info": quota_info,
                "source": "censys_platform_v3",
            }
            if cache_ttl > 0:
                set_cached_response("censys_search", cache_key, query[:120], res_payload, cache_ttl)
            return res_payload

    except urllib.error.HTTPError as exc:
        refund("censys", cost=COST_PER_QUERY)
        return {
            "status": "error",
            "query": query,
            "error": f"HTTP {exc.code}: {exc.reason}",
        }
    except Exception as exc:
        refund("censys", cost=COST_PER_QUERY)
        return {"status": "error", "query": query, "error": f"{type(exc).__name__}: {exc}"}