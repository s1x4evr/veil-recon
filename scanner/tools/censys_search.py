#!/usr/bin/env python3
"""Passive search via Censys Platform API v3 (Global Search Query) with SQLite TTL cache."""

from __future__ import annotations

import hashlib
import json
import os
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
FREE_TIER_HINT = (
    "Censys Global Search API requires a paid plan with CENSYS_ORGANIZATION_ID; "
    "use censys_view for single-host lookups on Free tier."
)


def _resolve_org_id() -> str:
    """CENSYS_ORGANIZATION_ID (или CENSYS_ORG_ID) — непустая строка или ''."""
    for var in ("CENSYS_ORGANIZATION_ID", "CENSYS_ORG_ID"):
        val = os.getenv(var, "").strip()
        if val:
            return val
    return ""


def _extract_error_detail(exc: urllib.error.HTTPError) -> str | None:
    """Достать detail/message/error из JSON-тела HTTPError (ограниченно, 4KB)."""
    try:
        raw = exc.read(4096).decode("utf-8", "replace")
    except Exception:
        return None
    if not raw:
        return None
    try:
        body = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(body, dict):
        for key in ("detail", "message", "error"):
            val = body.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return None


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

    headers = {
        "Authorization": auth_header,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
    }
    org_id = _resolve_org_id()
    if org_id:
        headers["X-Organization-ID"] = org_id

    req = urllib.request.Request(
        SEARCH_URL,
        data=payload,
        headers=headers,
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
                results.append(
                    {
                        "ip": resource.get("ip"),
                        "name": resource.get("name"),
                        "autonomous_system": resource.get("autonomous_system", {}),
                        "location": resource.get("location", {}),
                    }
                )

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
        detail = _extract_error_detail(exc)
        error_msg = f"HTTP {exc.code}: {exc.reason}"
        if detail:
            error_msg = f"{error_msg} — {detail}"
        result = {"status": "error", "query": query, "error": error_msg}
        lowered_detail = detail.lower() if detail else ""
        if exc.code == 403 and ("organization id" in lowered_detail or "free users" in lowered_detail):
            result["hint"] = FREE_TIER_HINT
        return result
    except Exception as exc:
        refund("censys", cost=COST_PER_QUERY)
        return {"status": "error", "query": query, "error": f"{type(exc).__name__}: {exc}"}
