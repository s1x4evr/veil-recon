#!/usr/bin/env python3
"""Passive threat intelligence, passive DNS and IoC lookups via AlienVault OTX DirectConnect API."""

from __future__ import annotations

import collections
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.quotas import check_and_deduct, refund
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import ValidationError, check_target

DEFAULT_TIMEOUT = 7
SUB_TIMEOUT = 4
BASE_URL = "https://otx.alienvault.com/api/v1/indicators"
USER_AGENT = "ScannerSecurityResearch/2.0"
COST_PER_QUERY = 1
DEFAULT_CACHE_TTL = 43200  # 12h (policy.yaml: otx.cache_ttl)


def get_api_key() -> str:
    api_key = os.getenv("OTX_API_KEY", "").strip()
    if not api_key:
        raise ValidationError("AlienVault OTX API key missing. Set OTX_API_KEY in environment.")
    return api_key


def validate(args: list) -> list:
    """Validate otx arguments."""
    if not isinstance(args, list) or len(args) not in {1, 2, 3, 4}:
        raise ValidationError("Usage: otx [domain|ip] <target> [--full] [--no-cache]")

    get_api_key()

    compact = True
    no_cache = False
    cleaned_args = []
    for arg in args:
        val = str(arg).strip()
        if val.lower() in {"--full", "full", "verbose"}:
            compact = False
        elif val.lower() in {"--no-cache", "no-cache", "nocache"}:
            no_cache = True
        else:
            cleaned_args.append(val)

    if len(cleaned_args) == 2:
        section = cleaned_args[0].lower()
        raw_target = cleaned_args[1]
    elif len(cleaned_args) == 1:
        section = "auto"
        raw_target = cleaned_args[0]
    else:
        raise ValidationError("Usage: otx [domain|ip] <target> [--full]")

    target = raw_target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0].strip()

    if not target:
        raise ValidationError("Target hostname or IP is invalid")

    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    is_ip = target.replace(".", "").isdigit() and target.count(".") == 3

    if section == "auto":
        section = "IPv4" if is_ip else "domain"
    elif section in {"ip", "ipv4"}:
        section = "IPv4"
    elif section in {"domain", "hostname"}:
        section = "domain"
    else:
        raise ValidationError("Section must be either 'domain' or 'ip'")

    target_ip = resolved_ips[0] if resolved_ips else target
    return [section, target, target_ip, compact, no_cache]


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    section, target, _, compact = args[0], args[1], args[2], args[3]
    no_cache = bool(args[4]) if len(args) > 4 else False
    api_key = get_api_key()

    # TTL читается до cache-read: cache_ttl=0 в policy полностью выключает
    # и чтение, и запись кэша (ранее чтение шло безусловно).
    ttl_seconds = get_tool_cache_ttl("otx", DEFAULT_CACHE_TTL)
    mode_tag = "compact" if compact else "full"
    cache_key = f"{section.lower()}:{target.lower()}:{mode_tag}"
    if not no_cache and ttl_seconds > 0:
        cached = get_cached_response("otx", cache_key)
        if cached is not None:
            return cached

    headers = {
        "X-OTX-API-KEY": api_key,
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }

    encoded_target = urllib.parse.quote(target, safe="")
    general_url = f"{BASE_URL}/{section}/{encoded_target}/general"
    sub_endpoint = "url_list" if section == "IPv4" else "passive_dns"
    details_url = f"{BASE_URL}/{section}/{encoded_target}/{sub_endpoint}?limit=10"

    out = {
        "status": "success",
        "target": target,
        "type": section,
        "pulse_count": 0,
        "top_tags": {},
        "passive_dns": [],
        "url_list": [],
    }
    if not compact:
        out["pulses"] = []

    allowed, quota_info = check_and_deduct("otx", cost=COST_PER_QUERY)
    if not allowed:
        return {
            "status": "rejected",
            "target": target,
            "error": "AlienVault OTX daily budget exhausted (2000 queries/day).",
            "quota_info": quota_info,
        }

    # 1. Fetch general threat summary & frequency-based tags
    try:
        req_gen = urllib.request.Request(general_url, headers=headers)
        with urllib.request.urlopen(req_gen, timeout=timeout) as resp:
            gen_data = json.loads(read_limited_response(resp).decode("utf-8"))
            pulse_info = gen_data.get("pulse_info", {})
            pulses_raw = pulse_info.get("pulses", [])
            out["pulse_count"] = pulse_info.get("count", len(pulses_raw))

            tag_counter = collections.Counter()
            pulses_verbose = []

            for p in pulses_raw:
                p_tags = p.get("tags", [])
                for t in p_tags:
                    cleaned_tag = t.strip().lower()
                    if cleaned_tag:
                        tag_counter[cleaned_tag] += 1

                if not compact and len(pulses_verbose) < 10:
                    pulses_verbose.append(
                        {
                            "id": p.get("id"),
                            "name": p.get("name"),
                            "created": p.get("created"),
                            "author": p.get("author_name"),
                            "tags_count": len(p_tags),
                        }
                    )

            out["top_tags"] = dict(tag_counter.most_common(12))
            if not compact:
                out["pulses"] = pulses_verbose

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            out["pulse_count"] = 0
            out["message"] = "Indicator not found in AlienVault OTX"
            out["quota_info"] = quota_info
            if ttl_seconds > 0:
                set_cached_response("otx", cache_key, target, out, ttl_seconds)
            return out
        refund("otx", COST_PER_QUERY)
        if exc.code == 403:
            return {
                "status": "error",
                "target": target,
                "error": "HTTP 403 Forbidden: Invalid OTX API key",
            }
        if exc.code == 429:
            return {
                "status": "error",
                "target": target,
                "error": "HTTP 429 Rate Limit: OTX quota exceeded",
            }
        return {
            "status": "error",
            "target": target,
            "error": f"General API HTTP {exc.code}: {exc.reason}",
        }
    except Exception as exc:
        refund("otx", COST_PER_QUERY)
        return {
            "status": "error",
            "target": target,
            "error": f"General API error: {exc}",
        }

    # 2. Fetch passive DNS / URL history with fast sub-timeout
    try:
        req_det = urllib.request.Request(details_url, headers=headers)
        with urllib.request.urlopen(req_det, timeout=SUB_TIMEOUT) as resp:
            det_data = json.loads(read_limited_response(resp).decode("utf-8"))

            if section == "domain":
                records = []
                for r in det_data.get("passive_dns", [])[:8]:
                    records.append(
                        {
                            "address": r.get("address"),
                            "first": r.get("first"),
                            "last": r.get("last"),
                            "record_type": r.get("record_type"),
                            "asn": r.get("asn"),
                        }
                    )
                out["passive_dns"] = records
            else:
                urls = []
                for u in det_data.get("url_list", [])[:6]:
                    urls.append(
                        {
                            "url": u.get("url"),
                            "date": u.get("date"),
                            "httpcode": u.get("result", {}).get("response_code"),
                        }
                    )
                out["url_list"] = urls
    except Exception:
        pass

    out["quota_info"] = quota_info
    if ttl_seconds > 0:
        set_cached_response("otx", cache_key, target, out, ttl_seconds)
    return out
