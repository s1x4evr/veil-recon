#!/usr/bin/env python3
"""Safe VirusTotal API v3 wrapper with SQLite TTL cache and rate-limiting."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.policy import get_tool_cache_ttl
from wrappers.quotas import check_and_deduct, refund
from wrappers.storage import get_cached_response, set_cached_response
from wrappers.validation import (
    ValidationError,
    parse_literal,
    validate_dns_hostname,
    validate_ip_literal,
)

DEFAULT_TIMEOUT = 35
DEFAULT_CACHE_TTL = 86400  # 24h
VT_API_URL = "https://www.virustotal.com/api/v3"
_HASH_RE = re.compile(r"^[a-fA-F0-9]{32,64}$")

PRIORITY_VENDORS = {
    "Kaspersky",
    "CrowdStrike",
    "Microsoft",
    "Sophos",
    "ESET",
    "SentinelOne",
    "Symantec",
    "Fortinet",
}


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: virustotal <domain|ip|hash> [summary|full] [--no-cache]")

    no_cache = False
    clean_args = []
    for item in args:
        val = str(item).strip()
        if val.lower() in {"--no-cache", "nocache", "no-cache"}:
            no_cache = True
        elif val:
            clean_args.append(val)

    if len(clean_args) not in {1, 2}:
        raise ValidationError("Usage: virustotal <domain|ip|hash> [summary|full] [--no-cache]")

    raw_target = clean_args[0]
    mode = "summary"
    if len(clean_args) == 2:
        mode = clean_args[1].lower()
        if mode not in {"summary", "full"}:
            raise ValidationError("Mode must be 'summary' or 'full'")

    if _HASH_RE.fullmatch(raw_target):
        return ["file", raw_target.lower(), mode, no_cache]

    if parse_literal(raw_target) is not None:
        target_ip = validate_ip_literal(raw_target)
        return ["ip_address", target_ip, mode, no_cache]

    target_domain = validate_dns_hostname(raw_target)
    return ["domain", target_domain, mode, no_cache]


def _format_timestamp(ts: int | None) -> str | None:
    if not ts:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    except Exception:
        return str(ts)


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_type, target_value, mode = args[0], args[1], args[2]
    no_cache = bool(args[3]) if len(args) > 3 else False

    cache_ttl = get_tool_cache_ttl("virustotal", DEFAULT_CACHE_TTL)
    cache_key = f"{target_type}:{target_value}:{mode}"

    if not no_cache and cache_ttl > 0:
        cached = get_cached_response("virustotal", cache_key)
        if cached is not None:
            return cached

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "status": "error",
            "target": target_value,
            "error": "VIRUSTOTAL_API_KEY is not configured in scanner environment",
        }

    allowed, quota_info = check_and_deduct("virustotal", cost=1)
    if not allowed:
        return {
            "status": "rejected",
            "target": target_value,
            "error": "VirusTotal daily API budget exhausted (500 queries/day).",
            "quota_info": quota_info,
        }

    encoded_target = urllib.parse.quote(target_value, safe="")
    endpoint_map = {
        "domain": f"{VT_API_URL}/domains/{encoded_target}",
        "ip_address": f"{VT_API_URL}/ip_addresses/{encoded_target}",
        "file": f"{VT_API_URL}/files/{encoded_target}",
    }

    url = endpoint_map[target_type]
    req = urllib.request.Request(
        url,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
            "User-Agent": "ScannerSecurityResearch/2.0",
        },
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8")).get("data", {})
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            not_found_res = {
                "status": "success",
                "target": target_value,
                "type": target_type,
                "found": False,
                "message": "Target not found in VirusTotal database",
                "quota_info": quota_info,
            }
            if cache_ttl > 0:
                set_cached_response("virustotal", cache_key, target_value, not_found_res, min(cache_ttl, 21600))
            return not_found_res
        updated_quota = refund("virustotal", cost=1)
        if exc.code == 429:
            return {
                "status": "error",
                "target": target_value,
                "error": "VirusTotal API rate limit hit (4 req/min). Please slow down.",
                "quota_info": updated_quota or quota_info,
            }
        return {
            "status": "error",
            "target": target_value,
            "error": f"VirusTotal API HTTP {exc.code}: {exc.reason}",
            "quota_info": updated_quota or quota_info,
        }
    except Exception as exc:
        updated_quota = refund("virustotal", cost=1)
        return {
            "status": "error",
            "target": target_value,
            "error": f"Connection error: {exc}",
            "quota_info": updated_quota or quota_info,
        }

    if mode == "full":
        full_res = {
            "status": "success",
            "target": target_value,
            "type": target_type,
            "mode": "full",
            "data": data,
            "quota_info": quota_info,
        }
        if cache_ttl > 0:
            set_cached_response("virustotal", cache_key, target_value, full_res, cache_ttl)
        return full_res

    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    raw_results = attrs.get("last_analysis_results", {})

    threat_labels = set()
    priority_detections = {}

    for engine, result in raw_results.items():
        category = result.get("category")
        result_name = result.get("result")

        if category in {"malicious", "suspicious"} and result_name:
            threat_labels.add(result_name)
            if engine in PRIORITY_VENDORS:
                priority_detections[engine] = result_name

    dfir_context = {
        "status": "success",
        "target": target_value,
        "type": target_type,
        "found": True,
        "reputation": attrs.get("reputation", 0),
        "stats": {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
        },
        "timeline": {
            "first_seen": _format_timestamp(attrs.get("first_submission_date") or attrs.get("creation_date")),
            "last_seen": _format_timestamp(attrs.get("last_analysis_date") or attrs.get("last_modification_date")),
        },
        "priority_detections": priority_detections,
        "suggested_threat_families": sorted(list(threat_labels))[:10],
        "tags": attrs.get("tags", []),
        "categories": attrs.get("categories", {}),
        "quota_info": quota_info,
    }

    if target_type == "ip_address":
        dfir_context["network"] = {
            "asn": attrs.get("asn"),
            "as_owner": attrs.get("as_owner"),
            "country": attrs.get("country"),
            "regional_internet_registry": attrs.get("regional_internet_registry"),
        }
    elif target_type == "domain":
        dfir_context["infrastructure"] = {
            "registrar": attrs.get("registrar"),
            "last_dns_records": [
                {"type": r.get("type"), "value": r.get("value")}
                for r in attrs.get("last_dns_records", [])[:5]
            ],
            "jarm": attrs.get("jarm"),
        }
    elif target_type == "file":
        dfir_context["file_metadata"] = {
            "type_description": attrs.get("type_description"),
            "size_bytes": attrs.get("size"),
            "sha256": attrs.get("sha256"),
            "imphash": attrs.get("pe_info", {}).get("imphash"),
            "meaningful_name": attrs.get("meaningful_name"),
            "names": attrs.get("names", [])[:5],
            "signature_info": {
                "verified": attrs.get("signature_info", {}).get("verified"),
                "signers": attrs.get("signature_info", {}).get("signers"),
            } if "signature_info" in attrs else None,
        }

    if cache_ttl > 0:
        set_cached_response("virustotal", cache_key, target_value, dfir_context, cache_ttl)

    return dfir_context