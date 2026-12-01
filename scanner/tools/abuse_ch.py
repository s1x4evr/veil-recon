#!/usr/bin/env python3
"""Unified abuse.ch threat intelligence lookup.

Aggregates ThreatFox (IOCs/C2), URLhaus (malicious URLs),
and MalwareBazaar (malware hashes/samples) into a single query.
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.quotas import check_and_deduct, refund
from wrappers.validation import ValidationError, parse_literal, validate_ip_literal

DEFAULT_TIMEOUT = 15

# SC-15: one quota credit per upstream abuse.ch call (threatfox/urlhaus/malwarebazaar).
QUOTA_SERVICE = "abuse_ch"

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_API = "https://urlhaus-api.abuse.ch/v1/"
MALWAREBAZAAR_API = "https://mb-api.abuse.ch/api/v1/"

HASH_REGEX = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")

_SERVICE_COMPAT = {
    "threatfox": ("hash", "ip", "domain"),
    "urlhaus": ("url", "ip", "domain"),
    "malwarebazaar": ("hash",),
}


def _get_headers(content_type: str) -> dict:
    headers = {
        "Accept": "application/json",
        "User-Agent": "Hermes-Defensive-Audit-Platform/1.0",
        "Content-Type": content_type,
    }
    api_key = os.getenv("ABUSE_CH_API_KEY", "").strip()
    if api_key:
        headers["Auth-Key"] = api_key
        headers["API-KEY"] = api_key
    return headers


def _post_json(url: str, payload: dict, timeout: int) -> dict:
    data_bytes = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data_bytes,
        headers=_get_headers("application/json"),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(read_limited_response(resp).decode("utf-8", errors="ignore"))
    except Exception as exc:
        return {"_error": f"{type(exc).__name__}: {exc}"}


def _post_form(url: str, form_data: dict, timeout: int) -> dict:
    data_bytes = urllib.parse.urlencode(form_data).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data_bytes,
        headers=_get_headers("application/x-www-form-urlencoded"),
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(read_limited_response(resp).decode("utf-8", errors="ignore"))
    except Exception as exc:
        return {"_error": f"{type(exc).__name__}: {exc}"}


def _query_threatfox(indicator: str, timeout: int) -> dict:
    res = _post_json(THREATFOX_API, {"query": "search_ioc", "search_term": indicator}, timeout)
    if "_error" in res:
        return {"found": False, "error": res["_error"], "iocs": []}

    query_status = res.get("query_status")
    if query_status != "ok":
        return {"found": False, "query_status": query_status, "iocs": []}

    iocs = []
    raw_items = res.get("data")
    if isinstance(raw_items, list):
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            iocs.append(
                {
                    "ioc": item.get("ioc"),
                    "threat_type": item.get("threat_type_desc"),
                    "malware": item.get("malware_printable"),
                    "confidence_level": item.get("confidence_level"),
                    "first_seen": item.get("first_seen_utc"),
                    "tags": item.get("tags") or [],
                }
            )
    return {"found": len(iocs) > 0, "iocs": iocs[:10]}


def _query_urlhaus(indicator: str, ioc_type: str, timeout: int) -> dict:
    if ioc_type == "url":
        res = _post_form(f"{URLHAUS_API}url/", {"url": indicator}, timeout)
        if "_error" in res:
            return {"found": False, "error": res["_error"]}
        if res.get("query_status") == "ok":
            return {
                "found": True,
                "url_status": res.get("url_status"),
                "threat": res.get("threat"),
                "tags": res.get("tags") or [],
                "date_added": res.get("date_added"),
            }
    else:
        res = _post_form(f"{URLHAUS_API}host/", {"host": indicator}, timeout)
        if "_error" in res:
            return {"found": False, "error": res["_error"]}
        if res.get("query_status") == "ok":
            urls = res.get("urls") or []
            return {
                "found": True,
                "host_urls_count": len(urls),
                "url_samples": [
                    {
                        "url": u.get("url"),
                        "status": u.get("url_status"),
                        "threat": u.get("threat"),
                    }
                    for u in urls[:5]
                    if isinstance(u, dict)
                ],
            }
    return {"found": False}


def _query_malwarebazaar(indicator_hash: str, timeout: int) -> dict:
    res = _post_form(
        MALWAREBAZAAR_API,
        {"query": "get_info", "hash": indicator_hash},
        timeout,
    )
    if "_error" in res:
        return {"found": False, "error": res["_error"]}

    query_status = res.get("query_status")
    if query_status != "ok":
        return {"found": False, "query_status": query_status}

    raw_data = res.get("data")
    row = raw_data[0] if isinstance(raw_data, list) and raw_data and isinstance(raw_data[0], dict) else {}
    if not row:
        return {"found": False, "query_status": "empty_data"}

    return {
        "found": True,
        "signature": row.get("signature"),
        "file_name": row.get("file_name"),
        "file_type": row.get("file_type_mime"),
        "delivery_method": row.get("delivery_method"),
        "tags": row.get("tags") or [],
        "first_seen": row.get("first_seen"),
    }


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: abuse_ch <indicator> [service]")

    indicator = str(args[0]).strip()
    if not indicator:
        raise ValidationError("Indicator cannot be empty")

    service = "auto"
    if len(args) >= 2 and str(args[1]).strip():
        svc = str(args[1]).strip().lower()
        if svc in ("auto", "threatfox", "urlhaus", "malwarebazaar"):
            service = svc
        else:
            raise ValidationError("Service must be: auto, threatfox, urlhaus, or malwarebazaar")

    ioc_type = "domain"
    if HASH_REGEX.fullmatch(indicator):
        ioc_type = "hash"
    elif parse_literal(indicator) is not None:
        indicator = validate_ip_literal(indicator)
        ioc_type = "ip"
    elif indicator.startswith(("http://", "https://")):
        ioc_type = "url"

    if service != "auto" and ioc_type not in _SERVICE_COMPAT[service]:
        raise ValidationError(
            f"Service '{service}' does not support '{ioc_type}' indicators; use 'auto'."
        )

    return [indicator, ioc_type, service]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    indicator, ioc_type, service = args[0], args[1], args[2]

    run_mb = (service in ("auto", "malwarebazaar")) and ioc_type == "hash"
    run_tf = (service in ("auto", "threatfox")) and ioc_type in ("hash", "ip", "domain")
    run_uh = (service in ("auto", "urlhaus")) and ioc_type in ("url", "ip", "domain")

    planned_calls = int(run_mb) + int(run_tf) + int(run_uh)
    if planned_calls == 0:
        return {
            "status": "error",
            "indicator": indicator,
            "type": ioc_type,
            "error": f"No compatible abuse.ch service selected for type '{ioc_type}'",
        }

    # SC-15: reserve one credit per planned upstream call, refund the ones that fail.
    allowed, quota_info = check_and_deduct(QUOTA_SERVICE, cost=planned_calls)
    if not allowed:
        return {
            "status": "rejected",
            "indicator": indicator,
            "type": ioc_type,
            "error": "abuse.ch daily query limit exhausted.",
            "quota_info": quota_info,
        }

    per_call_timeout = max(3, int(timeout) // planned_calls)

    result: dict = {
        "status": "success",
        "indicator": indicator,
        "type": ioc_type,
        "is_malicious": False,
        "threatfox": None,
        "urlhaus": None,
        "malwarebazaar": None,
        "sources_failed": [],
        "quota_info": quota_info,
    }

    queried_count = 0

    if run_mb:
        queried_count += 1
        mb_res = _query_malwarebazaar(indicator, per_call_timeout)
        result["malwarebazaar"] = mb_res
        if mb_res.get("error"):
            result["sources_failed"].append("malwarebazaar")
        elif mb_res.get("found"):
            result["is_malicious"] = True

    if run_tf:
        queried_count += 1
        tf_res = _query_threatfox(indicator, per_call_timeout)
        result["threatfox"] = tf_res
        if tf_res.get("error"):
            result["sources_failed"].append("threatfox")
        elif tf_res.get("found"):
            result["is_malicious"] = True

    if run_uh:
        queried_count += 1
        uh_res = _query_urlhaus(indicator, ioc_type, per_call_timeout)
        result["urlhaus"] = uh_res
        if uh_res.get("error"):
            result["sources_failed"].append("urlhaus")
        elif uh_res.get("found"):
            result["is_malicious"] = True

    if queried_count == 0:
        refund(QUOTA_SERVICE, cost=planned_calls)
        return {
            "status": "error",
            "indicator": indicator,
            "type": ioc_type,
            "error": f"No compatible abuse.ch service selected for type '{ioc_type}'",
        }

    detected_families = set()
    all_tags = set()

    if result["threatfox"] and result["threatfox"].get("found"):
        for ioc in result["threatfox"].get("iocs", []):
            if ioc.get("malware"):
                detected_families.add(ioc["malware"])
            all_tags.update(ioc.get("tags", []))

    if result["malwarebazaar"] and result["malwarebazaar"].get("found"):
        sig = result["malwarebazaar"].get("signature")
        if sig:
            detected_families.add(sig)
        all_tags.update(result["malwarebazaar"].get("tags", []))

    if result["urlhaus"] and result["urlhaus"].get("found"):
        all_tags.update(result["urlhaus"].get("tags", []))

    result["malware_families"] = sorted(list(detected_families))
    result["tags"] = sorted(list(all_tags))[:10]

    failed_count = len(result["sources_failed"])
    if failed_count:
        # SC-15: upstream failures must not burn quota.
        refund(QUOTA_SERVICE, cost=failed_count)

    if queried_count > 0 and failed_count == queried_count:
        result["status"] = "error"
        result["error"] = "All queried abuse.ch intelligence endpoints failed"
    elif failed_count > 0:
        result["status"] = "partial"

    return result