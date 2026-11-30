#!/usr/bin/env python3
"""Multi-source CVE risk enrichment and prioritization tool."""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.quotas import check_and_deduct, refund
from wrappers.validation import ValidationError

DEFAULT_TIMEOUT = 20
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MB
EPSS_API_URL = "https://api.first.org/data/v1/epss"
CIRCL_CVE_URL = "https://cve.circl.lu/api/cve"

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: enrich_cve <CVE-ID> [CVE-ID ...]")

    cve_list = []
    for item in args:
        val = str(item).strip().upper()
        if CVE_PATTERN.fullmatch(val):
            if val not in cve_list:
                cve_list.append(val)
        else:
            raise ValidationError(f"Invalid CVE identifier format: {item}")

    if not cve_list:
        raise ValidationError("No valid CVE identifiers provided.")

    return cve_list[:15]


def _fetch_epss(cve_list: list[str], timeout: int) -> tuple[dict[str, dict], bool]:
    cve_param = ",".join(cve_list)
    url = f"{EPSS_API_URL}?cve={urllib.parse.quote(cve_param)}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "ScannerSecurityResearch/2.0"},
    )

    epss_map = {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp, MAX_RESPONSE_BYTES).decode("utf-8"))
            for entry in data.get("data", []):
                cve_id = entry.get("cve", "").upper()
                epss_map[cve_id] = {
                    "epss_score": float(entry.get("epss", 0.0)),
                    "percentile": float(entry.get("percentile", 0.0)),
                }
        return epss_map, True
    except Exception:
        return epss_map, False


def _extract_metrics(metrics_list: list) -> tuple[float | None, str | None]:
    if not isinstance(metrics_list, list):
        return None, None

    for m in metrics_list:
        if not isinstance(m, dict):
            continue
        for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
            if key in m and isinstance(m[key], dict) and "baseScore" in m[key]:
                try:
                    score = float(m[key]["baseScore"])
                    severity = m[key].get("baseSeverity", "UNKNOWN").upper()
                    return score, severity
                except (ValueError, TypeError):
                    continue
    return None, None


def _fetch_circl_cve(cve_id: str, timeout: int) -> tuple[dict, bool]:
    encoded_cve = urllib.parse.quote(cve_id, safe="")
    url = f"{CIRCL_CVE_URL}/{encoded_cve}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityResearch/2.0)"},
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp, MAX_RESPONSE_BYTES).decode("utf-8"))
            containers = data.get("containers", {})
            cna = containers.get("cna", {})
            adp_list = containers.get("adp", [])

            score, severity = _extract_metrics(cna.get("metrics", []))
            is_cisa_kev = False

            for adp in adp_list:
                if not isinstance(adp, dict):
                    continue

                if score is None:
                    s, sev = _extract_metrics(adp.get("metrics", []))
                    if s is not None:
                        score, severity = s, sev

                for item in adp.get("metrics", []) or []:
                    if isinstance(item, dict) and item.get("other", {}).get("type") == "kev":
                        is_cisa_kev = True

            summary = None
            for desc in cna.get("descriptions", []):
                if desc.get("lang", "").lower().startswith("en"):
                    summary = desc.get("value", "").strip()
                    break

            if score is not None and (not severity or severity == "UNKNOWN"):
                if score >= 9.0:
                    severity = "CRITICAL"
                elif score >= 7.0:
                    severity = "HIGH"
                elif score >= 4.0:
                    severity = "MEDIUM"
                else:
                    severity = "LOW"

            return {
                "cvss_score": score,
                "severity": severity or "UNKNOWN",
                "in_cisa_kev": is_cisa_kev,
                "summary": summary[:180] if summary else None,
            }, True
    except Exception:
        return {"cvss_score": None, "severity": "UNKNOWN", "in_cisa_kev": False, "summary": None}, False


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    cve_list = args
    requested_cost = len(cve_list)
    overall_deadline = time.monotonic() + max(5.0, float(timeout) - 1.5)

    allowed, quota_info = check_and_deduct("circl", cost=requested_cost)
    if not allowed:
        return {
            "status": "rejected",
            "error": "CVE enrichment rate/quota limit reached",
            "quota": quota_info,
        }

    epss_budget = max(4, min(10, int(timeout) // 3))
    epss_data, epss_ok = _fetch_epss(cve_list, timeout=epss_budget)

    enriched = []
    circl_ok_count = 0
    for cve_id in cve_list:
        remaining = overall_deadline - time.monotonic()
        if remaining >= 1.5:
            per_req_timeout = max(2, min(6, int(remaining)))
            details, ok = _fetch_circl_cve(cve_id, timeout=per_req_timeout)
        else:
            details, ok = {"cvss_score": None, "severity": "UNKNOWN", "in_cisa_kev": False, "summary": None}, False

        if ok:
            circl_ok_count += 1
        epss_info = epss_data.get(cve_id, {"epss_score": 0.0, "percentile": 0.0})

        score = details.get("cvss_score")
        in_kev = details.get("in_cisa_kev", False)
        epss_prob = epss_info["epss_score"]

        is_high_risk = in_kev or epss_prob >= 0.10 or (score or 0) >= 9.0

        enriched.append({
            "cve": cve_id,
            "cvss_score": score,
            "severity": details.get("severity"),
            "in_cisa_kev": in_kev,
            "epss_probability": round(epss_prob, 4),
            "epss_percentile": round(epss_info["percentile"], 4),
            "high_risk_exploit": is_high_risk,
            "summary": details.get("summary"),
        })

    failed_credits = requested_cost - circl_ok_count
    if failed_credits > 0:
        refund("circl", cost=failed_credits)

    if not epss_ok and circl_ok_count == 0:
        return {
            "status": "error",
            "error": "Both EPSS and CIRCL CVE sources failed or timed out",
        }

    enriched.sort(
        key=lambda x: (x["in_cisa_kev"], x["epss_probability"], x["cvss_score"] or 0.0),
        reverse=True,
    )

    overall_status = "success" if (epss_ok and circl_ok_count == len(cve_list)) else "partial"

    return {
        "status": overall_status,
        "total_cves": len(enriched),
        "high_priority_count": sum(1 for c in enriched if c["high_risk_exploit"]),
        "vulnerabilities": enriched,
    }