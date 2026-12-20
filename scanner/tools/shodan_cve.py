#!/usr/bin/env python3
"""Enrich CVE with EPSS, CVSS and CISA KEV data using Shodan CVEDB."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError

DEFAULT_TIMEOUT = 10
CVEDB_URL = "https://cvedb.shodan.io/cve/{cve_id}"
CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: shodan_cve <CVE-YYYY-NNNNN>")

    cve_id = str(args[0]).strip().upper()
    if not CVE_REGEX.fullmatch(cve_id):
        raise ValidationError(f"Invalid CVE format: {cve_id}. Expected format: CVE-2024-6387")

    return [cve_id]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    cve_id = args[0]
    req_url = CVEDB_URL.format(cve_id=urllib.parse.quote(cve_id, safe=""))
    headers = {"User-Agent": "Defensive-Audit-Framework/1.0", "Accept": "application/json"}
    req = urllib.request.Request(req_url, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                data = json.loads(read_limited_response(resp).decode("utf-8"))
                return {
                    "status": "success",
                    "cve_id": cve_id,
                    "summary": data.get("summary", ""),
                    "cvss": data.get("cvss"),
                    "cvss_version": data.get("cvss_version"),
                    "epss": data.get("epss"),
                    "ranking_epss": data.get("ranking_epss"),
                    "cisa_kev": data.get("kev", False),
                    "published_time": data.get("published_time"),
                }
            return {"status": "error", "error": f"Unexpected HTTP status {resp.status}"}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "success", "cve_id": cve_id, "found": False, "message": "CVE not found in database"}
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}