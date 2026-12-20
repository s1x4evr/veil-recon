#!/usr/bin/env python3
"""Enrich CVE with official EPSS exploit probability scores via FIRST.org API."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from wrappers.common import read_limited_response
from wrappers.validation import ValidationError

DEFAULT_TIMEOUT = 10
CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
USER_AGENT = "Defensive-Audit-Framework/1.0"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: cve_enrich <CVE-YYYY-NNNNN>")

    cve_id = str(args[0]).strip().upper()
    if not CVE_REGEX.match(cve_id):
        raise ValidationError(f"Invalid format: {cve_id}. Expected format: CVE-2024-6387")

    return [cve_id]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    cve_id = args[0]
    url = f"https://api.first.org/data/v1/epss?cve={cve_id}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            # Batch 20B (P2.6): read_limited_response — защита от unbounded read().
            data = json.loads(read_limited_response(resp).decode("utf-8"))
            rows = data.get("data", [])
            if not rows:
                return {
                    "status": "success",
                    "cve_id": cve_id,
                    "found": False,
                    "message": "No EPSS score found for this CVE",
                }

            entry = rows[0]
            epss_val = float(entry.get("epss", 0.0))
            percentile_val = float(entry.get("percentile", 0.0))

            return {
                "status": "success",
                "cve_id": cve_id,
                "found": True,
                "epss_score": epss_val,
                "epss_percent": f"{epss_val * 100:.2f}%",
                "percentile": f"{percentile_val * 100:.1f}%",
                "date": entry.get("date"),
            }

    except urllib.error.HTTPError as exc:
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}
