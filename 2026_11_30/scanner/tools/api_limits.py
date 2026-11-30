#!/usr/bin/env python3
"""Report available API credits, rate-limits and budget guidance across external services."""

from __future__ import annotations

from wrappers.quotas import get_all_quotas


def validate(args: list) -> list:
    return []


def execute(args: list, timeout: int = 5) -> dict:
    quotas = get_all_quotas()
    return {
        "status": "success",
        "budgets": quotas,
        "guidance": {
            "censys": "100 credits/month. High cost. Use only when Shodan/BGPView data is absent.",
            "virustotal": "500 calls/day. Rate-limited to 4 calls/min (auto-throttled at 15s intervals).",
            "abuseipdb": "1000 calls/day. Fast reputation scoring for individual IPs.",
        },
    }
