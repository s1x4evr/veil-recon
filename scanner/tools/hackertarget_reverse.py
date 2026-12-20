#!/usr/bin/env python3
"""Passive shared hosting and co-hosted domain discovery via HackerTarget Reverse IP API."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target, validate_ip_literal

DEFAULT_TIMEOUT = 10
API_URL = "https://api.hackertarget.com/reverseiplookup/?q={target}"
USER_AGENT = "Defensive-Audit-Framework/1.0"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: hackertarget_reverse <ip_or_domain>")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target
    target_ip = validate_ip_literal(raw_ip)

    return [target, target_ip]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_query, target_ip = args
    req_url = API_URL.format(target=urllib.parse.quote(target_ip, safe=""))
    req = urllib.request.Request(req_url, headers={"User-Agent": USER_AGENT})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = read_limited_response(resp).decode("utf-8").strip()

            if "API count exceeded" in body:
                return {"status": "error", "error": "HackerTarget free daily rate limit exceeded (50 queries/day)"}
            if "No DNS A records found" in body or "No records" in body:
                return {
                    "status": "success",
                    "target_query": target_query,
                    "ip": target_ip,
                    "co_hosted_domains": [],
                    "count": 0,
                    "source": "hackertarget",
                }

            domains = sorted(list({line.strip().lower() for line in body.splitlines() if line.strip()}))
            return {
                "status": "success",
                "target_query": target_query,
                "ip": target_ip,
                "co_hosted_domains": domains,
                "count": len(domains),
                "is_shared_hosting": len(domains) > 5,
                "source": "hackertarget",
            }

    except urllib.error.HTTPError as exc:
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}