#!/usr/bin/env python3
"""Passive DNS & Reverse IP lookup via RapidDNS (No API key required)."""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target

DEFAULT_TIMEOUT = 15
BASE_URL = "https://rapiddns.io/s/{target}?full=1&down=1"
USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: rapiddns <ip_or_domain>")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    if not target:
        raise ValidationError("Target cannot be empty")

    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    return [target]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target = args[0]
    # Batch 20B (P2.6): quote() — target с URL-значимыми символами не должен
    # ломать путь запроса; read_limited_response — защита от unbounded read().
    req_url = BASE_URL.format(target=urllib.parse.quote(target, safe=""))
    req = urllib.request.Request(req_url, headers={"User-Agent": USER_AGENT})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content = read_limited_response(resp).decode("utf-8", errors="ignore")

            # RapidDNS tables render target domains inside <td> cells
            domains = set()
            for match in re.findall(r"<td>([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})</td>", content):
                cleaned = match.strip().lower()
                if cleaned and cleaned != target:
                    domains.add(cleaned)

            sorted_domains = sorted(list(domains))
            return {
                "status": "success",
                "target": target,
                "count": len(sorted_domains),
                "domains": sorted_domains[:100],
                "source": "rapiddns",
            }

    except urllib.error.HTTPError as exc:
        return {"status": "error", "target": target, "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "target": target, "error": str(exc)}
