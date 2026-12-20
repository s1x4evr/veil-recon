#!/usr/bin/env python3
"""Passive subdomain and hostname discovery via Shodan Certificate Transparency Logs."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target

DEFAULT_TIMEOUT = 35
CTL_URL = "https://ctl.shodan.io/api/v1/domain/{domain}/hostnames"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: shodan_ctl <domain>")

    domain = str(args[0]).strip().lower()
    domain_clean = domain.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    ok, _, error = check_target(domain_clean)
    if not ok:
        raise ValidationError(f"Target domain validation failed: {error}")

    return [domain_clean]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]
    req_url = CTL_URL.format(domain=urllib.parse.quote(domain, safe=""))
    headers = {"User-Agent": "Defensive-Audit-Framework/1.0", "Accept": "application/json"}
    req = urllib.request.Request(req_url, headers=headers)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status == 200:
                raw_bytes = read_limited_response(resp)
                if not raw_bytes.strip():
                    return {
                        "status": "error",
                        "domain": domain,
                        "error": "Empty response body from ctl.shodan.io (upstream timeout or overload)",
                        "source": "shodan_ctl",
                    }
                data = json.loads(raw_bytes.decode("utf-8"))
                hostnames = set()
                if isinstance(data, list):
                    # Новый формат: плоский массив строк; элементы также могут
                    # быть dict'ами с ключом "hostnames" (формат старых ответов).
                    for item in data:
                        if isinstance(item, str):
                            host_items = [item]
                        elif isinstance(item, dict):
                            host_items = item.get("hostnames", []) or []
                        else:
                            host_items = []
                        for h in host_items:
                            clean_h = str(h).strip().lower()
                            if clean_h:
                                hostnames.add(clean_h)
                elif isinstance(data, dict):
                    for h in data.get("hostnames", []):
                        clean_h = str(h).strip().lower()
                        if clean_h:
                            hostnames.add(clean_h)

                sorted_hosts = sorted(list(hostnames))
                return {
                    "status": "success",
                    "domain": domain,
                    "hostnames": sorted_hosts,
                    "count": len(sorted_hosts),
                    "source": "shodan_ctl",
                }
            return {"status": "error", "error": f"Unexpected HTTP status {resp.status}"}
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "success", "domain": domain, "hostnames": [], "count": 0, "source": "shodan_ctl"}
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
