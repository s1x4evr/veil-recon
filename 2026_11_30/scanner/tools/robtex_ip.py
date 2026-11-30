#!/usr/bin/env python3
"""Passive network routing and passive DNS intelligence via Robtex Free API."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target, validate_ip_literal

DEFAULT_TIMEOUT = 10
ROBTEX_URL = "https://freeapi.robtex.com/ipquery/{ip}"
USER_AGENT = "Defensive-Audit-Framework/1.0"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: robtex_ip <ip_or_domain>")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target
    target_ip = validate_ip_literal(raw_ip)

    return [target_ip]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_ip = args[0]
    req_url = ROBTEX_URL.format(ip=urllib.parse.quote(target_ip, safe=""))
    req = urllib.request.Request(req_url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return {"status": "error", "error": f"HTTP {resp.status}"}

            data = json.loads(read_limited_response(resp).decode("utf-8"))
            if data.get("status") != "ok":
                return {"status": "error", "error": "Invalid response status from Robtex"}

            passive_names = set()
            for rec in data.get("pas", []):
                name = rec.get("o", "").strip().lower()
                if name:
                    passive_names.add(name)

            for rec in data.get("act", []):
                name = rec.get("o", "").strip().lower()
                if name:
                    passive_names.add(name)

            return {
                "status": "success",
                "ip": target_ip,
                "asn": data.get("as"),
                "as_name": data.get("asname"),
                "as_desc": data.get("whoisdesc"),
                "bgp_route": data.get("bgproute"),
                "city": data.get("city"),
                "country": data.get("country"),
                "passive_hostnames": sorted(list(passive_names)),
                "passive_count": len(passive_names),
                "source": "robtex",
            }

    except urllib.error.HTTPError as exc:
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}