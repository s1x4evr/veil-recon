#!/usr/bin/env python3
"""Passive ASN and BGP network intelligence using official RIPE Stat API with BGPView fallback."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError, check_target, validate_ip_literal

DEFAULT_TIMEOUT = 10
USER_AGENT = "Defensive-Audit-Framework/1.0"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: bgpview <ip_or_domain>")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    raw_ip = resolved_ips[0] if resolved_ips else target
    target_ip = validate_ip_literal(raw_ip)

    return [target_ip]


def _fetch_ripestat(ip: str, timeout: int) -> dict | None:
    """Fetch routing data directly from official RIPE NCC API."""
    url = f"https://stat.ripe.net/data/prefix-overview/data.json?resource={urllib.parse.quote(ip, safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status == 200:
            payload = json.loads(read_limited_response(resp).decode("utf-8"))
            data = payload.get("data", {})
            asns = data.get("asns", [])
            primary_asn = asns[0] if asns else {}
            holder = primary_asn.get("holder") or ""
            country = None
            if "," in holder:
                tail = holder.rsplit(",", 1)[-1].strip().upper()
                if len(tail) == 2 and tail.isalpha():
                    country = tail
            return {
                "status": "success",
                "ip": ip,
                "asn": primary_asn.get("asn"),
                "as_name": holder or None,
                "as_description": holder or None,
                "as_country": country,
                "cidr_prefix": data.get("resource"),
                "source": "ripe_stat",
            }
    return None


def _fetch_bgpview(ip: str, timeout: int) -> dict | None:
    """Fallback to BGPView API."""
    url = f"https://api.bgpview.io/ip/{urllib.parse.quote(ip, safe='')}"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status == 200:
            raw = json.loads(read_limited_response(resp).decode("utf-8"))
            if raw.get("status") == "ok":
                data = raw.get("data", {})
                prefixes = data.get("prefixes", [])
                pfx = prefixes[0] if prefixes else {}
                asn_info = pfx.get("asn", {})
                return {
                    "status": "success",
                    "ip": ip,
                    "asn": asn_info.get("asn"),
                    "as_name": asn_info.get("name"),
                    "as_description": asn_info.get("description"),
                    "as_country": asn_info.get("country_code"),
                    "cidr_prefix": pfx.get("prefix"),
                    "source": "bgpview",
                }
    return None


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    ip = args[0]
    errors = []
    per_call = max(3, int(timeout) // 2)

    try:
        res = _fetch_ripestat(ip, timeout=min(per_call, 7))
        if res and res.get("asn"):
            return res
    except Exception as exc:
        errors.append(f"ripestat: {exc}")

    try:
        res = _fetch_bgpview(ip, timeout=min(per_call, 7))
        if res and res.get("asn"):
            return res
    except Exception as exc:
        errors.append(f"bgpview: {exc}")

    return {
        "status": "error",
        "ip": ip,
        "error": " | ".join(errors) if errors else "No routing data found",
    }