#!/usr/bin/env python3
"""Standardized domain and IP registration lookup via RDAP (RFC 7480)."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import (
    ValidationError,
    parse_literal,
    validate_dns_name,
    validate_ip_literal,
)

DEFAULT_TIMEOUT = 15
RDAP_BASE_URL = "https://rdap.org"
RIPE_RDAP_URL = "https://rdap.ripe.net"
RIPESTAT_WHOIS_URL = "https://stat.ripe.net/data/whois/data.json"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: rdap <domain_or_ip>")

    target = str(args[0]).strip().lower()
    target = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]

    if parse_literal(target) is not None:
        norm_ip = validate_ip_literal(target)
        return [norm_ip, "ip"]

    domain = validate_dns_name(target)
    return [domain, "domain"]


def _fetch_json(url: str, timeout: float) -> dict:
    headers = {
        "Accept": "application/rdap+json, application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    }
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=max(1.0, float(timeout))) as resp:
        return json.loads(read_limited_response(resp).decode("utf-8", errors="ignore"))


def _extract_vcard_fn(entity: dict) -> str | None:
    vcard = entity.get("vcardArray", [])
    if len(vcard) >= 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                return str(item[3])
    return None


def _extract_vcard_email(entity: dict) -> str | None:
    vcard = entity.get("vcardArray", [])
    if len(vcard) >= 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "email":
                return str(item[3])
    return None


def _find_abuse_recursively(entities: list) -> str | None:
    for ent in entities:
        roles = ent.get("roles", [])
        email = _extract_vcard_email(ent)
        if "abuse" in roles and email:
            return email
        sub_ents = ent.get("entities", [])
        if sub_ents:
            found = _find_abuse_recursively(sub_ents)
            if found:
                return found
    return None


def _fetch_ripestat_whois(ip: str, timeout: float) -> dict | None:
    """Official RIPEstat JSON API fallback for IP allocations."""
    if timeout <= 0.5:
        return None
    try:
        url = f"{RIPESTAT_WHOIS_URL}?resource={urllib.parse.quote(ip, safe='')}"
        raw = _fetch_json(url, timeout)
        records = raw.get("data", {}).get("records", [])

        net_name = None
        country = None
        abuse_email = None
        inetnum = None

        for group in records:
            for item in group:
                key = item.get("key", "").lower().strip()
                val = item.get("value", "").strip()

                if key == "netname" and not net_name:
                    net_name = val
                elif key == "country" and not country:
                    country = val
                elif key in ("abuse-mailbox", "abuse-email") and not abuse_email:
                    abuse_email = val
                elif key == "e-mail" and ("abuse" in val.lower() or "support" in val.lower()) and not abuse_email:
                    abuse_email = val
                elif key == "inetnum" and not inetnum:
                    inetnum = val

        if net_name or inetnum:
            return {
                "status": "success",
                "target": ip,
                "type": "ip",
                "handle": net_name,
                "network_name": net_name,
                "country": country,
                "abuse_email": abuse_email,
                "inetnum": inetnum,
                "source": "ripestat_whois",
            }
    except Exception:
        pass
    return None


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target, target_type = args[0], args[1]
    primary_url = f"{RDAP_BASE_URL}/{target_type}/{urllib.parse.quote(target, safe='')}"

    deadline = time.monotonic() + max(2.0, float(timeout))
    divisor = 3.0 if target_type == "ip" else 1.0
    first_budget = max(1.0, float(timeout) / divisor)

    def _rem() -> float:
        return deadline - time.monotonic()

    data = None
    last_err = None

    try:
        data = _fetch_json(primary_url, min(first_budget, _rem()))
    except Exception as exc:
        last_err = str(exc)
        if target_type == "ip" and _rem() > 1.0:
            try:
                fallback_url = f"{RIPE_RDAP_URL}/ip/{urllib.parse.quote(target, safe='')}"
                data = _fetch_json(fallback_url, min(first_budget, _rem()))
            except Exception as f_exc:
                last_err = f"RDAP primary/fallback failed: {f_exc}"

    if not data and target_type == "ip" and _rem() > 1.0:
        fallback_res = _fetch_ripestat_whois(target, _rem())
        if fallback_res:
            return fallback_res

    if not data:
        return {
            "status": "error",
            "target": target,
            "error": last_err or "Empty response from RDAP",
        }

    try:
        events = {}
        for ev in data.get("events", []):
            action = ev.get("eventAction")
            date_str = ev.get("eventDate")
            if action and date_str:
                events[action] = date_str

        entities = data.get("entities", [])
        registrar = None
        registrant = None

        for ent in entities:
            roles = ent.get("roles", [])
            fn = _extract_vcard_fn(ent)
            if "registrar" in roles and fn:
                registrar = fn
            if "registrant" in roles and fn:
                registrant = fn

        abuse_email = _find_abuse_recursively(entities)

        nameservers = [ns.get("ldhName", "").lower() for ns in data.get("nameservers", []) if ns.get("ldhName")]

        result = {
            "status": "success",
            "target": target,
            "type": target_type,
            "handle": data.get("handle"),
            "status_flags": data.get("status", []),
            "events": events,
            "created_date": events.get("registration"),
            "expiration_date": events.get("expiration"),
            "last_changed": events.get("last changed"),
            "registrar": registrar,
            "registrant": registrant,
            "abuse_email": abuse_email,
            "nameservers": nameservers,
        }

        if target_type == "ip":
            result["ip_version"] = data.get("ipVersion")
            result["network_name"] = data.get("name")
            result["start_address"] = data.get("startAddress")
            result["end_address"] = data.get("endAddress")
            result["country"] = data.get("country")
            if not result.get("abuse_email") and _rem() > 1.0:
                ripestat_data = _fetch_ripestat_whois(target, _rem())
                if ripestat_data and ripestat_data.get("abuse_email"):
                    result["abuse_email"] = ripestat_data["abuse_email"]

        # v1.2.7 (P2, аудит 40 §2.4): status: success при created_date: null
        # вводил в заблуждение — «домен без регистрации» вместо «реестр не отдал
        # события». Контракт degraded аналогичен enrich_domain/testssl_status:
        # статус не трогаем (существующие потребители читают success), но
        # деградация данных становится явной.
        if result.get("created_date"):
            result["degraded"] = False
            result["degraded_reasons"] = []
        else:
            result["degraded"] = True
            result["degraded_reasons"] = ["registry_no_events"] if not events else ["missing_created_date"]

        return result

    except Exception as exc:
        return {
            "status": "error",
            "target": target,
            "error": f"Parsing failed: {exc}",
        }
