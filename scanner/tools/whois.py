#!/usr/bin/env python3
"""Safe, resilient WHOIS & RDAP wrapper with automatic retries, TCI support, and JSON normalization."""

from __future__ import annotations

import json
from subprocess import run
import time
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import (
    ValidationError,
    parse_literal,
    validate_hostname,
    validate_ip_literal,
)

DEFAULT_TIMEOUT = 30
RDAP_BOOTSTRAP_IP = "https://rdap.arin.net/bootstrap/ip"
RDAP_BOOTSTRAP_DOMAIN = "https://rdap.org/domain"
USER_AGENT = "ScannerSecurityResearch/2.0"
TCI_TLDS = ("ru", "su", "xn--p1ai", "рф")


def _validate_target(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("whois target cannot be empty")

    val = value.strip().lower()
    val = val.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    literal = parse_literal(val)

    if literal is not None:
        return "ip", validate_ip_literal(val)
    return "domain", validate_hostname(val)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: whois <domain-or-public-ip>")

    target_type, target = _validate_target(args[0])
    return [target_type, target]


def _fetch_rdap(target_type: str, target: str, deadline: float) -> dict | None:
    """Fetch structured JSON via RDAP over HTTPS within remaining deadline."""
    encoded = urllib.parse.quote(target, safe="")
    url = f"{RDAP_BOOTSTRAP_IP}/{encoded}" if target_type == "ip" else f"{RDAP_BOOTSTRAP_DOMAIN}/{encoded}"

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/rdap+json, application/json",
        },
    )

    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 1.0:
            break
        per_attempt = max(1.5, min(7.0, rem / (2 - attempt)))
        try:
            with urllib.request.urlopen(req, timeout=per_attempt) as resp:
                data = json.loads(read_limited_response(resp).decode("utf-8"))
                return _normalize_rdap(data, target_type, target)
        except Exception:
            if attempt == 0 and (deadline - time.monotonic()) > 2.0:
                time.sleep(0.5)
            continue
    return None


def _normalize_rdap(raw: dict, target_type: str, target: str) -> dict:
    """Normalize raw RDAP into clean, token-efficient summary."""
    events = {e.get("eventAction"): e.get("eventDate") for e in raw.get("events", [])}

    entities_summary = []
    registrar = None
    abuse_email = None

    for entity in raw.get("entities", []):
        roles = entity.get("roles", [])
        vcard = entity.get("vcardArray", [])
        name = None
        email = None
        if len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4:
                    if item[0] in {"fn", "org"} and not name:
                        name = item[3]
                    elif item[0] == "email" and not email:
                        email = item[3]

        if "registrar" in roles and name and not registrar:
            registrar = name
        if "abuse" in roles and email and not abuse_email:
            abuse_email = email

        if roles or name:
            entities_summary.append({"name": name, "roles": roles})

    start_addr = raw.get("startAddress")
    end_addr = raw.get("endAddress")
    normalized = {
        "target": target,
        "type": target_type,
        "protocol": "rdap",
        "status": "success",
        "registrar": registrar,
        "abuse_email": abuse_email,
        "name": raw.get("name") or raw.get("handle"),
        "country": raw.get("country"),
        "events": {
            "registration": events.get("registration"),
            "expiration": events.get("expiration"),
            "last_changed": events.get("last changed"),
        },
        "entities": entities_summary[:5],
        "nameservers": [ns.get("ldhName", "").lower() for ns in raw.get("nameservers", []) if ns.get("ldhName")],
    }

    if target_type == "ip":
        normalized["cidr"] = f"{start_addr} - {end_addr}" if start_addr and end_addr else None
        normalized["ip_version"] = raw.get("ipVersion")

    return normalized


def _parse_whois_text(text: str) -> dict:
    """Extract standard registration fields from raw whois text."""
    fields = {
        "registrar": None,
        "created_date": None,
        "expiration_date": None,
        "nameservers": [],
        "abuse_email": None,
        "state": None,
    }

    ns_list = []
    for line in text.splitlines():
        line_str = line.strip()
        if not line_str or line_str.startswith("%"):
            continue

        if ":" in line_str:
            k, v = line_str.split(":", 1)
            key = k.strip().lower()
            val = v.strip()

            if key == "registrar" and not fields["registrar"]:
                fields["registrar"] = val
            elif key in ("created", "creation date") and not fields["created_date"]:
                fields["created_date"] = val
            elif key in ("paid-till", "registry expiry date") and not fields["expiration_date"]:
                fields["expiration_date"] = val
            elif key in ("nserver", "name server"):
                ns_host = val.split()[0].rstrip(".").lower()
                if ns_host not in ns_list:
                    ns_list.append(ns_host)
            elif key == "state" and not fields["state"]:
                fields["state"] = val
            elif key in ("abuse-mailbox", "admin-contact") and not fields["abuse_email"]:
                fields["abuse_email"] = val

    fields["nameservers"] = ns_list
    return fields


# Batch 21.6: маркеры отказа реестра в raw-выводе whois CLI. Раньше такой
# ответ парсился в пустые поля и уходил как status="success" со всеми null —
# агент видел «данные не найдены» вместо честной ошибки реестра.
_REGISTRY_REJECT_MARKERS = (
    "malformed request",
    "invalid query",
    "bad query",
    "invalid domain",
)


def _looks_like_registry_rejection(raw: str) -> bool:
    low = (raw or "").lower()
    return any(marker in low for marker in _REGISTRY_REJECT_MARKERS)


def _all_parsed_fields_empty(parsed: dict) -> bool:
    return not (
        parsed.get("registrar")
        or parsed.get("created_date")
        or parsed.get("expiration_date")
        or parsed.get("nameservers")
        or parsed.get("state")
        or parsed.get("abuse_email")
    )


def _fallback_system_whois(target_type: str, target: str, deadline: float) -> dict:
    """Fallback to traditional whois CLI with TCI routing for .ru/.su/.рф."""
    tld = target.split(".")[-1] if target_type == "domain" else ""
    cmd = ["whois"]
    if tld in TCI_TLDS:
        cmd.extend(["-h", "whois.tcinet.ru"])
    cmd.append(target)

    for attempt in range(2):
        rem = deadline - time.monotonic()
        if rem <= 1.0:
            break
        per_attempt = max(2.0, rem / (2 - attempt))
        try:
            result = run(
                cmd,
                capture_output=True,
                text=True,
                timeout=per_attempt,
                check=False,
            )
            raw = result.stdout.strip()
            if result.returncode == 0 and raw:
                parsed = _parse_whois_text(raw)
                # Batch 21.6: реестр отклонил запрос (типично для поддоменов —
                # WHOIS существует только для зарегистрированного apex-домена).
                if _all_parsed_fields_empty(parsed) and _looks_like_registry_rejection(raw):
                    return {
                        "target": target,
                        "type": target_type,
                        "protocol": "whois_cli",
                        "status": "error",
                        "error": (
                            "Registry rejected WHOIS query (if target is a subdomain, query the registered apex domain)"
                        ),
                        "raw_output": raw[:2000],
                    }
                return {
                    "target": target,
                    "type": target_type,
                    "protocol": "whois_cli",
                    "status": "success",
                    "registrar": parsed.get("registrar"),
                    "abuse_email": parsed.get("abuse_email"),
                    "created_date": parsed.get("created_date"),
                    "expiration_date": parsed.get("expiration_date"),
                    "nameservers": parsed.get("nameservers", []),
                    "state": parsed.get("state"),
                    "raw_output": raw[:2000],
                }
        except Exception:
            if attempt == 0 and (deadline - time.monotonic()) > 2.0:
                time.sleep(0.5)
            continue

    return {
        "target": target,
        "type": target_type,
        "protocol": "whois_cli",
        "status": "error",
        "error": "WHOIS lookup timed out after retries",
    }


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_type = args[0]
    target = args[1]
    deadline = time.monotonic() + max(2.0, float(timeout))

    tld = target.split(".")[-1] if target_type == "domain" else ""
    if tld in TCI_TLDS:
        return _fallback_system_whois(target_type, target, deadline=deadline)

    rdap_deadline = min(deadline, time.monotonic() + min(float(timeout) * 0.5, 12.0))
    rdap_result = _fetch_rdap(target_type, target, deadline=rdap_deadline)
    if rdap_result:
        return rdap_result

    return _fallback_system_whois(target_type, target, deadline=deadline)
