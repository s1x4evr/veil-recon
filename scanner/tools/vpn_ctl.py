#!/usr/bin/env python3
"""Control plane wrapper for VPN gateway with token enforcement and confirmation gates."""

from __future__ import annotations

import json
import os
import re
from typing import Any
import urllib.error
import urllib.request

from tools.nmap import ConfirmationRequired
from wrappers.common import read_limited_response
from wrappers.confirmation import confirmation_manager
from wrappers.validation import ValidationError

VPN_GATEWAY_URL = os.getenv("VPN_GATEWAY_URL", "http://172.30.0.2:8085").rstrip("/")
VPN_API_TOKEN = os.getenv("VPN_API_TOKEN", "").strip()

ALLOWED_ACTIONS = {"status", "list", "switch", "rotate", "check"}
MUTATING_ACTIONS = {"switch", "rotate"}
PROFILE_RE = re.compile(r"^[a-zA-Z0-9._-]+\.conf$")
# C2 (Этап 1): профиль без WARP-маскировки. Switch на такой профиль требует
# явного подтверждения оператора; после подтверждения в /switch уходит
# allow_no_warp=True (демон иначе отклонит с 403).
NO_WARP_RE = re.compile(r"no[_-]?warp", re.IGNORECASE)


def is_no_warp(profile: str | None) -> bool:
    return bool(profile) and NO_WARP_RE.search(profile) is not None


def _extract_token(args: list[Any]) -> tuple[list[str], str | None]:
    clean_args: list[str] = []
    token: str | None = None

    idx = 0
    while idx < len(args):
        item = str(args[idx]).strip()
        if item.lower() in {"--confirmed", "--confirm"}:
            raise ValidationError(
                "Direct '--confirmed' flag is prohibited. Obtain a single-use operator token and pass '--confirm-token <CNF-...>'."
            )
        if item in {"--token", "--confirm-token", "--pin", "--confirm-pin"}:
            if idx + 1 >= len(args):
                raise ValidationError(f"{item} requires a token value")
            token = str(args[idx + 1]).strip()
            idx += 2
        elif item.startswith(("--token=", "--confirm-token=", "--pin=", "--confirm-pin=")):
            token = item.split("=", 1)[1].strip()
            idx += 1
        else:
            clean_args.append(item)
            idx += 1

    return clean_args, token


def _confirmation_required(action: str, allow_no_warp: bool, payload_details: dict[str, Any]) -> ConfirmationRequired:
    """Запрос одноразового токена подтверждения; для NO_WARP — явное предупреждение."""
    generated_token = confirmation_manager.request_token("vpn_ctl", payload_details)
    no_warp_warning = (
        " WARNING: this profile is NO_WARP-class — WARP masking/DNS-over-WARP "
        "will be DISABLED for the scanner egress (raw exit IP, no WARP IP rotation). "
        if allow_no_warp
        else ""
    )
    return ConfirmationRequired(
        f"VPN gateway action '{action}' requires operator confirmation. "
        f"{no_warp_warning}"
        f"Pass '--confirm-token {generated_token}' to execute.",
        token=generated_token,
    )


def validate(args: list[Any]) -> list[str]:
    if not VPN_API_TOKEN and os.getenv("SKIP_VPN_TOKEN_CHECK", "").lower() not in {"1", "true", "yes"}:
        raise ValidationError("VPN_API_TOKEN is not configured; refusing unauthenticated VPN gateway control.")

    if not args:
        return ["status"]

    clean_args, token = _extract_token(args)
    if not clean_args:
        return ["status"]

    action = clean_args[0].lower()
    if action not in ALLOWED_ACTIONS:
        raise ValidationError(f"Unsupported vpn_ctl action '{action}'. Allowed: {', '.join(sorted(ALLOWED_ACTIONS))}")

    profile: str | None = None
    if action == "switch":
        if len(clean_args) < 2 or not clean_args[1]:
            raise ValidationError("Action 'switch' requires a profile filename (e.g. '02_de.conf')")
        profile = clean_args[1]
        if not PROFILE_RE.fullmatch(profile) or ".." in profile:
            raise ValidationError(f"Invalid profile filename: {profile}")

    if action in MUTATING_ACTIONS:
        allow_no_warp = action == "switch" and is_no_warp(profile)
        payload_details = {"action": action, "profile": profile, "allow_no_warp": allow_no_warp}
        if token:
            if not confirmation_manager.verify_and_consume("vpn_ctl", token, payload_details):
                raise ValidationError("Invalid or expired confirmation token")
        else:
            raise _confirmation_required(action, allow_no_warp, payload_details)

    return [action, profile] if profile else [action]


def execute(args: list[str], timeout: int = 30) -> dict[str, Any]:
    action = str(args[0]).strip().lower()
    profile = args[1] if len(args) > 1 else None

    endpoint_map = {
        "status": ("GET", "/status", None),
        "list": ("GET", "/profiles", None),
        "switch": ("POST", "/switch", {"profile": profile, "allow_no_warp": is_no_warp(profile)} if profile else None),
        "rotate": ("POST", "/rotate", None),
        "check": ("POST", "/check", None),
    }

    method, path, payload = endpoint_map[action]
    url = f"{VPN_GATEWAY_URL}{path}"

    headers = {"Accept": "application/json"}
    if VPN_API_TOKEN:
        headers["Authorization"] = f"Bearer {VPN_API_TOKEN}"

    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=float(timeout)) as resp:
            raw = read_limited_response(resp, max_bytes=262144).decode("utf-8")
            body = json.loads(raw) if raw else {}
            return {
                "returncode": 0,
                "action": action,
                "gateway": body,
            }
    except urllib.error.HTTPError as exc:
        # H2/H3: не теряем детали 403 (no_WARP без флага), 409 (switch/rotate
        # in progress) и 503 (rolled_back/restored_profile) — парсим detail из тела.
        err_body = exc.read(4096).decode("utf-8", errors="replace")
        detail = err_body
        try:
            parsed = json.loads(err_body)
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict) and "detail" in parsed:
            detail = json.dumps(parsed["detail"], ensure_ascii=False)
        raise RuntimeError(f"VPN gateway returned HTTP {exc.code} on '{action}': {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"VPN gateway request failed on '{action}': {exc}") from exc
