#!/usr/bin/env python3
"""Breach status verification via XposedOrNot public API."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

from wrappers.common import read_limited_response
from wrappers.validation import ValidationError

DEFAULT_TIMEOUT = 10
EMAIL_REGEX = re.compile(r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$')


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: email_breach_check <email_address>")

    email = str(args[0]).strip().lower()
    if not EMAIL_REGEX.fullmatch(email):
        raise ValidationError("Invalid email address format.")

    return [email]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    email = args[0]
    encoded_email = urllib.parse.quote(email, safe="")
    url = f"https://api.xposedornot.com/v1/check-email/{encoded_email}"

    headers = {
        "User-Agent": "Hermes-Defensive-Audit-Platform/1.0",
        "Accept": "application/json",
    }

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(read_limited_response(resp).decode("utf-8"))

            raw_breaches = data.get("breaches", [])
            if raw_breaches and isinstance(raw_breaches[0], list):
                breach_list = [str(b) for b in raw_breaches[0] if b]
            elif isinstance(raw_breaches, list):
                breach_list = [str(b) for b in raw_breaches if b]
            else:
                breach_list = []

            return {
                "status": "success",
                "email": email,
                "breached": len(breach_list) > 0,
                "breach_count": len(breach_list),
                "breaches": breach_list,
                "source": "XposedOrNot",
            }

    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "status": "success",
                "email": email,
                "breached": False,
                "breach_count": 0,
                "breaches": [],
                "source": "XposedOrNot",
            }
        if exc.code == 429:
            return {
                "status": "error",
                "error": "Rate limit exceeded on XposedOrNot API. Please wait a minute.",
            }
        return {"status": "error", "error": f"HTTP {exc.code}: {exc.reason}"}

    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}