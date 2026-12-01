#!/usr/bin/env python3
"""Safe wafw00f wrapper for Web Application Firewall detection with SSRF IP-pinning."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
from subprocess import TimeoutExpired, run
import tempfile
import urllib.parse

from wrappers.validation import (
    ValidationError,
    parse_and_validate_url,
    parse_literal,
)

DEFAULT_TIMEOUT = 45


def _pin_url(raw_url: str, pinned_ip: str) -> tuple[str, str | None]:
    parsed = urllib.parse.urlsplit(raw_url)
    hostname = parsed.hostname or ""
    if parse_literal(hostname) is not None:
        return raw_url, None

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
    new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urllib.parse.urlunsplit(
        (parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment)
    )
    return pinned_url, parsed.netloc


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: wafw00f <url>")

    raw = str(args[0]).strip()
    if not raw.startswith(("http://", "https://")):
        raw = f"https://{raw}"

    norm_url, _, _, public_ips = parse_and_validate_url(raw)
    pinned_url, host_header = _pin_url(norm_url, public_ips[0])
    return [norm_url, pinned_url, host_header or ""]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if len(args) == 3:
        display_url, pinned_url, host_header = args
    else:
        display_url, pinned_url, host_header = validate(list(args))

    binary = shutil.which("wafw00f") or "/opt/tools/bin/wafw00f"

    command = [
        binary,
        pinned_url,
        "-f", "json",
        "-o", "-",
    ]

    headers_tmp_path: str | None = None
    try:
        if host_header:
            fd, headers_tmp_path = tempfile.mkstemp(prefix="wafw00f_hdr_", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as hf:
                hf.write(f"Host: {host_header}\n")
            command.extend(["-H", headers_tmp_path])

        result = run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except TimeoutExpired:
        return {
            "status": "error",
            "url": display_url,
            "wafs": [],
            "error": f"wafw00f timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "status": "error",
            "url": display_url,
            "wafs": [],
            "error": f"wafw00f execution failed: {exc}",
        }
    finally:
        if headers_tmp_path:
            try:
                os.unlink(headers_tmp_path)
            except OSError:
                pass

    detected_wafs = []
    try:
        raw_output = result.stdout.strip()
        if raw_output:
            parsed = json.loads(raw_output)
            if isinstance(parsed, list):
                detected_wafs = parsed
            elif isinstance(parsed, dict):
                detected_wafs = [parsed]
    except json.JSONDecodeError:
        pass

    return {
        "url": display_url,
        "wafs": detected_wafs,
        "raw_output": result.stdout.strip() if not detected_wafs else None,
        "returncode": result.returncode,
        "stderr": result.stderr,
    }