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

# SC-27: wafw00f `-H <file>` does not *add* headers — wafw00f/lib/evillib.py does
# `if head: self.headers = head`, i.e. the file REPLACES the built-in header set.
# Writing only `Host:` made every pinned probe run with python-requests defaults and
# broke the User-Agent-based detection heuristics, so the full default set is written.
# NB: wafw00f parses the file with `line.split(':', 2)` and silently drops lines that
# yield more than 2 parts, therefore header values must not contain a second colon
# (upstream's own `... rv:130.0) ...` User-Agent would be discarded).
WAFW00F_DEFAULT_HEADERS: tuple[str, ...] = (
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8",
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Accept-Language: en-US,en;q=0.5",
    "Upgrade-Insecure-Requests: 1",
    "Sec-Fetch-Dest: document",
    "Sec-Fetch-Mode: navigate",
    "Sec-Fetch-Site: cross-site",
    "Priority: u=0, i",
    "DNT: 1",
)

# wafw00f logs failures through `logging` with the `LEVEL:wafw00f:message` format.
WAFW00F_ERROR_PREFIXES = ("ERROR:wafw00f:", "CRITICAL:wafw00f:")


def _pin_url(raw_url: str, pinned_ip: str) -> tuple[str, str | None]:
    """SC-06: pin only plain-HTTP targets to the validated IP.

    For https, swapping the hostname for an IP literal breaks the TLS ServerName
    (wafw00f has no `-sni`), so the handshake fails and wafw00f reports the site as
    down. HTTPS checks keep the hostname and rely on the pre-execution SSRF validation
    plus the gateway dnsmasq (`stop-dns-rebind`, `bogus-priv`).
    """
    parsed = urllib.parse.urlsplit(raw_url)
    hostname = parsed.hostname or ""
    if parse_literal(hostname) is not None:
        return raw_url, None

    if parsed.scheme == "https":
        return raw_url, None

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
    new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urllib.parse.urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))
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
        "-f",
        "json",
        "-o",
        "-",
    ]

    headers_tmp_path: str | None = None
    try:
        if host_header:
            fd, headers_tmp_path = tempfile.mkstemp(prefix="wafw00f_hdr_", suffix=".txt")
            with os.fdopen(fd, "w", encoding="utf-8") as hf:
                # SC-27: full default header set + Host of the original vhost.
                for line in WAFW00F_DEFAULT_HEADERS:
                    hf.write(f"{line}\n")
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

    # SC-20: wafw00f exits 0 even when the target was unreachable (it logs
    # `ERROR:wafw00f:Site <host> appears to be down`), so stderr decides whether an
    # empty `wafs` list means "no WAF" or "nothing was measured".
    log_errors = [
        line.strip()
        for line in (result.stderr or "").splitlines()
        if line.strip().startswith(WAFW00F_ERROR_PREFIXES)
    ]

    if not detected_wafs and (log_errors or result.returncode != 0):
        reason = "; ".join(log_errors[:3]) or (result.stderr or "").strip()[-500:]
        return {
            "status": "error",
            "url": display_url,
            "wafs": [],
            "raw_output": result.stdout.strip() if not detected_wafs else None,
            "returncode": result.returncode,
            "stderr": result.stderr,
            "error": f"wafw00f could not probe the target: {reason[-500:]}",
        }

    return {
        "status": "success",
        "url": display_url,
        "wafs": detected_wafs,
        "raw_output": result.stdout.strip() if not detected_wafs else None,
        "returncode": result.returncode,
        "stderr": result.stderr,
    }
