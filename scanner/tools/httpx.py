#!/usr/bin/env python3
"""Safe httpx wrapper for probing HTTP/HTTPS services with DNS-rebinding protection."""

from __future__ import annotations

import ipaddress
import json
import re
from subprocess import run
from urllib.parse import urlparse, urlunparse

from wrappers.validation import (
    ValidationError,
    check_target,
    validate_port,
)

DEFAULT_TIMEOUT = 60
MAX_HEADER_LENGTH = 1024
MAX_HEADERS_COUNT = 10

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")

DISALLOWED_HEADERS = {
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
}


def validate_header(header: str) -> str:
    if not isinstance(header, str):
        raise ValidationError("Header must be a string")
    if len(header) > MAX_HEADER_LENGTH:
        raise ValidationError("Header exceeds maximum length")
    if "\r" in header or "\n" in header:
        raise ValidationError("Header contains illegal newline characters")
    if ":" not in header:
        raise ValidationError("Header must be in 'Name: Value' format")

    name, _, value = header.partition(":")
    name = name.strip()

    if not name or not HEADER_NAME_RE.match(name):
        raise ValidationError(f"Invalid header name: {name}")
    if name.lower() in DISALLOWED_HEADERS:
        raise ValidationError(f"Header '{name}' is not allowed")

    return f"{name}: {value.strip()}"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _build_pinned_target(raw_target: str, hostname: str, pinned_ip: str) -> tuple[str, str | None]:
    """Pin hostname to validated public IP and return (probe_target, default_host_header)."""
    if _is_ip_literal(hostname):
        return raw_target, None

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip

    if raw_target.startswith(("http://", "https://")):
        parsed = urlparse(raw_target)
        host_header = parsed.netloc
        new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
        pinned_url = urlunparse((parsed.scheme, new_netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
        return pinned_url, host_header

    return ip_host, hostname


def validate(args: list) -> tuple[str, str, str | None, list[str], str | None]:
    """Validate httpx arguments.

    Returns:
        (display_target, probe_target, ports_arg, headers_list, sni_host)

    SC-07: for an https target pinned to a resolved IP the original hostname is kept
    separately so that execute() can pass it as `-sni`. Dialing the IP without SNI makes
    the TLS handshake fail on SNI-dependent origins (nginx default_server / certificate
    mismatch), and httpx then returns an empty probe list that used to look like a
    successful "no web services" result.
    """
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: httpx [-H 'Header: Value']... <target-or-url> [ports]")

    headers: list[str] = []
    positional_args: list[str] = []

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if not isinstance(arg, str):
            raise ValidationError("All arguments must be strings")

        if arg in {"-H", "--header"}:
            if idx + 1 >= len(args):
                raise ValidationError(f"{arg} requires an argument")
            headers.append(validate_header(args[idx + 1]))
            idx += 2
        elif arg.startswith("-H") and len(arg) > 2:
            headers.append(validate_header(arg[2:]))
            idx += 1
        elif arg.startswith("-"):
            raise ValidationError(f"Unsupported httpx option: {arg}")
        else:
            positional_args.append(arg)
            idx += 1

    if not positional_args or len(positional_args) > 2:
        raise ValidationError("Usage: httpx [-H 'Header: Value']... <target-or-url> [ports]")

    if len(headers) > MAX_HEADERS_COUNT:
        raise ValidationError(f"Too many headers (max {MAX_HEADERS_COUNT})")

    raw_target = positional_args[0].strip()

    if raw_target.startswith(("http://", "https://")):
        parsed = urlparse(raw_target)
        hostname = parsed.hostname
    else:
        hostname = raw_target

    if not hostname:
        raise ValidationError("Invalid target host")

    ok, public_ips, error = check_target(hostname)
    if not ok:
        raise ValidationError(error)
    if not public_ips:
        raise ValidationError("Target has no validated public IP")

    probe_target, default_host = _build_pinned_target(raw_target, hostname, public_ips[0])
    has_custom_host = any(h.lower().startswith("host:") for h in headers)
    if default_host and not has_custom_host:
        headers.insert(0, f"Host: {default_host}")

    sni_host: str | None = None
    if default_host and raw_target.startswith("https://"):
        # `Host:` keeps vhost routing, `-sni` keeps TLS ServerName/cert chain meaningful.
        sni_host = hostname

    ports_arg = None
    if len(positional_args) == 2:
        raw_ports = [p.strip() for p in str(positional_args[1]).split(",") if p.strip()]
        for p in raw_ports:
            validate_port(p)
        ports_arg = ",".join(raw_ports)

    return raw_target, probe_target, ports_arg, headers, sni_host


def _classify_empty_result(returncode: int, probe_errors: list[str], stderr: str) -> str | None:
    """SC-20: explain why httpx produced no probes, or None when empty is legitimate."""
    if returncode != 0:
        return f"httpx exited with code {returncode}"
    if probe_errors:
        return "; ".join(probe_errors[:3])

    notable = [
        line.strip()
        for line in (stderr or "").splitlines()
        if line.strip() and ("[ERR]" in line or "rror" in line or "ailed" in line)
    ]
    if notable:
        return "; ".join(notable[:3])
    return None


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if isinstance(args, (tuple, list)) and len(args) == 5:
        display_target, probe_target, ports, headers, sni_host = args
    else:
        display_target, probe_target, ports, headers, sni_host = validate(list(args))

    command = [
        "/opt/tools/bin/httpx",
        "-u",
        probe_target,
        "-silent",
        "-json",
        "-duc",  # SC-20: no version/update check on every probe
        "-nc",    # SC-20: no ANSI colors in captured output
        "-tech-detect",
        "-status-code",
        "-title",
        "-web-server",
        "-probe",
        "-tls-grab",
        "-follow-redirects=false",
    ]

    if sni_host:
        command.extend(["-sni", str(sni_host)])

    for header in headers:
        command.extend(["-H", header])

    if ports:
        command.extend(["-p", ports])

    result = run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    probes: list[dict] = []
    probe_errors: list[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(record, dict) and record.get("error"):
            probe_errors.append(str(record["error"]))
            continue

        probes.append(record)

    if not probes:
        reason = _classify_empty_result(result.returncode, probe_errors, result.stderr)
        if reason:
            return {
                "status": "error",
                "target": display_target,
                "probes": [],
                "errors": probe_errors[:10],
                "returncode": result.returncode,
                "stderr": result.stderr,
                "error": f"httpx probe failed: {reason}",
            }

    return {
        "status": "success",
        "target": display_target,
        "probes": probes,
        "errors": probe_errors[:10],
        "returncode": result.returncode,
        "stderr": result.stderr,
    }
