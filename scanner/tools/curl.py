#!/usr/bin/env python3
"""Safe curl wrapper with IPv4/IPv6 DNS pinning and strict SSRF controls."""

from __future__ import annotations

import ipaddress
import re
from subprocess import run
from typing import Any

from wrappers.common import has_global_ipv6, order_pins
from wrappers.validation import (
    ValidationError,
    parse_and_validate_url,
)

MAX_HEADER_LENGTH = 1024
MAX_HEADERS_COUNT = 10

# CU-01: bound the response body twice — curl refuses oversized transfers, and the
# wrapper never returns more than this many bytes to the caller/API layer.
MAX_RESPONSE_BYTES = 2 * 1024 * 1024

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


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _format_resolve_ip(value: str) -> str:
    # CU-03: в аргументе `--resolve host:port:addr` адрес пишется без квадратных
    # скобок — скобки допустимы только в URI.
    return str(ipaddress.ip_address(value))


def validate(args: list) -> tuple[str, bool, list[str]]:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: curl [-I] [-H 'Header: Value']... <http(s)-url>")

    is_head = False
    headers: list[str] = []
    url: str | None = None

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if not isinstance(arg, str):
            raise ValidationError("All arguments must be strings")

        if arg in {"-I", "--head"}:
            if is_head:
                raise ValidationError("Duplicate -I flag")
            is_head = True
            idx += 1
        elif arg in {"-H", "--header"}:
            if idx + 1 >= len(args):
                raise ValidationError(f"{arg} requires an argument")
            headers.append(validate_header(args[idx + 1]))
            idx += 2
        elif arg.startswith("-H") and len(arg) > 2:
            headers.append(validate_header(arg[2:]))
            idx += 1
        elif arg.startswith("-"):
            raise ValidationError(f"Unsupported curl option: {arg}")
        else:
            if url is not None:
                raise ValidationError("Multiple URLs provided")
            url = arg
            idx += 1

    if url is None:
        raise ValidationError("Missing URL argument")

    if len(headers) > MAX_HEADERS_COUNT:
        raise ValidationError(f"Too many headers (max {MAX_HEADERS_COUNT})")

    parse_and_validate_url(url)
    return url, is_head, headers


def execute(
    args: list | tuple,
    timeout: int = 30,
) -> dict[str, Any]:
    if isinstance(args, tuple) and len(args) == 3:
        url, is_head, headers = args
    else:
        url, is_head, headers = validate(list(args))

    _, hostname, port, public_ips = parse_and_validate_url(url)

    command = [
        "curl",
        "--config",
        "/dev/null",
        "--fail",
        "--silent",
        "--show-error",
        "--max-redirs",
        "0",
        "--max-filesize",
        str(MAX_RESPONSE_BYTES),
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--max-time",
        str(timeout),
    ]

    if is_head:
        command.append("--head")

    for header in headers:
        command.extend(["-H", header])

    if not _is_ip_literal(hostname):
        if not public_ips:
            raise ValidationError("Host has no validated public IP addresses")

        ordered = order_pins(public_ips)
        if not has_global_ipv6():
            v4_only = [ip for ip in ordered if ipaddress.ip_address(ip).version == 4]
            if not v4_only:
                # CU-03: единственные валидированные адреса — AAAA, а IPv6-egress
                # в контейнере нет. Честный отказ лучше мгновенной curl-ошибки.
                return {
                    "status": "error",
                    "error": (
                        "Target resolves only to IPv6 (AAAA) addresses but this scanner "
                        "container has no global IPv6 egress — the request cannot be "
                        "pinned. Re-run against an IPv4-reachable host or enable IPv6 "
                        "on the vpn-gate_vpn-egress contour."
                    ),
                    "error_code": "no_ipv6_egress",
                    "pinned_addresses": ordered,
                }
            ordered = v4_only

        # CU-03: curl хранит --resolve по паре host:port и НЕСКОЛЬКО флагов
        # --resolve для одной пары перезаписывают друг друга (работает только
        # последний). Поэтому все адреса отдаются одним аргументом через
        # запятую — curl перебирает их сам.
        command.extend(["--resolve", f"{hostname}:{port}:{','.join(_format_resolve_ip(ip) for ip in ordered)}"])
        resolve_arg = command[-1]
    else:
        resolve_arg = None

    command.extend(["--connect-timeout", str(max(1, min(timeout, 15)))])

    command.append(url)

    result = run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout + 2,
        check=False,
    )

    stdout = result.stdout or ""
    truncated = len(stdout) > MAX_RESPONSE_BYTES
    if truncated:
        stdout = stdout[:MAX_RESPONSE_BYTES]

    payload: dict[str, Any] = {
        "returncode": result.returncode,
        "stdout": stdout,
        "stderr": result.stderr,
        "truncated": truncated,
        "pinned_addresses": public_ips if not _is_ip_literal(hostname) else [hostname],
        "resolve": resolve_arg,
    }

    # CU-02: `--fail` swallows the body, so an empty stdout must not look like "no content".
    if result.returncode != 0:
        payload["error"] = (result.stderr or "").strip() or f"curl exited with code {result.returncode}"
        if result.returncode == 7:
            payload["hint"] = (
                "curl could not establish the TCP connection to the pinned address(es). "
                "Check the egress profile (gateway_profiles / no_WARP) and whether the "
                "pinned port is actually open (naabu/nmap quick) before concluding the "
                "service is down."
            )

    return payload
