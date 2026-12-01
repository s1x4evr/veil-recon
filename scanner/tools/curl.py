#!/usr/bin/env python3
"""Safe curl wrapper with IPv4/IPv6 DNS pinning and strict SSRF controls."""

from __future__ import annotations

import ipaddress
import re
from subprocess import run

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
    ip_obj = ipaddress.ip_address(value)
    return f"[{value}]" if ip_obj.version == 6 else value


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
) -> dict[str, str | int]:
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

        for ip in public_ips:
            command.extend(
                [
                    "--resolve",
                    f"{hostname}:{port}:{_format_resolve_ip(ip)}",
                ]
            )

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

    payload: dict[str, str | int | bool] = {
        "returncode": result.returncode,
        "stdout": stdout,
        "stderr": result.stderr,
        "truncated": truncated,
    }

    # CU-02: `--fail` swallows the body, so an empty stdout must not look like "no content".
    if result.returncode != 0:
        payload["error"] = (result.stderr or "").strip() or f"curl exited with code {result.returncode}"

    return payload
