#!/usr/bin/env python3
"""Safe dnsx wrapper for multi-record public DNS resolution."""

from __future__ import annotations

import ipaddress
import json
from subprocess import run

from wrappers.validation import (
    ValidationError,
    is_public,
    resolve_all,
    validate_dns_name,
)

DEFAULT_TIMEOUT = 60


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: dnsx <domain>")

    domain = validate_dns_name(args[0])

    # Reject domains that resolve to non-public / internal addresses
    resolved = resolve_all(domain)
    for addr in resolved:
        if not is_public(addr):
            raise ValidationError(
                f"Domain resolves to a non-public IP address: {addr.compressed}"
            )

    return [domain]


def _filter_public_ips(values: list) -> list[str]:
    clean: list[str] = []
    for item in values:
        try:
            addr = ipaddress.ip_address(str(item).strip())
            if is_public(addr):
                clean.append(addr.compressed)
        except ValueError:
            continue
    return clean


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]

    command = [
        "/opt/tools/bin/dnsx",
        "-silent",
        "-json",
        "-recon",
        "-a",
        "-aaaa",
        "-cname",
        "-mx",
        "-txt",
        "-ns",
        "-soa",
    ]

    result = run(
        command,
        input=f"{domain}\n",
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    records = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            if isinstance(rec, dict):
                if isinstance(rec.get("a"), list):
                    rec["a"] = _filter_public_ips(rec["a"])
                if isinstance(rec.get("aaaa"), list):
                    rec["aaaa"] = _filter_public_ips(rec["aaaa"])
                records.append(rec)
        except json.JSONDecodeError:
            continue

    return {
        "domain": domain,
        "records": records,
        "returncode": result.returncode,
        "stderr": result.stderr,
    }