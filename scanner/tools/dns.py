#!/usr/bin/env python3

"""Safe DNS & PTR lookup wrapper."""

from __future__ import annotations

import ipaddress
from subprocess import run

from wrappers.validation import (
    ValidationError,
    is_public,
    parse_literal,
    validate_dns_name,
    validate_ip_literal,
)


_ALLOWED_TYPES = {
    "A",
    "AAAA",
    "MX",
    "TXT",
    "NS",
    "CNAME",
    "SOA",
    "PTR",
    "CAA",
    "SRV",
}


def validate(
    args,
) -> list:
    """Validate DNS and Reverse DNS arguments."""
    if not isinstance(args, list):
        raise ValidationError("dns arguments must be a list")

    if len(args) not in {1, 2}:
        raise ValidationError("Usage: dns <hostname-or-ip> [A|AAAA|MX|TXT|NS|CNAME|SOA|PTR|CAA|SRV]")

    raw_target = str(args[0]).strip()
    is_ip = parse_literal(raw_target) is not None

    if is_ip:
        target = validate_ip_literal(raw_target)
        record_type = "PTR" if len(args) == 1 else str(args[1]).strip().upper()
        if record_type != "PTR":
            raise ValidationError("IP addresses only support PTR queries")
    else:
        target = validate_dns_name(raw_target)
        if len(args) == 1:
            record_type = "A"
        else:
            # D-4 (v1.2.6): неизвестный record_type больше НЕ молча
            # подменяется на "A" — строгая проверка с перечнем допустимых
            # типов (валидатор вызывается до execute(), поэтому в раннер
            # не проходит невалидный тип ни при каком пути вызова).
            record_type = str(args[1]).strip().upper()
            if record_type not in _ALLOWED_TYPES:
                raise ValidationError(
                    f"Unknown record_type {record_type!r}. "
                    f"Allowed DNS record types: {', '.join(sorted(_ALLOWED_TYPES))}"
                )

    return [
        target,
        record_type,
    ]


def execute(
    args,
    timeout=60,
):
    """Execute a validated DNS/PTR query."""
    target = args[0]
    record_type = args[1]

    if record_type == "PTR":
        cmd = ["dig", "+short", "-x", target]
    else:
        cmd = ["dig", "+short", target, record_type]

    result = run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    raw_records = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    filtered_private = False

    if record_type in {"A", "AAAA"}:
        records = []
        for rec in raw_records:
            try:
                addr = ipaddress.ip_address(rec)
                if is_public(addr):
                    records.append(addr.compressed)
                else:
                    filtered_private = True
            except ValueError:
                records.append(rec)
    else:
        records = raw_records

    payload = {
        "target": target,
        "type": record_type,
        "records": records,
        "returncode": result.returncode,
        "stderr": result.stderr,
    }
    if filtered_private:
        payload["filtered_private"] = True
    return payload
