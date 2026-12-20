#!/usr/bin/env python3
"""Safe dnsx wrapper for multi-record public DNS resolution."""

from __future__ import annotations

import ipaddress
import json
import os

from wrappers.common import run_process_soft_timeout
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    is_public,
    resolve_all,
    validate_dns_name,
)

DEFAULT_TIMEOUT = 60

# Batch 16 (PR-5): бинарник вынесен в константу (override через SCANNER_DNSX_BIN)
# — интеграционные тесты подменяют его на sys.executable-заглушку.
DNSX_BIN = os.getenv("SCANNER_DNSX_BIN") or "/opt/tools/bin/dnsx"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: dnsx <domain>")

    domain = validate_dns_name(args[0])

    # Reject domains that resolve to non-public / internal addresses
    resolved = resolve_all(domain)
    for addr in resolved:
        if not is_public(addr):
            raise ValidationError(f"Domain resolves to a non-public IP address: {addr.compressed}")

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


def _soft_budget(timeout: int) -> tuple[float | None, float | None]:
    """Batch 16 (PR-5): (soft_timeout, grace_seconds) из policy.yaml."""
    try:
        cfg = check_tool("dnsx")
        return cfg.get("soft_timeout"), cfg.get("grace_seconds")
    except Exception:
        return None, None


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]

    command = [
        DNSX_BIN,
        "-silent",
        "-json",
        "-duc",
        "-a",
        "-aaaa",
        "-cname",
        "-mx",
        "-txt",
        "-ns",
        "-soa",
        "-retry",
        "1",
    ]

    soft_timeout, grace_seconds = _soft_budget(timeout)
    result = run_process_soft_timeout(
        command,
        timeout=timeout,
        soft_timeout=soft_timeout,
        grace_seconds=grace_seconds,
        input_text=f"{domain}\n",
    )

    # NDJSON-парсинг с милосердием к обрезанной последней строке.
    records = []
    for line in result["stdout"].splitlines():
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

    if result.get("soft_timed_out"):
        soft_meta = {
            "soft_timeout_seconds": soft_timeout,
            "elapsed_seconds": result.get("elapsed_seconds"),
            "terminated_by": result.get("terminated_by"),
            "grace_seconds": grace_seconds,
        }
        if records:
            # Валидные записи есть -> честный partial.
            return {
                "status": "partial",
                "domain": domain,
                "records": records,
                "returncode": result.get("returncode"),
                "stderr": result.get("stderr"),
                "degraded": True,
                "degraded_reasons": ["soft_timeout"],
                "timed_out": True,
                "soft_timeout_meta": soft_meta,
                "error": f"dnsx stopped at soft timeout; {len(records)} record(s) kept",
            }
        # Пустой/битый вывод при таймауте -> честный error, не пустой success.
        return {
            "status": "error",
            "code": "timeout",
            "domain": domain,
            "records": [],
            "returncode": result.get("returncode"),
            "stderr": result.get("stderr"),
            "timed_out": True,
            "soft_timeout_meta": soft_meta,
            "error": f"dnsx resolution timed out at soft timeout ({soft_meta['elapsed_seconds']}s elapsed); no records collected",
        }

    return {
        "status": "success",
        "domain": domain,
        "records": records,
        "returncode": result.get("returncode"),
        "stderr": result.get("stderr"),
    }
