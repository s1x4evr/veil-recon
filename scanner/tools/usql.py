#!/usr/bin/env python3
"""Safe multi-database inspection tool via usql."""

from __future__ import annotations

import json
from subprocess import run, TimeoutExpired
import urllib.parse

from wrappers.validation import (
    ValidationError,
    check_target,
    validate_port,
)

DEFAULT_TIMEOUT = 15

SUPPORTED_DRIVERS = {
    "mysql": 3306,
    "mariadb": 3306,
    "postgres": 5432,
    "postgresql": 5432,
    "mssql": 1433,
    "sqlserver": 1433,
    "clickhouse": 9000,
    "oracle": 1521,
}


def validate(args: list | str) -> list:
    """Validate database connection parameters and target host.

    Usage: usql <driver> <host> <port> <user> <password> <database> [query]
    """
    if isinstance(args, str):
        cleaned = args.replace("\u00a0", " ")
        args = [part.strip() for part in cleaned.split() if part.strip()]
    elif isinstance(args, list):
        args = [a.replace("\u00a0", " ") if isinstance(a, str) else a for a in args]
        if len(args) == 1 and isinstance(args[0], str) and " " in args[0]:
            args = [part.strip() for part in args[0].split() if part.strip()]

    if not isinstance(args, list) or len(args) < 6:
        got_count = len(args) if isinstance(args, list) else 0
        raise ValidationError(
            f"Usage: usql <driver> <host> <port> <user> <password> <database> [query]. "
            f"Got {got_count} args (expected at least 6).\n"
            f"Supported drivers: {', '.join(sorted(set(SUPPORTED_DRIVERS.keys())))}"
        )

    driver = str(args[0]).lower().strip()
    if driver not in SUPPORTED_DRIVERS:
        raise ValidationError(
            f"Unsupported driver '{driver}'. Allowed: {', '.join(sorted(set(SUPPORTED_DRIVERS.keys())))}"
        )

    raw_host = str(args[1]).strip()
    port = validate_port(args[2])
    user = str(args[3]).strip()

    password = "" if args[4] is None else str(args[4])
    database = "" if args[5] is None else str(args[5]).strip()

    query = "SELECT 1;"
    if len(args) > 6 and args[6] is not None and str(args[6]).strip():
        query = str(args[6]).strip()

    ok, public_ips, err = check_target(raw_host)
    if not ok:
        raise ValidationError(f"Target host validation failed: {err}")

    target_ip = public_ips[0]

    return [
        driver,
        target_ip,
        port,
        user,
        password,
        database,
        query,
    ]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Execute a database query using usql with JSON output."""
    driver, target_ip, port, user, password, database, query = args

    encoded_user = urllib.parse.quote(user, safe="")
    encoded_pass = urllib.parse.quote(password, safe="")
    auth_part = f"{encoded_user}:{encoded_pass}@" if (encoded_user or encoded_pass) else ""
    db_part = f"/{urllib.parse.quote(database, safe='')}" if database else ""

    # Batch 20A (P1.4): IPv6-литерал в DSN обязан быть в квадратных скобках,
    # иначе «:» адреса конфликтует с разделителем host:port и DSN не парсится.
    host_part = f"[{target_ip}]" if ":" in str(target_ip) else str(target_ip)

    dsn = f"{driver}://{auth_part}{host_part}:{port}{db_part}"

    cmd = [
        "/opt/tools/bin/usql",
        "-C",
        "-q",
        "--json",
        "-c",
        query,
        dsn,
    ]

    try:
        proc = run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except TimeoutExpired:
        return {
            "status": "error",
            "target": target_ip,
            "port": port,
            "driver": driver,
            "error": f"Database query timed out after {timeout}s",
            "egress_hint": "Direct DB ports require a no_WARP gateway profile if blocked by Cloudflare WARP.",
        }
    except Exception as exc:
        return {
            "status": "error",
            "target": target_ip,
            "port": port,
            "driver": driver,
            "error": str(exc),
        }

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or proc.stdout.strip() or "Database query failed"
        if password:
            err_msg = err_msg.replace(password, "******").replace(encoded_pass, "******")

        return {
            "status": "error",
            "target": target_ip,
            "port": port,
            "driver": driver,
            "returncode": proc.returncode,
            "error": err_msg,
            "egress_hint": "Direct DB ports require a no_WARP gateway profile if blocked by Cloudflare WARP.",
        }

    raw_output = proc.stdout.strip()
    rows = []

    if raw_output:
        try:
            parsed = json.loads(raw_output)
            rows = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            rows = [{"raw_result": line} for line in raw_output.splitlines() if line.strip()]

    return {
        "status": "success",
        "target": target_ip,
        "port": port,
        "driver": driver,
        "database": database,
        "rows": rows[:50],
        "total_rows": len(rows),
    }
