#!/usr/bin/env python3
"""Autonomous JARM TLS fingerprint generator via high-speed Go engine (jarmscan)."""

from __future__ import annotations

import ipaddress
import os
import subprocess
import urllib.parse
from wrappers.validation import ValidationError, check_target, validate_port

BIN_PATH = "/opt/tools/bin/jarm"
FALLBACK_BIN = "/opt/tools/bin/jarmscan"


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: jarm <host_or_domain> [port]")

    raw_host = str(args[0]).strip()
    if "://" in raw_host:
        raw_host = urllib.parse.urlsplit(raw_host).hostname or ""
    else:
        raw_host = raw_host.split(":")[0]

    port = 443
    if len(args) == 2:
        port = validate_port(args[1])

    ok, public_ips, err = check_target(raw_host)
    if not ok:
        raise ValidationError(err)
    if not public_ips:
        raise ValidationError("Target has no validated public IP")

    return [raw_host, public_ips[0], port]


def execute(args: list, timeout: int = 35) -> dict:
    if len(args) == 3:
        display_host, pinned_ip, port = args[0], args[1], int(args[2])
    else:
        display_host, pinned_ip, port = validate(list(args))

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_formatted = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
    target_str = f"{ip_formatted}:{port}"

    bin_to_use = BIN_PATH if os.path.exists(BIN_PATH) else (FALLBACK_BIN if os.path.exists(FALLBACK_BIN) else None)
    if not bin_to_use:
        return {
            "status": "error",
            "host": display_host,
            "port": port,
            "error": f"JARM binary missing: {BIN_PATH}",
        }

    # -r 2: два повторных прогона на сбойный проба — одиночные обрывы JARM после
    # активного сканирования портов (rate-limit/дроп burst'а) перестают быть финальным
    # «failed» и не провоцируют ложный NOT TESTABLE.
    cmd = [bin_to_use, "-r", "2", "-q", target_str]

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        stdout = proc.stdout.strip()
        stderr = proc.stderr.strip()

        jarm_hash = ""
        combined_output = f"{stdout}\n{stderr}"
        for token in combined_output.split():
            clean = token.strip()
            if len(clean) == 62 and all(c in "0123456789abcdefABCDEF" for c in clean):
                jarm_hash = clean
                break

        if jarm_hash and jarm_hash == "0" * 62:
            # v1.2.5 (P3): 62 нуля — сервер отклонил/оборвал все TLS-пробы;
            # это не валидный JARM-отпечаток. Честный not_testable вместо
            # error-смеси: raw_jarm сохраняется, причина явная.
            return {
                "status": "not_testable",
                "testable": False,
                "host": display_host,
                "pinned_ip": pinned_ip,
                "port": port,
                "jarm": None,
                "fingerprint": None,
                "raw_jarm": "0" * 62,
                "reason": "all_zero_tls_probes_rejected",
                "message": "All JARM TLS probes were rejected or failed (all-zero fingerprint); no valid JARM value could be computed.",
            }

        if not jarm_hash:
            err_msg = stderr or stdout or "No TLS response"
            return {
                # Batch 20B (P2.6): "error" вместо "failed" — единый словарь
                # статусов executor/API ("success"/"partial"/"error");
                # "failed" не покрывался ни одной веткой обработки статусов.
                "status": "error",
                "host": display_host,
                "pinned_ip": pinned_ip,
                "port": port,
                "error": f"Target did not respond to TLS probes: {err_msg[:120]}",
                "egress_hint": (
                    "10-packet JARM ClientHello bursts on non-standard ports may be filtered by "
                    "Cloudflare WARP; retry on a no_WARP gateway profile if the port is confirmed open."
                ),
            }

        return {
            "status": "success",
            "host": display_host,
            "pinned_ip": pinned_ip,
            "port": port,
            "jarm": jarm_hash,
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "host": display_host,
            "port": port,
            "error": f"Execution timed out after {timeout}s",
        }
    except Exception as e:
        return {
            "status": "error",
            "host": display_host,
            "port": port,
            "error": str(e),
        }
