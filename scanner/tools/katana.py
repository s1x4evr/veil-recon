#!/usr/bin/env python3
"""Safe crawler wrapper for ProjectDiscovery Katana with SSRF IP-pinning."""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import urllib.parse

from wrappers.validation import ValidationError, parse_and_validate_url, parse_literal

DEFAULT_TIMEOUT = 60
KATANA_BIN = shutil.which("katana") or "/usr/local/bin/katana"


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
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: katana <url_or_domain> [depth]")

    raw_target = str(args[0]).strip()
    if not raw_target:
        raise ValidationError("Target URL or domain is empty")

    if not raw_target.startswith(("http://", "https://")):
        target_url = f"https://{raw_target}"
    else:
        target_url = raw_target

    norm_url, _, _, public_ips = parse_and_validate_url(target_url)
    pinned_url, host_header = _pin_url(norm_url, public_ips[0])

    depth = 2
    if len(args) >= 2:
        try:
            depth = int(args[1])
            if not (1 <= depth <= 3):
                raise ValidationError("Crawl depth must be between 1 and 3")
        except ValueError as exc:
            raise ValidationError("Depth parameter must be an integer") from exc

    return [norm_url, pinned_url, host_header or "", str(depth)]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if len(args) == 4:
        display_url, pinned_url, host_header, depth_str = args
    else:
        display_url, pinned_url, host_header, depth_str = validate(list(args))

    if not shutil.which("katana") and not shutil.which(KATANA_BIN):
        return {
            "status": "error",
            "target": display_url,
            "error": f"katana binary not found at '{KATANA_BIN}'",
        }

    cmd = [
        KATANA_BIN,
        "-u",
        pinned_url,
        "-depth",
        depth_str,
        "-crawl-duration",
        "30s",
        "-concurrency",
        "5",
        "-rate-limit",
        "10",
        "-timeout",
        "10",
        "-silent",
        "-jsonl",
        "-no-color",
        "-disable-update-check",
    ]
    if host_header:
        cmd.extend(["-H", f"Host: {host_header}"])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        endpoints: list[dict] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                request_info = record.get("request", {})
                response_info = record.get("response", {})
                endpoints.append(
                    {
                        "endpoint": request_info.get("endpoint") or record.get("endpoint"),
                        "method": request_info.get("method", "GET"),
                        "status_code": response_info.get("status_code"),
                    }
                )
            except json.JSONDecodeError:
                continue

        unique_endpoints = {item["endpoint"]: item for item in endpoints if item.get("endpoint")}

        if proc.returncode != 0 and not unique_endpoints:
            err_msg = (proc.stderr or "").strip()[-1000:] or f"katana exited with code {proc.returncode}"
            return {
                "status": "error",
                "target": display_url,
                "returncode": proc.returncode,
                "error": err_msg,
            }

        return {
            "status": "success",
            "target": display_url,
            "depth": int(depth_str),
            "count": len(unique_endpoints),
            "endpoints": list(unique_endpoints.values())[:150],
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "target": display_url,
            "error": f"Katana crawl timed out after {timeout} seconds",
        }
    except Exception as exc:
        return {
            "status": "error",
            "target": display_url,
            "error": str(exc),
        }