#!/usr/bin/env python3
"""Safe crawler wrapper for ProjectDiscovery Katana with SSRF IP-pinning."""

from __future__ import annotations

import ipaddress
import json
import shutil
import subprocess
import urllib.parse

from wrappers.common import run_process_soft_timeout
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, parse_and_validate_url, parse_literal

DEFAULT_TIMEOUT = 60
KATANA_BIN = shutil.which("katana") or "/usr/local/bin/katana"


def _soft_budget(timeout: int) -> tuple[float | None, float | None]:
    """Batch 16 (PR-5): (soft_timeout, grace_seconds) из policy.yaml."""
    try:
        cfg = check_tool("katana")
        return cfg.get("soft_timeout"), cfg.get("grace_seconds")
    except Exception:
        return None, None


def _pin_url(raw_url: str, pinned_ip: str) -> tuple[str, str | None]:
    """SC-05: rewrite only plain-HTTP URLs to the validated IP.

    For https the hostname must stay in the URL: replacing it with an IP literal breaks
    the TLS ServerName (katana has no `-sni` flag), so the origin either rejects the
    request or answers with a default vhost, and the crawl silently returns nothing.
    HTTPS crawls keep the hostname and rely on the pre-execution SSRF validation plus
    `-e private-ips` and the gateway dnsmasq (`stop-dns-rebind`, `bogus-priv`).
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
    """Return [display_url, probe_url, host_header, depth, pinned_ip]."""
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

    return [norm_url, pinned_url, host_header or "", str(depth), public_ips[0]]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if len(args) == 5:
        display_url, pinned_url, host_header, depth_str, pinned_ip = args
    else:
        display_url, pinned_url, host_header, depth_str, pinned_ip = validate(list(args))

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
        # SC-05: never crawl private/loopback neighbours (covers the unpinned https path).
        "-e",
        "private-ips",
    ]
    if host_header:
        cmd.extend(["-H", f"Host: {host_header}"])

    try:
        soft_timeout, grace_seconds = _soft_budget(timeout)
        proc = run_process_soft_timeout(
            cmd,
            timeout=timeout,
            soft_timeout=soft_timeout,
            grace_seconds=grace_seconds,
        )

        # JSONL-парсинг с милосердием к обрезанной последней строке.
        endpoints: list[dict] = []
        crawl_errors: list[str] = []
        for line in proc["stdout"].splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(record, dict):
                continue

            # SC-20: katana reports per-target failures as JSONL records with `error`.
            if record.get("error"):
                crawl_errors.append(str(record["error"]))
                continue

            request_info = record.get("request", {})
            response_info = record.get("response", {})
            endpoints.append(
                {
                    "endpoint": request_info.get("endpoint") or record.get("endpoint") or record.get("url"),
                    "method": request_info.get("method") or record.get("method") or "GET",
                    "status_code": response_info.get("status_code") or record.get("status_code"),
                }
            )

        unique_endpoints = {item["endpoint"]: item for item in endpoints if item.get("endpoint")}

        stderr_text = (proc.get("stderr") or "").strip()
        notable_stderr = [
            ln.strip()
            for ln in stderr_text.splitlines()
            if ln.strip() and ("rror" in ln or "ailed" in ln or "imeout" in ln)
        ]

        if proc.get("soft_timed_out"):
            soft_meta = {
                "soft_timeout_seconds": soft_timeout,
                "elapsed_seconds": proc.get("elapsed_seconds"),
                "terminated_by": proc.get("terminated_by"),
                "grace_seconds": grace_seconds,
            }
            if unique_endpoints:
                # Валидные эндпоинты собраны -> честный partial.
                return {
                    "status": "partial",
                    "target": display_url,
                    "depth": int(depth_str),
                    "pinned_ip": pinned_ip,
                    "count": len(unique_endpoints),
                    "endpoints": list(unique_endpoints.values())[:150],
                    "errors": crawl_errors[:10],
                    "degraded": True,
                    "degraded_reasons": ["soft_timeout"],
                    "timed_out": True,
                    "soft_timeout_meta": soft_meta,
                    "error": f"katana crawl stopped at soft timeout; {len(unique_endpoints)} endpoint(s) kept",
                }
            # Ни одного эндпоинта -> честный error (timeout).
            return {
                "status": "error",
                "code": "timeout",
                "target": display_url,
                "returncode": proc.get("returncode"),
                "errors": crawl_errors[:10],
                "timed_out": True,
                "soft_timeout_meta": soft_meta,
                "error": f"Katana crawl timed out at soft timeout ({soft_meta['elapsed_seconds']}s elapsed) with no endpoints collected",
            }

        if not unique_endpoints and (proc.get("returncode", 0) != 0 or crawl_errors or notable_stderr):
            err_msg = (
                "; ".join(crawl_errors[:3])
                or "; ".join(notable_stderr[:3])
                or stderr_text[-1000:]
                or f"katana exited with code {proc.get('returncode')}"
            )
            return {
                "status": "error",
                "target": display_url,
                "returncode": proc.get("returncode"),
                "errors": crawl_errors[:10],
                "error": err_msg[-1000:],
            }

        return {
            "status": "success",
            "target": display_url,
            "depth": int(depth_str),
            "pinned_ip": pinned_ip,
            "count": len(unique_endpoints),
            "endpoints": list(unique_endpoints.values())[:150],
            "errors": crawl_errors[:10],
        }

    except subprocess.TimeoutExpired:  # pragma: no cover — раннер не бросает его; страховка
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
