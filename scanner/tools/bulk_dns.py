#!/usr/bin/env python3
"""High-speed concurrent DNS resolver for bulk domain lists with SSRF validation."""

from __future__ import annotations

import concurrent.futures
import ipaddress
import socket
import urllib.parse

from wrappers.validation import ValidationError, is_public, validate_dns_name

DEFAULT_TIMEOUT = 30
MAX_BATCH_SIZE = 100


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError(
            "Usage: bulk_dns <domain1,domain2,...> or pass list of domains"
        )

    raw_targets = []
    for item in args:
        if isinstance(item, list):
            raw_targets.extend(item)
        elif isinstance(item, str):
            raw_targets.extend(
                [x.strip() for x in item.replace(";", ",").split(",") if x.strip()]
            )

    cleaned = []
    seen = set()
    for target in raw_targets:
        t = str(target).strip().lower()
        if "://" in t:
            t = urllib.parse.urlsplit(t).hostname or ""
        else:
            t = t.split(":")[0].strip()

        if not t:
            continue

        norm_domain = validate_dns_name(t)
        if norm_domain not in seen:
            seen.add(norm_domain)
            cleaned.append(norm_domain)

    if not cleaned:
        raise ValidationError("No valid domains provided")

    if len(cleaned) > MAX_BATCH_SIZE:
        raise ValidationError(
            f"Batch size {len(cleaned)} exceeds maximum allowed ({MAX_BATCH_SIZE})"
        )

    return [cleaned]


def _resolve_one(domain: str) -> dict:
    try:
        ascii_domain = domain.encode("idna").decode("ascii")
        infos = socket.getaddrinfo(
            ascii_domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
        public_ips = set()
        blocked_nonpublic = False
        for info in infos:
            ip_str = info[4][0]
            try:
                addr = ipaddress.ip_address(ip_str)
                if is_public(addr):
                    public_ips.add(addr.compressed)
                else:
                    blocked_nonpublic = True
            except ValueError:
                continue

        if blocked_nonpublic and not public_ips:
            return {
                "domain": domain,
                "status": "blocked_nonpublic",
                "ips": [],
            }

        return {
            "domain": domain,
            "status": "resolved",
            "ips": sorted(public_ips),
        }
    except socket.gaierror:
        return {
            "domain": domain,
            "status": "nxdomain",
            "ips": [],
        }
    except Exception as e:
        return {
            "domain": domain,
            "status": "error",
            "error": str(e),
            "ips": [],
        }


def execute(args: list, timeout: int = DEFAULT_TIMEOUT, max_workers: int = 30) -> dict:
    targets = args[0]
    results = {}
    resolved_count = 0
    nxdomain_count = 0
    timed_out_count = 0
    batch_deadline = max(2.0, float(timeout) - 2.0)

    executor = concurrent.futures.ThreadPoolExecutor(
        max_workers=min(max_workers, max(1, len(targets)))
    )
    try:
        future_to_dom = {executor.submit(_resolve_one, dom): dom for dom in targets}
        try:
            for future in concurrent.futures.as_completed(future_to_dom, timeout=batch_deadline):
                dom = future_to_dom[future]
                try:
                    res = future.result()
                except Exception as exc:
                    res = {"domain": dom, "status": "error", "error": str(exc)[:80], "ips": []}
                results[dom] = res
                if res["status"] == "resolved":
                    resolved_count += 1
                elif res["status"] == "nxdomain":
                    nxdomain_count += 1
        except concurrent.futures.TimeoutError:
            for future, dom in future_to_dom.items():
                if dom not in results:
                    future.cancel()
                    timed_out_count += 1
                    results[dom] = {
                        "domain": dom,
                        "status": "timeout",
                        "ips": [],
                    }
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    return {
        "status": "partial" if timed_out_count > 0 else "success",
        "total": len(targets),
        "resolved": resolved_count,
        "nxdomain": nxdomain_count,
        "timed_out": timed_out_count,
        "records": results,
    }