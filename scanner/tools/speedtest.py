#!/usr/bin/env python3
import time
import urllib.request
from typing import Any

from wrappers.validation import ValidationError

MIN_BYTES = 1_000_000  # 1 MB
MAX_BYTES = 50_000_000  # 50 MB
DEFAULT_DL_BYTES = 15_000_000  # 15 MB
DEFAULT_UL_BYTES = 5_000_000  # 5 MB
CHUNK_SIZE = 65_536

CF_TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
CF_DOWN_URL = "https://speed.cloudflare.com/__down?bytes={size}"
CF_UP_URL = "https://speed.cloudflare.com/__up"

COMMON_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "*/*",
    "Referer": "https://speed.cloudflare.com/",
    "Origin": "https://speed.cloudflare.com",
}


def _parse_int(val: Any, name: str) -> int:
    # Batch 20B (P2.6): ValidationError вместо ValueError — generic-конвенция
    # ошибок executor/API ждёт ValidationError от validate().
    try:
        num = int(val)
    except (TypeError, ValueError) as exc:
        raise ValidationError(f"Parameter '{name}' must be an integer") from exc
    if num < MIN_BYTES or num > MAX_BYTES:
        raise ValidationError(f"Parameter '{name}' must be between {MIN_BYTES} and {MAX_BYTES} bytes")
    return num


def validate(args: list[Any]) -> list[str]:
    dl_bytes = DEFAULT_DL_BYTES
    ul_bytes = DEFAULT_UL_BYTES
    if len(args) >= 1 and args[0] is not None and str(args[0]).strip() != "":
        dl_bytes = _parse_int(args[0], "download_bytes")
    if len(args) >= 2 and args[1] is not None and str(args[1]).strip() != "":
        ul_bytes = _parse_int(args[1], "upload_bytes")
    return [str(dl_bytes), str(ul_bytes)]


def _get_trace(timeout: float) -> dict[str, str]:
    req = urllib.request.Request(CF_TRACE_URL, headers={"User-Agent": COMMON_HEADERS["User-Agent"]})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", errors="replace")
    info: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            info[k.strip()] = v.strip()
    return {
        "exit_ip": info.get("ip", ""),
        "loc": info.get("loc", ""),
        "colo": info.get("colo", ""),
        "warp": info.get("warp", ""),
    }


def _measure_download(num_bytes: int, timeout: float) -> dict[str, Any]:
    url = CF_DOWN_URL.format(size=num_bytes)
    req = urllib.request.Request(url, headers=COMMON_HEADERS)
    t0 = time.perf_counter()
    ttfb_ms = 0.0
    total_read = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        first_chunk = resp.read(CHUNK_SIZE)
        ttfb_ms = (time.perf_counter() - t0) * 1000.0
        total_read += len(first_chunk)
        while True:
            chunk = resp.read(CHUNK_SIZE)
            if not chunk:
                break
            total_read += len(chunk)
    elapsed = max(time.perf_counter() - t0, 1e-6)
    mbps = (total_read * 8.0) / (elapsed * 1_000_000.0)
    return {
        "bytes": total_read,
        "elapsed_s": round(elapsed, 3),
        "ttfb_ms": round(ttfb_ms, 1),
        "mbps": round(mbps, 2),
    }


def _measure_upload(num_bytes: int, timeout: float) -> dict[str, Any]:
    payload = b"\x00" * num_bytes
    headers = dict(COMMON_HEADERS)
    headers["Content-Type"] = "application/octet-stream"
    req = urllib.request.Request(
        CF_UP_URL,
        data=payload,
        headers=headers,
        method="POST",
    )
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        resp.read(1024)
    elapsed = max(time.perf_counter() - t0, 1e-6)
    mbps = (num_bytes * 8.0) / (elapsed * 1_000_000.0)
    return {
        "bytes": num_bytes,
        "elapsed_s": round(elapsed, 3),
        "mbps": round(mbps, 2),
    }


def execute(args: list[str], timeout: int = 30) -> dict[str, Any]:
    validated = validate(args)
    dl_bytes = int(validated[0])
    ul_bytes = int(validated[1])
    per_step_timeout = max(float(timeout) / 2.2, 5.0)

    try:
        trace = _get_trace(timeout=5.0)
        dl = _measure_download(dl_bytes, timeout=per_step_timeout)
        ul = _measure_upload(ul_bytes, timeout=per_step_timeout)
        return {
            "returncode": 0,
            "egress": trace,
            "download": dl,
            "upload": ul,
        }
    except Exception as exc:
        raise RuntimeError(f"Cloudflare speedtest failed: {exc}") from exc
