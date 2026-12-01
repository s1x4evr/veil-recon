#!/usr/bin/env python3
"""Execute web searches with advanced dorks via local SearXNG."""

from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import time
import urllib.parse
import urllib.request

from wrappers.validation import ValidationError

# SC-26: endpoint comes from the environment (compose sets SEARXNG_URL); the literal is
# only the fallback for the default docker network.
SEARXNG_URL = os.getenv("SEARXNG_URL", "http://searxng:8080/search")
DEFAULT_TIMEOUT = 20
MAX_QUERY_LENGTH = 512
MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MB

LOCK_DIR = Path(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner")) / "locks"
RATE_LIMIT_FILE = LOCK_DIR / "web_search.lock"
MIN_INTERVAL_SECONDS = 2.5

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8"
    ),
    "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    "Sec-Ch-Ua": '"Chromium";v="128", "Not;A=Brand";v="24", "Google Chrome";v="128"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Linux"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}


def _enforce_rate_limit(min_delay: float = MIN_INTERVAL_SECONDS) -> None:
    LOCK_DIR.mkdir(parents=True, exist_ok=True)
    sleep_needed = 0.0

    with open(RATE_LIMIT_FILE, "a+", encoding="utf-8") as f:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            f.seek(0)
            raw = f.read().strip()
            now = time.time()
            last_called = float(raw) if raw else 0.0
            elapsed = now - last_called
            if last_called > 0 and elapsed < min_delay:
                sleep_needed = min_delay - elapsed
                next_ts = last_called + min_delay
            else:
                next_ts = now

            f.seek(0)
            f.truncate()
            f.write(f"{next_ts:.6f}")
            f.flush()
        except ValueError:
            f.seek(0)
            f.truncate()
            f.write(f"{time.time():.6f}")
            f.flush()
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)

    if sleep_needed > 0:
        time.sleep(sleep_needed)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 1:
        raise ValidationError("Usage: web_search <query> [max_results]")
    query = str(args[0]).strip()
    if not query:
        raise ValidationError("Search query cannot be empty")
    if len(query) > MAX_QUERY_LENGTH:
        raise ValidationError(f"Search query exceeds maximum length ({MAX_QUERY_LENGTH})")

    limit = 10
    if len(args) > 1:
        try:
            limit = max(1, min(int(args[1]), 30))
        except (ValueError, TypeError):
            pass
    return [query, limit]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    # args приходят сырыми из REST/MCP (`["query", "3"]`), поэтому нормализуем через
    # validate: limit обязан быть int, иначе `raw_results[:limit]` падает.
    query, limit = validate(list(args))

    _enforce_rate_limit()

    params = urllib.parse.urlencode({
        "q": query,
        "format": "json",
        "categories": "general",
    })
    url = f"{SEARXNG_URL}?{params}"
    req = urllib.request.Request(url, headers=BROWSER_HEADERS)

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_RESPONSE_BYTES).decode("utf-8", errors="ignore"))
            raw_results = data.get("results", [])

            results = []
            for item in raw_results[:limit]:
                results.append({
                    "title": item.get("title", ""),
                    "url": item.get("url", ""),
                    "snippet": item.get("content", ""),
                    "engine": item.get("engine", ""),
                })

            # SC-20: пустая выдача из-за отвалившихся движков — не «ничего не найдено».
            dead_engines = data.get("unresponsive_engines", [])
            status = "partial" if (not results and dead_engines) else "success"

            return {
                "status": status,
                "query": query,
                "count": len(results),
                "results": results,
                "unresponsive_engines": dead_engines,
                **({
                    "error": f"SearXNG engines returned no data: {dead_engines}"
                } if status == "partial" else {}),
            }
    except Exception as exc:
        return {
            "status": "error",
            "query": query,
            "error": str(exc),
        }