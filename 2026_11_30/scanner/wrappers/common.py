#!/usr/bin/env python3

from __future__ import annotations

import json
import os
import tempfile
import time

from datetime import datetime, timezone
from functools import wraps
from pathlib import Path


BASE_DIR = Path(
    os.getenv(
        "SCANNER_DATA_DIR",
        Path(__file__).resolve().parents[1],
    )
)

LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "audit.jsonl"

AUDIT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_HTTP_BYTES = 1024 * 1024  # 1 MB


def now() -> str:
    """Current UTC timestamp."""
    return datetime.now(
        timezone.utc
    ).isoformat()


def ensure_log_dir() -> None:
    """Create log directory if missing."""
    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )


def _rotate_log_if_needed() -> None:
    """Rotate audit.jsonl -> audit.jsonl.1 when the size cap is hit."""
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > AUDIT_MAX_BYTES:
            backup = LOG_FILE.with_suffix(LOG_FILE.suffix + ".1")
            if backup.exists():
                backup.unlink()
            LOG_FILE.rename(backup)
    except OSError:
        pass


def audit(event: dict) -> None:
    """Append event to audit log."""
    ensure_log_dir()
    _rotate_log_if_needed()

    event["time"] = now()

    with LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as f:
        f.write(
            json.dumps(
                event,
                ensure_ascii=False,
            )
            + "\n"
        )


def atomic_write_json(target_path: str | Path, payload: dict) -> None:
    """Atomically write a JSON dictionary to disk via mkstemp + fsync + os.replace."""
    target = str(target_path)
    parent_dir = os.path.dirname(target) or "."
    os.makedirs(parent_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".job_", suffix=".tmp", dir=parent_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            json.dump(payload, tmp_f, indent=2, ensure_ascii=False)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_limited_response(resp, max_bytes: int = DEFAULT_MAX_HTTP_BYTES) -> bytes:
    """Read HTTP response stream up to max_bytes and fail fast on oversized payloads."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Upstream HTTP response exceeded maximum size ({max_bytes} bytes)")
    return raw


def success(
    data=None,
    code: str | None = None,
) -> dict:
    """Successful tool result."""
    return {
        "status": "success",
        "data": data,
        "error": None,
        "code": code,
    }


def failure(
    message: str,
    code: str = "tool_error",
) -> dict:
    """Failed tool result."""
    return {
        "status": "error",
        "data": None,
        "error": message,
        "code": code,
    }


def timed(func):
    """Add execution time measurement."""
    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.time()

        result = func(
            *args,
            **kwargs,
        )

        if not isinstance(result, dict):
            result = {
                "status": "success",
                "data": result,
            }

        result["execution_time"] = round(
            time.time() - start,
            3,
        )

        return result

    return wrapper