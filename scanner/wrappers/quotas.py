#!/usr/bin/env python3
"""Unified local quota tracker and rate-limiter for external API services."""

from __future__ import annotations

from datetime import datetime, timezone
import fcntl
import json
import os
import tempfile
import time

QUOTA_FILE = os.path.join(
    os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "quotas.json"
)
QUOTA_LOCK_FILE = QUOTA_FILE + ".lock"

SERVICE_CONFIGS = {
    "censys": {"limit": 100, "period": "month", "min_interval": 0.0},
    "virustotal": {"limit": 500, "period": "day", "min_interval": 15.0},
    "abuseipdb": {"limit": 1000, "period": "day", "min_interval": 0.5},
    "urlscan": {"limit": 1000, "period": "day", "min_interval": 1.0},
    "otx": {"limit": 2000, "period": "day", "min_interval": 0.2},
    "circl": {"limit": 100, "period": "day", "min_interval": 0.5},
    # SC-15: abuse.ch aggregates up to 3 upstream calls per indicator, xposedornot is one call.
    "abuse_ch": {"limit": 200, "period": "day", "min_interval": 0.5},
    # Ключ назван по реальному бэкенду: tools/email_breach_check.py ходит в
    # api.xposedornot.com, а не в api.haveibeenpwned.com (hibp — только род операций).
    "xposedornot": {"limit": 100, "period": "day", "min_interval": 1.0},
}

DEFAULT_SERVICE_CONFIG = {"limit": 30, "period": "day", "min_interval": 1.0}


def _read_quota_file() -> dict:
    if not os.path.isfile(QUOTA_FILE):
        return {}
    try:
        with open(QUOTA_FILE, "r", encoding="utf-8") as f:
            content = f.read().strip()
            return json.loads(content) if content else {}
    except Exception:
        return {}


def _write_quota_file_atomic(data: dict) -> None:
    quota_dir = os.path.dirname(QUOTA_FILE)
    os.makedirs(quota_dir, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".quotas_", suffix=".tmp", dir=quota_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            json.dump(data, tmp_f, indent=2)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, QUOTA_FILE)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _evaluate_period_state(rec: dict, cfg: dict, now_dt: datetime) -> tuple[int, float, bool]:
    """Compute effective (spent, last_reset_epoch, was_reset) across UTC day/month boundaries."""
    last_reset_epoch = rec.get("last_reset_epoch", 0)
    current_spent = int(rec.get("spent", 0))

    need_reset = False
    last_dt = (
        datetime.fromtimestamp(last_reset_epoch, timezone.utc)
        if last_reset_epoch
        else None
    )

    if not last_dt:
        need_reset = True
    elif cfg["period"] == "day":
        if now_dt.date() != last_dt.date():
            need_reset = True
    elif cfg["period"] == "month":
        if (now_dt.year, now_dt.month) != (last_dt.year, last_dt.month):
            need_reset = True

    if need_reset:
        current_spent = 0
        if cfg["period"] == "day":
            period_start = now_dt.replace(
                hour=0, minute=0, second=0, microsecond=0
            )
        else:
            period_start = now_dt.replace(
                day=1, hour=0, minute=0, second=0, microsecond=0
            )
        last_reset_epoch = period_start.timestamp()

    return current_spent, last_reset_epoch, need_reset


def check_and_deduct(service: str, cost: int = 1) -> tuple[bool, dict]:
    cfg = SERVICE_CONFIGS.get(service, DEFAULT_SERVICE_CONFIG)
    now_dt = datetime.now(timezone.utc)
    now_epoch = now_dt.timestamp()

    os.makedirs(os.path.dirname(QUOTA_LOCK_FILE), exist_ok=True)
    sleep_time = 0.0

    with open(QUOTA_LOCK_FILE, "a+", encoding="utf-8") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        try:
            data = _read_quota_file()
            rec = data.get(service, {})
            last_call_epoch = rec.get("last_call_epoch", 0)

            current_spent, last_reset_epoch, _ = _evaluate_period_state(rec, cfg, now_dt)

            remaining = cfg["limit"] - current_spent
            if remaining < cost:
                return False, {
                    "service": service,
                    "status": "quota_exhausted",
                    "spent": current_spent,
                    "remaining": remaining,
                    "limit": cfg["limit"],
                    "period": cfg["period"],
                    "required": cost,
                    "resets_at": "next " + cfg["period"] + " boundary (UTC)",
                }

            min_int = cfg.get("min_interval", 0.0)
            target_call_epoch = now_epoch
            if min_int > 0 and last_call_epoch > 0:
                elapsed = now_epoch - last_call_epoch
                if elapsed < min_int:
                    sleep_time = min_int - elapsed
                    target_call_epoch = last_call_epoch + min_int

            data[service] = {
                "spent": current_spent + cost,
                "remaining": remaining - cost,
                "limit": cfg["limit"],
                "period": cfg["period"],
                "last_reset_epoch": last_reset_epoch,
                "last_call_epoch": target_call_epoch,
                "last_updated": datetime.now(timezone.utc).isoformat(),
            }
            _write_quota_file_atomic(data)
            ret_payload = dict(data[service])
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)

    if sleep_time > 0:
        time.sleep(sleep_time)

    return True, ret_payload


def refund(service: str, cost: int = 1) -> dict:
    """Return previously deducted quota credits when an upstream API request fails."""
    if cost <= 0:
        return {}

    cfg = SERVICE_CONFIGS.get(service, DEFAULT_SERVICE_CONFIG)
    os.makedirs(os.path.dirname(QUOTA_LOCK_FILE), exist_ok=True)

    with open(QUOTA_LOCK_FILE, "a+", encoding="utf-8") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        try:
            data = _read_quota_file()
            rec = data.get(service)
            if not isinstance(rec, dict):
                return {}

            current_spent = int(rec.get("spent", 0))
            new_spent = max(0, current_spent - int(cost))
            limit_val = int(rec.get("limit", cfg["limit"]))

            rec["spent"] = new_spent
            rec["remaining"] = max(0, limit_val - new_spent)
            rec["last_updated"] = datetime.now(timezone.utc).isoformat()
            data[service] = rec
            _write_quota_file_atomic(data)
            return dict(rec)
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)


def get_all_quotas() -> dict:
    now_dt = datetime.now(timezone.utc)
    os.makedirs(os.path.dirname(QUOTA_LOCK_FILE), exist_ok=True)
    with open(QUOTA_LOCK_FILE, "a+", encoding="utf-8") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        try:
            data = _read_quota_file()
            dirty = False
            result = {}
            for srv, cfg in SERVICE_CONFIGS.items():
                rec = data.get(srv, {})
                spent, last_reset_epoch, was_reset = _evaluate_period_state(rec, cfg, now_dt)
                remaining = max(0, cfg["limit"] - spent)
                if was_reset and rec:
                    rec["spent"] = 0
                    rec["remaining"] = remaining
                    rec["last_reset_epoch"] = last_reset_epoch
                    rec["last_updated"] = now_dt.isoformat()
                    data[srv] = rec
                    dirty = True
                result[srv] = {
                    "spent": spent,
                    "remaining": remaining,
                    "limit": cfg["limit"],
                    "period": cfg["period"],
                    "last_updated": rec.get("last_updated", "never"),
                }
            if dirty:
                _write_quota_file_atomic(data)
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)

    return result