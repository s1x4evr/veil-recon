#!/usr/bin/env python3
"""Record tool output snapshot into SQLite and compute delta events."""

from __future__ import annotations

import json
import re
from typing import Any

from wrappers.common import BASE_DIR
from wrappers.storage import record_snapshot
from wrappers.validation import ValidationError

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) < 3:
        raise ValidationError(
            "Usage: asset_snapshot <target> <source_tool> <payload_json_or_job_id> [asset_type] [ownership]"
        )

    target = str(args[0]).strip()
    if not target:
        raise ValidationError("target cannot be empty")

    source_tool = str(args[1]).strip().lower()
    if not source_tool:
        raise ValidationError("source_tool cannot be empty")

    raw_payload = args[2]
    payload: dict[str, Any]

    if isinstance(raw_payload, dict):
        payload = raw_payload
    elif isinstance(raw_payload, str):
        candidate = raw_payload.strip()
        if UUID_RE.fullmatch(candidate):
            job_file = BASE_DIR / "jobs" / f"{candidate.lower()}.json"
            if not job_file.is_file():
                raise ValidationError(f"Job file not found for job_id: {candidate}")
            try:
                with job_file.open("r", encoding="utf-8") as jf:
                    job_data = json.load(jf)
            except Exception as exc:
                raise ValidationError(f"Failed to read job file: {exc}") from exc

            # Batch 20A (P1.5): "partial" — терминальный статус с результатами
            # (Batch 16): снимок деградации должен уметь фиксироваться.
            if job_data.get("status") not in {"finished", "success", "partial"}:
                raise ValidationError(f"Job {candidate} is not finished yet (status={job_data.get('status')})")
            payload = job_data
        else:
            try:
                parsed = json.loads(candidate)
                if not isinstance(parsed, dict):
                    raise ValidationError("Payload JSON must be an object")
                payload = parsed
            except json.JSONDecodeError as exc:
                raise ValidationError(f"Invalid payload JSON or job_id: {exc}") from exc
    else:
        raise ValidationError("Payload must be a JSON object, JSON string, or job_id UUID")

    asset_type = str(args[3]).strip().lower() if len(args) > 3 and args[3] else None
    ownership = str(args[4]).strip().lower() if len(args) > 4 and args[4] else None

    return [target, source_tool, payload, asset_type, ownership]


def execute(args: list, timeout: int = 15) -> dict:
    target, source_tool, payload, asset_type, ownership = args

    res = record_snapshot(
        target=target,
        source_tool=source_tool,
        raw_payload=payload,
        asset_type=asset_type,
        ownership=ownership,
    )

    return {
        "status": "success",
        "target": res["asset"]["target"],
        "asset_id": res["asset"]["id"],
        "ownership": res["asset"]["ownership"],
        "lifecycle": res["asset"]["lifecycle"],
        "source_tool": res["source_tool"],
        "snapshot_id": res["snapshot_id"],
        "changed": res["changed"],
        "baseline_created": res["baseline_created"],
        "events_count": len(res["events"]),
        "events": res["events"],
    }
