#!/usr/bin/env python3
"""Retrieve compact delta events for EASM assets from SQLite storage."""

from __future__ import annotations

from wrappers.storage import get_events
from wrappers.validation import ValidationError


def validate(args: list) -> list:
    if not isinstance(args, list):
        raise ValidationError("Usage: asset_diff [target] [include_acknowledged: true|false] [limit]")

    target = ""
    if len(args) >= 1 and args[0] is not None:
        target = str(args[0]).strip()

    include_ack = False
    if len(args) >= 2 and args[1] is not None:
        val = str(args[1]).strip().lower()
        include_ack = val in {"1", "true", "yes", "all"}

    limit = 50
    if len(args) >= 3 and args[2] is not None:
        try:
            limit = max(1, min(int(args[2]), 200))
        except (TypeError, ValueError):
            raise ValidationError("limit must be an integer") from None

    return [target, include_ack, limit]


def execute(args: list, timeout: int = 10) -> dict:
    target, include_ack, limit = args

    events = get_events(
        target=target or None,
        only_unacknowledged=not include_ack,
        limit=limit,
    )

    high_or_crit = sum(
        1 for e in events if e.get("severity") in {"high", "critical"}
    )

    return {
        "status": "success",
        "target_filter": target or "all_active",
        "only_unacknowledged": not include_ack,
        "total_events": len(events),
        "high_severity_count": high_or_crit,
        "events": events,
    }