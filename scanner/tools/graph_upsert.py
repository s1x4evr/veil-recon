#!/usr/bin/env python3
"""Batch 9: батч-upsert фактов и связей в SQLite-граф (storage/fact_graph.py)."""

from __future__ import annotations

import json
from typing import Any

from storage.fact_graph import upsert_graph
from wrappers.validation import ValidationError


def _parse_options(raw: Any) -> dict:
    opts: dict = {}
    if isinstance(raw, dict):
        opts = raw
    elif isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid options JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValidationError("Options JSON must be an object")
        opts = parsed
    elif raw is not None:
        raise ValidationError("Options must be a JSON object")
    return opts


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: graph_upsert [options_json]")

    opts = _parse_options(args[0])

    for field in ("entities", "relations"):
        if field in opts and opts[field] is not None and not isinstance(opts[field], list):
            raise ValidationError(f"Field '{field}' must be a list")
        if field in opts and opts[field] is None:
            opts[field] = []

    if not opts.get("entities") and not opts.get("relations"):
        raise ValidationError("At least one of 'entities' or 'relations' is required")

    return [opts]


def execute(args: list, timeout: int = 15) -> dict:
    (opts,) = args
    result = upsert_graph(
        entities=opts.get("entities") or [],
        relations=opts.get("relations") or [],
        run_id=opts.get("run_id"),
        target=opts.get("target"),
        runbook=opts.get("runbook"),
    )
    return {
        "status": "success",
        "entities_upserted": result["entities_upserted"],
        "relations_upserted": result["relations_upserted"],
        "run_id": result["run_id"],
    }
