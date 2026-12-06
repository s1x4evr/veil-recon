#!/usr/bin/env python3
"""Batch 9: детерминированный delta-diff двух прогонов графа (или всё после since)."""

from __future__ import annotations

import json
from typing import Any

from storage.fact_graph import diff_runs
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
        raise ValidationError("Usage: graph_diff [options_json]")

    opts = _parse_options(args[0])

    if not opts.get("since") and not str(opts.get("target") or "").strip():
        raise ValidationError("Either 'target' or 'since' is required")
    if opts.get("since") and (opts.get("target") or opts.get("base_run_id") or opts.get("head_run_id")):
        raise ValidationError("'since' is mutually exclusive with target/run ids")
    if bool(opts.get("base_run_id")) != bool(opts.get("head_run_id")):
        raise ValidationError("'base_run_id' and 'head_run_id' must be provided together")

    return [opts]


def execute(args: list, timeout: int = 10) -> dict:
    (opts,) = args
    result = diff_runs(
        target=opts.get("target"),
        base_run_id=opts.get("base_run_id"),
        head_run_id=opts.get("head_run_id"),
        since=opts.get("since"),
    )
    return {"status": "success", **result}
