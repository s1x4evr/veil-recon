#!/usr/bin/env python3
"""Batch 9: обход SQLite-графа фактов (глубина 1-2) от корня (kind, value)."""

from __future__ import annotations

import json
from typing import Any

from storage import graph_rules
from storage.fact_graph import query_graph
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
        raise ValidationError("Usage: graph_query [options_json]")

    opts = _parse_options(args[0])

    if not str(opts.get("kind") or "").strip():
        raise ValidationError("Field 'kind' is required")
    if not str(opts.get("value") or "").strip():
        raise ValidationError("Field 'value' is required")
    if "rel_types" in opts and opts["rel_types"] is not None:
        if not isinstance(opts["rel_types"], list):
            raise ValidationError("Field 'rel_types' must be a list")

    return [opts]


def _as_int(value, field: str) -> int:
    """Числовой параметр → int; нечисловой вход даёт ValidationError без ValueError."""
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"Field '{field}' must be an integer") from None


def execute(args: list, timeout: int = 10) -> dict:
    (opts,) = args
    result = query_graph(
        kind=str(opts["kind"]),
        value=str(opts["value"]),
        depth=_as_int(opts.get("depth", 1), "depth"),
        rel_types=opts.get("rel_types"),
        since=opts.get("since"),
        limit=_as_int(opts.get("limit", 50), "limit"),
    )
    payload: dict = {"status": "success", **result}
    # PR-13: best-effort прогон YAML-правил по графу — ошибка движка правил
    # не должна ронять graph_query; поведение всех существующих ключей
    # не изменяется.
    try:
        rule_res = graph_rules.evaluate_rules(target=str(opts["value"]))
        payload["rule_findings"] = rule_res.get("findings", [])
    except Exception:  # noqa: BLE001 — правила строго best-effort поверх графа
        payload["rule_findings"] = []
    return payload
