#!/usr/bin/env python3
"""Manage EASM assets lifecycle, ownership tags, and event acknowledgements."""

from __future__ import annotations

import json
from typing import Any

from wrappers.storage import (
    VALID_ASSET_TYPES,
    VALID_LIFECYCLE,
    VALID_OWNERSHIP,
    acknowledge_events,
    get_asset,
    list_assets,
    upsert_asset,
)
from wrappers.validation import ValidationError

VALID_ACTIONS = {"upsert", "get", "list", "set_ownership", "set_lifecycle", "ack"}


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError(
            "Usage: asset_manage <upsert|get|list|set_ownership|set_lifecycle|ack> [target] [options_json]"
        )

    action = str(args[0]).strip().lower()
    if action not in VALID_ACTIONS:
        raise ValidationError(f"Unsupported action '{action}'. Allowed: {sorted(VALID_ACTIONS)}")

    target = str(args[1]).strip() if len(args) > 1 and args[1] is not None else ""
    opts: dict[str, Any] = {}

    if len(args) > 2 and args[2] is not None:
        if isinstance(args[2], dict):
            opts = args[2]
        elif isinstance(args[2], str) and args[2].strip():
            try:
                parsed = json.loads(args[2])
                if not isinstance(parsed, dict):
                    raise ValidationError("Options JSON must be an object")
                opts = parsed
            except json.JSONDecodeError as exc:
                raise ValidationError(f"Invalid options JSON: {exc}") from exc

    if action in {"upsert", "get", "set_ownership", "set_lifecycle"} and not target:
        raise ValidationError(f"Action '{action}' requires a target")

    if action == "set_ownership":
        own = str(opts.get("ownership", "")).strip().lower()
        if own not in VALID_OWNERSHIP:
            raise ValidationError(f"ownership must be one of {sorted(VALID_OWNERSHIP)}")

    if action == "set_lifecycle":
        life = str(opts.get("lifecycle", "")).strip().lower()
        if life not in VALID_LIFECYCLE:
            raise ValidationError(f"lifecycle must be one of {sorted(VALID_LIFECYCLE)}")

    if "asset_type" in opts and opts["asset_type"] is not None:
        atype = str(opts["asset_type"]).strip().lower()
        if atype not in VALID_ASSET_TYPES:
            raise ValidationError(f"asset_type must be one of {sorted(VALID_ASSET_TYPES)}")
        opts["asset_type"] = atype

    if action == "upsert":
        if "ownership" in opts and opts["ownership"] is not None:
            own = str(opts["ownership"]).strip().lower()
            if own not in VALID_OWNERSHIP:
                raise ValidationError(f"ownership must be one of {sorted(VALID_OWNERSHIP)}")
            opts["ownership"] = own
        if "lifecycle" in opts and opts["lifecycle"] is not None:
            life = str(opts["lifecycle"]).strip().lower()
            if life not in VALID_LIFECYCLE:
                raise ValidationError(f"lifecycle must be one of {sorted(VALID_LIFECYCLE)}")
            opts["lifecycle"] = life

    if action == "ack":
        event_ids = opts.get("event_ids")
        has_ids = isinstance(event_ids, list) and len(event_ids) > 0
        if not target and not has_ids:
            raise ValidationError("Action 'ack' requires either 'target' or non-empty 'event_ids'")

    return [action, target, opts]


def execute(args: list, timeout: int = 10) -> dict:
    action, target, opts = args

    if action == "upsert":
        asset, is_new = upsert_asset(
            target=target,
            asset_type=opts.get("asset_type"),
            ownership=opts.get("ownership"),
            lifecycle=opts.get("lifecycle"),
            notes=opts.get("notes"),
        )
        return {
            "status": "success",
            "action": "upsert",
            "created": is_new,
            "asset": asset,
        }

    if action == "get":
        asset = get_asset(target)
        if asset is None:
            return {
                "status": "error",
                "error": f"Asset '{target}' not found",
            }
        return {
            "status": "success",
            "action": "get",
            "asset": asset,
        }

    if action == "list":
        assets = list_assets(
            ownership=opts.get("ownership"),
            lifecycle=opts.get("lifecycle", "active"),
            limit=int(opts.get("limit", 100)),
        )
        return {
            "status": "success",
            "action": "list",
            "count": len(assets),
            "assets": assets,
        }

    if action == "set_ownership":
        asset, _ = upsert_asset(
            target=target,
            ownership=str(opts["ownership"]).strip().lower(),
        )
        return {
            "status": "success",
            "action": "set_ownership",
            "asset": asset,
        }

    if action == "set_lifecycle":
        asset, _ = upsert_asset(
            target=target,
            lifecycle=str(opts["lifecycle"]).strip().lower(),
        )
        return {
            "status": "success",
            "action": "set_lifecycle",
            "asset": asset,
        }

    if action == "ack":
        event_ids = opts.get("event_ids")
        acked = acknowledge_events(
            target=target or None,
            event_ids=event_ids if isinstance(event_ids, list) else None,
        )
        return {
            "status": "success",
            "action": "ack",
            "acknowledged_count": acked,
        }

    return {"status": "error", "error": f"Unhandled action: {action}"}