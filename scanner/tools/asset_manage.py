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
    export_asset_report,
    get_asset,
    list_assets,
    maintain_database,
    upsert_asset,
)
from wrappers.validation import ValidationError
from storage.fact_graph import maintain_graph

VALID_ACTIONS = {"upsert", "get", "list", "set_ownership", "set_lifecycle", "ack", "maintain", "export", "health"}
# PR-12: html/xlsx — standalone-файлы (wrappers/exporters.py, stdlib-only);
# markdown/json — прежнее поведение без изменений.
VALID_EXPORT_FORMATS = {"markdown", "json", "html", "xlsx"}

# Batch 17 / PR-6: строгие per-action whitelist'ы ключей opts. Раньше их имели
# только export/maintain; для остальных действий опечатка в ключе (например,
# "lifcycle") молча дропалась и превращалась в тихий дефолт. Ключи exactly
# соответствуют плоским MCP-параметрам server.asset_manage (Batch 16) плюс
# служебный 'force' для maintain.
VALID_ACTION_OPTS = {
    "upsert": {"asset_type", "ownership", "lifecycle", "notes"},
    "get": {"asset_type"},
    "list": {"ownership", "lifecycle", "limit"},
    "set_ownership": {"ownership"},
    "set_lifecycle": {"lifecycle"},
    "ack": {"event_ids"},
    "maintain": {
        "keep_snapshots",
        "ack_retention_days",
        "keep_runs",
        "observation_retention_days",
        "include_graph",
        "force",
    },
    "export": {"format", "events_limit", "include_acknowledged"},
    # Batch 19 / PR-8: read-only health-срез — опций у действия нет вообще.
    "health": set(),
}


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError(
            "Usage: asset_manage <upsert|get|list|set_ownership|set_lifecycle|ack|maintain|export|health> [target] [options_json]"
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

    # Batch 17 / PR-6: неизвестные ключи opts отклоняются ЯВНО для каждого
    # действия (со списком допустимых ключей) — раньше это делалось только для
    # export/maintain, остальные действия молча дропали опечатки.
    allowed_opts = VALID_ACTION_OPTS[action]
    unknown = sorted(set(opts) - allowed_opts)
    if unknown:
        raise ValidationError(f"Unsupported option(s) for '{action}': {unknown}. Allowed: {sorted(allowed_opts)}")

    if action in {"upsert", "get", "set_ownership", "set_lifecycle", "export"} and not target:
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

    if action == "export":
        fmt = str(opts.get("format", "markdown")).strip().lower()
        if fmt not in VALID_EXPORT_FORMATS:
            raise ValidationError(f"format must be one of {sorted(VALID_EXPORT_FORMATS)}")
        opts["format"] = fmt
        if "events_limit" in opts and opts["events_limit"] is not None:
            try:
                opts["events_limit"] = int(opts["events_limit"])
            except (TypeError, ValueError):
                raise ValidationError("'events_limit' must be an integer") from None
        if "include_acknowledged" in opts and opts["include_acknowledged"] is not None:
            opts["include_acknowledged"] = bool(opts["include_acknowledged"])

    if action == "maintain":
        # Операторское принудительное обслуживание всегда идёт с force=True.
        opts["force"] = True
        for opt_key in ("keep_snapshots", "ack_retention_days", "keep_runs", "observation_retention_days"):
            if opt_key in opts and opts[opt_key] is not None:
                try:
                    opts[opt_key] = int(opts[opt_key])
                except (TypeError, ValueError):
                    raise ValidationError(f"'{opt_key}' must be an integer") from None
        if "include_graph" in opts and opts["include_graph"] is not None:
            opts["include_graph"] = bool(opts["include_graph"])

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

    if action == "export":
        # Batch 15 / PR-4: сводный отчёт по активу (Markdown или JSON).
        # PR-12: standalone html/xlsx additionally collect the fact-graph
        # subgraph into the report file.
        fmt = str(opts.get("format", "markdown")).strip().lower()
        result = export_asset_report(
            target=target,
            fmt=fmt,
            events_limit=int(opts.get("events_limit", 50)),
            include_acknowledged=bool(opts.get("include_acknowledged", True)),
        )
        # r3-fix: если граф для цели пуст (graph_nodes == 0), это не должно
        # прятаться за чистым success — актив не связан с fact-графом.
        # Сам отчёт продолжает отдаваться, добавляем только degraded-маркер.
        try:
            graph_nodes = int(result.get("graph_nodes") or 0)
        except (TypeError, ValueError):
            graph_nodes = 0
        if fmt in {"html", "xlsx"} and result.get("status") == "success" and graph_nodes == 0:
            result["degraded"] = True
            reasons = result.get("degraded_reasons")
            if not isinstance(reasons, list):
                reasons = []
            if "asset_not_linked_to_graph" not in reasons:
                reasons.append("asset_not_linked_to_graph")
            result["degraded_reasons"] = reasons
        return result

    if action == "health":
        # Batch 19 / PR-8: read-only компактный срез хранилища/квот без
        # ротации/VACUUM (для «посмотреть состояние» дёшево и частo).
        from wrappers.health import collect_storage_health

        health = collect_storage_health()
        health["action"] = "health"
        return health

    if action == "maintain":
        # Batch 14 / PR-3: принудительная ротация снапшотов, очистка ack-событий,
        # очистка просроченного api_cache и компактивизация assets.db.
        # Batch 18 / PR-7: то же действие обслуживает и fact_graph.db
        # (include_graph, по умолчанию True) — best-effort: недоступная БД
        # графа даёт понятный статус в секции graph, не роняя весь ответ.
        result = maintain_database(
            keep_snapshots=int(opts.get("keep_snapshots", 30)),
            ack_retention_days=int(opts.get("ack_retention_days", 90)),
            force=bool(opts.get("force", True)),
        )
        if bool(opts.get("include_graph", True)):
            try:
                graph_result: dict = maintain_graph(
                    keep_runs=int(opts.get("keep_runs", 100)),
                    observation_retention_days=int(opts.get("observation_retention_days", 90)),
                    force=bool(opts.get("force", True)),
                )
            except Exception as exc:  # noqa: BLE001 — graph-секция строго best-effort
                graph_result = {"status": "error", "error": f"fact_graph maintenance unavailable: {exc}"}
        else:
            graph_result = {"status": "skipped", "reason": "include_graph=False"}
        # Batch 19 / PR-8: компактный health-срез хранилища/квот после ротации —
        # оператор видит состояние одним вызовом; срез строго best-effort.
        try:
            from wrappers.health import collect_storage_health

            health_result: dict = collect_storage_health()
        except Exception as exc:  # noqa: BLE001 — health-секция строго best-effort
            health_result = {"status": "error", "error": f"health snapshot unavailable: {exc}"}
        return {
            "status": "success",
            "action": "maintain",
            "snapshots_deleted": result["snapshots_deleted"],
            "events_deleted": result["events_deleted"],
            "cache_entries_deleted": result.get("cache_entries_deleted", 0),
            "optimized": result["optimized"],
            "skipped": result.get("skipped", False),
            "graph": graph_result,
            "health": health_result,
        }

    return {"status": "error", "error": f"Unhandled action: {action}"}
