#!/usr/bin/env python3
"""Load declarative YAML audit runbooks from configs/runbooks/."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

import yaml

from wrappers.validation import ValidationError

RUNBOOKS_DIR = Path(__file__).resolve().parents[1] / "configs" / "runbooks"
RUNBOOK_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _list_available() -> list[dict[str, str]]:
    if not RUNBOOKS_DIR.is_dir():
        return []
    items: list[dict[str, str]] = []
    for path in sorted(RUNBOOKS_DIR.glob("*.yaml")):
        try:
            with path.open("r", encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            items.append(
                {
                    "name": path.stem,
                    "version": str(data.get("version", "1.0")),
                    "description": str(data.get("description", "")).strip(),
                }
            )
        except Exception:
            items.append(
                {
                    "name": path.stem,
                    "version": "unknown",
                    "description": "Failed to parse metadata",
                }
            )
    return items


def list_runbooks() -> list[dict[str, str]]:
    """Публичный реестр ранбуков: имя/версия/описание из configs/runbooks/*.yaml.

    Единый источник для list-ответа ``get_runbook`` и динамического описания
    MCP-инструмента (scanner_mcp/server.py) — никакого захардкоженного списка.
    """
    return _list_available()


def validate(args: list) -> list:
    if not isinstance(args, list):
        raise ValidationError("Usage: get_runbook [runbook_name]")

    if not args or not str(args[0]).strip():
        return [""]

    name = str(args[0]).strip().lower()
    if name.endswith(".yaml"):
        name = name[:-5]

    if not RUNBOOK_NAME_RE.fullmatch(name):
        raise ValidationError(f"Invalid runbook name '{name}'. Allowed characters: a-z, 0-9, '-', '_'.")

    return [name]


def execute(args: list[Any], timeout: int = 10) -> dict[str, Any]:
    name = args[0]

    if not name:
        available = _list_available()
        return {
            "status": "success",
            "action": "list",
            "count": len(available),
            "runbooks": available,
        }

    target_file = RUNBOOKS_DIR / f"{name}.yaml"
    if not target_file.is_file():
        available_names = [r["name"] for r in _list_available()]
        return {
            "status": "error",
            "error": f"Runbook '{name}' not found. Available: {available_names}",
        }

    try:
        with target_file.open("r", encoding="utf-8") as f:
            content = yaml.safe_load(f) or {}
    except Exception as exc:
        return {
            "status": "error",
            "error": f"Failed to parse runbook '{name}': {exc}",
        }

    return {
        "status": "success",
        "action": "get",
        "name": name,
        "runbook": content,
    }
