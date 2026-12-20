#!/usr/bin/env python3
"""List available declarative workflow pipelines (configs/workflows/*.yaml)."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.workflow_engine import (  # noqa: E402
    ValidationError,
    list_workflow_names,
    load_workflow,
)


def _workflow_summary(workflow: dict) -> dict:
    """Компактное описание: шаги, условия, инструменты — без внутренних деталей."""
    return {
        "name": workflow["name"],
        "version": workflow["version"],
        "description": workflow["description"],
        "target_type": workflow["target_type"],
        "worker_timeout": workflow["worker_timeout"],
        "steps": [
            {
                "id": step["id"],
                "when": step["when"],
                "parallel": step["parallel"],
                "each": step["each"],
                "tools": [task["tool"] for task in step["tasks"]],
            }
            for step in workflow["steps"]
        ],
    }


def validate(args: list[str]) -> list[str]:
    if not isinstance(args, list) or len(args) > 1:
        raise ValidationError("Usage: workflow_list [workflow_name]")
    if len(args) == 1 and args[0]:
        name = str(args[0]).strip().lower()
        if name.endswith(".yaml"):
            name = name[:-5]
        if not name:
            raise ValidationError("Usage: workflow_list [workflow_name]")
        load_workflow(name)  # Бросает ValidationError, если воркфлоу нет/битый.
        return [name]
    return [""]


def execute(args: list[str], timeout: int = 10) -> dict:
    name = str(args[0]).strip() if args and args[0] else ""

    if name:
        workflow = load_workflow(name)
        return {
            "status": "success",
            "action": "get",
            "workflow": _workflow_summary(workflow),
        }

    workflows = []
    errors = {}
    for candidate in list_workflow_names():
        try:
            workflows.append(_workflow_summary(load_workflow(candidate)))
        except Exception as exc:
            # Битый YAML одного файла не должен ломать весь список.
            errors[candidate] = str(exc)[:200]

    result: dict = {
        "status": "success",
        "action": "list",
        "count": len(workflows),
        "workflows": workflows,
        "hint": "Run with workflow_list('<name>') for step details; launch via workflow_run('<name>', '<target>').",
    }
    if errors:
        result["load_errors"] = errors
    return result
