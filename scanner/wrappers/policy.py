#!/usr/bin/env python3

from pathlib import Path
from typing import Any

import yaml


POLICY_FILE = (
    Path(__file__).resolve().parents[1]
    / "configs"
    / "policy.yaml"
)


class PolicyError(Exception):
    pass


def load_policy() -> dict[str, Any]:

    if not POLICY_FILE.exists():
        raise PolicyError(
            f"Policy file missing: {POLICY_FILE}"
        )

    with POLICY_FILE.open(
        "r",
        encoding="utf-8",
    ) as f:
        policy = yaml.safe_load(f) or {}

    if not isinstance(policy, dict):
        raise PolicyError(
            "Policy root must be a mapping"
        )

    return policy


def get_tool_policy(
    tool: str,
) -> dict[str, Any]:

    policy = load_policy()

    tools = policy.get(
        "tools",
        {},
    )

    if not isinstance(tools, dict):
        raise PolicyError(
            "'tools' must be a mapping"
        )

    if tool not in tools:
        raise PolicyError(
            f"Tool '{tool}' is not defined in policy"
        )

    config = tools[tool]

    if not isinstance(config, dict):
        raise PolicyError(
            f"Policy for '{tool}' must be a mapping"
        )

    return config


def check_tool(
    tool: str,
) -> dict[str, Any]:

    config = get_tool_policy(tool)

    if not config.get(
        "enabled",
        False,
    ):
        raise PolicyError(
            f"Tool '{tool}' is disabled"
        )

    return config


def get_tool_cache_ttl(
    tool: str,
    default: int = 0,
) -> int:
    """Return configured cache_ttl (in seconds) for a tool from policy.yaml."""
    try:
        config = get_tool_policy(tool)
        ttl = int(config.get("cache_ttl", default))
        return max(0, ttl)
    except Exception:
        return max(0, int(default))