#!/usr/bin/env python3

from contextlib import nullcontext
import ipaddress
import json
import logging
import os
from pathlib import Path
from typing import Any

from storage.graph_ingest import ingest_tool_result
from tools.nmap import ConfirmationRequired, pre_validated_execute
from tools.registry import get_tool
from .common import (
    audit,
    failure,
    success,
    timed,
)
from .limits import (
    execution_slot,
)
from .policy import check_tool

logger = logging.getLogger("scanner.executor")

NO_SLOT_TOOLS = {
    "bulk_ip",
    "bulk_dns",
    "enrich_ip",
    "enrich_domain",
    "enrich_cve",
    "cve_enrich",
    "api_limits",
    "web_search",
    "vpn_ctl",
    "speedtest",
    "asset_manage",
    "asset_snapshot",
    "asset_diff",
    "graph_upsert",
    "graph_query",
    "graph_diff",
    "get_runbook",
    "nmap_status",
    "naabu_status",
    "subfinder_status",
    "nuclei_status",
    "testssl_status",
    "ffuf_status",
    "gobuster_status",
}

EXPECTED_VPN_GATEWAY = os.getenv("VPN_GATEWAY", "172.30.0.2").strip()

# Batch 10: результаты этих инструментов автоматически уезжают в SQLite-граф
# фактов (storage/graph_ingest.py, best-effort; выключается через
# SCANNER_GRAPH_AUTO_INGEST=0). Для async `naabu` execute() отдаёт только
# job_id без портов — фактический ингест делает tools/naabu_status.py.
GRAPH_AUTO_INGEST_TOOLS = {"dnsx", "naabu", "httpx"}


def _maybe_graph_ingest(tool: str, result: Any) -> Any:
    """Best-effort авто-ингест: сбой графа никогда не ломает ответ инструмента.

    Batch 11 (F2-1): сбой больше не глотается молча — фиксируется через
    logger.warning, а в ответ добавляется компактное поле `graph_ingest_error`
    (контракт best-effort сохраняется: основной ответ инструмента не ломается).
    """
    if tool not in GRAPH_AUTO_INGEST_TOOLS or not isinstance(result, dict):
        return result
    try:
        summary = ingest_tool_result(tool, result)
        if summary:
            result["graph_ingested"] = summary
    except Exception as exc:
        logger.warning("graph auto-ingest failed for tool=%s: %s", tool, exc)
        try:
            result["graph_ingest_error"] = str(exc)[:200]
        except Exception:
            pass
    return result


def sanitize_args(tool: str, args):
    """Mask sensitive credentials before persisting or logging arguments."""
    if tool == "usql" and isinstance(args, (list, tuple)) and len(args) > 4:
        sanitized = list(args)
        if sanitized[4]:
            sanitized[4] = "******"
        return sanitized
    return args


def _as_run_args(validated_args):
    """Fix: сохранить тип результата validate() при передаче в execute().

    Часть инструментов возвращает из validate() типизированный tuple
    (curl: (url, is_head, headers); httpx: 5-элементный tuple), и execute()
    принимает его как is-validated-форму. Разворачивание [*tuple] в list
    ломало этот контракт: curl.execute() снова уходил в валидатор, где bool/list
    элементы давали «All arguments must be strings» — даже при вызове
    curl(url=...) без каких-либо флагов.
    """
    if isinstance(validated_args, tuple):
        return validated_args
    return list(validated_args)


def _assert_vpn_route() -> None:
    """Fail-closed check verifying default route points through configured VPN gateway."""
    if os.getenv("SKIP_VPN_ROUTE_CHECK", "").lower() in {"1", "true", "yes"}:
        return

    route_file = Path("/proc/net/route")
    if not route_file.is_file():
        raise RuntimeError("VPN routing guard: /proc/net/route is unavailable; refusing outbound execution.")

    try:
        gw_addr = ipaddress.IPv4Address(EXPECTED_VPN_GATEWAY)
        parts = gw_addr.packed
        expected_hex = f"{parts[3]:02X}{parts[2]:02X}{parts[1]:02X}{parts[0]:02X}"
    except Exception as exc:
        raise RuntimeError(f"VPN routing guard: invalid VPN_GATEWAY configuration '{EXPECTED_VPN_GATEWAY}'.") from exc

    lines = route_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
    for line in lines:
        cols = line.split()
        if len(cols) >= 3 and cols[1] == "00000000":
            if cols[2].upper() == expected_hex:
                return
            raise RuntimeError(
                f"VPN routing guard: default gateway is not {EXPECTED_VPN_GATEWAY}. Refusing outbound tool execution."
            )

    raise RuntimeError(f"VPN routing guard: no default route via {EXPECTED_VPN_GATEWAY} found.")


def _enforce_max_output(result: Any, max_output: int) -> Any:
    """Enforce policy max_output across both raw string outputs and structured JSON payloads."""
    if max_output <= 0 or not isinstance(result, dict):
        return result

    truncated = False
    for key in ("stdout", "raw_output", "text_content"):
        val = result.get(key)
        if isinstance(val, str) and len(val) > max_output:
            result[key] = val[:max_output] + "\n...[truncated by max_output policy]"
            truncated = True

    try:
        serialized = json.dumps(result, ensure_ascii=False)
    except Exception:
        serialized = ""

    if len(serialized) > max_output:
        for k, v in list(result.items()):
            if isinstance(v, list) and len(v) > 20:
                result[k] = v[:20]
                truncated = True
            elif isinstance(v, dict) and len(v) > 20:
                trimmed_dict = dict(list(v.items())[:20])
                result[k] = trimmed_dict
                truncated = True

    if truncated:
        result["truncated"] = True

    return result


def execute_nested(
    tool: str,
    args: list[Any],
    timeout: int = 15,
    parent_tool: str = "",
) -> dict[str, Any]:
    """Execute a sub-tool from an aggregator through policy, VPN guard, output limits, and audit."""
    try:
        config = check_tool(tool)
        if config.get("vpn_required", False):
            _assert_vpn_route()

        definition = get_tool(tool)
        validated_args = definition.validate(args)

        policy_timeout = int(config.get("timeout", 30))
        max_timeout = int(config.get("max_timeout", policy_timeout))
        max_output = int(config.get("max_output", 0))
        effective_timeout = min(int(timeout), policy_timeout, max_timeout)
        if effective_timeout <= 0:
            effective_timeout = min(10, policy_timeout)

        audit(
            {
                "event": "nested_tool_start",
                "parent": parent_tool,
                "tool": tool,
                "args": sanitize_args(tool, validated_args),
                "timeout": effective_timeout,
            }
        )

        # Не-SQL диспетчеризация: definition — ToolDefinition из allowlist-реестра
        # TOOL_MODULES (get_tool отклоняет неизвестные имена инструментов).
        result = definition.execute(args=_as_run_args(validated_args), timeout=effective_timeout)
        result = _enforce_max_output(result, max_output)

        audit(
            {
                "event": "nested_tool_finish",
                "parent": parent_tool,
                "tool": tool,
                "status": result.get("status") if isinstance(result, dict) else "unknown",
            }
        )
        return result if isinstance(result, dict) else {"status": "success", "value": result}
    except Exception as exc:
        audit(
            {
                "event": "nested_tool_error",
                "parent": parent_tool,
                "tool": tool,
                "error": str(exc),
            }
        )
        return {"status": "error", "error": str(exc)}


@timed
def execute(
    tool,
    args,
    timeout=None,
    pre_validated=False,
):
    """Unified execution pipeline for scanner tools."""
    try:
        # 1. Policy
        config = check_tool(tool)

        # 2. Enforce VPN boundary if required by policy
        if config.get("vpn_required", False):
            _assert_vpn_route()

        # 3. Resolve tool definition
        definition = get_tool(tool)

        # 4. Validate arguments
        if pre_validated:
            validated_args = args
        else:
            validated_args = definition.validate(args)

        # 5. Calculate effective timeout
        policy_timeout = int(config.get("timeout", 30))
        max_timeout = int(config.get("max_timeout", policy_timeout))
        max_output = int(config.get("max_output", 0))

        if timeout is None:
            requested_timeout = policy_timeout
        else:
            requested_timeout = int(timeout)

        effective_timeout = min(
            requested_timeout,
            policy_timeout,
            max_timeout,
        )

        if effective_timeout <= 0:
            raise ValueError("Effective timeout must be greater than zero")

        # 6. Global execution limit
        slot_context = nullcontext() if tool in NO_SLOT_TOOLS else execution_slot(ttl=float(effective_timeout) + 15.0)

        with slot_context:
            audit(
                {
                    "event": "tool_start",
                    "tool": tool,
                    "args": sanitize_args(tool, validated_args),
                    "timeout": effective_timeout,
                }
            )

            if pre_validated and tool == "nmap":
                result = pre_validated_execute(
                    validated_args,
                    timeout=effective_timeout,
                )
            else:
                # Не-SQL диспетчеризация: definition — ToolDefinition из allowlist-
                # реестра TOOL_MODULES; см. _as_run_args про сохранение tuple.
                result = definition.execute(
                    args=_as_run_args(validated_args),
                    timeout=effective_timeout,
                )

            result = _enforce_max_output(result, max_output)
            result = _maybe_graph_ingest(tool, result)

            audit(
                {
                    "event": "tool_finish",
                    "tool": tool,
                    "returncode": result.get("returncode") if isinstance(result, dict) else None,
                }
            )

            return success(result)

    except ConfirmationRequired as exc:
        audit(
            {
                "event": "tool_confirmation_required",
                "tool": tool,
                "token": getattr(exc, "token", None),
                "message": str(exc),
            }
        )
        return {
            "status": "confirmation_required",
            "token": getattr(exc, "token", None),
            "error": str(exc),
            "code": "confirmation_required",
        }

    except Exception as exc:
        audit(
            {
                "event": "tool_error",
                "tool": tool,
                "error": str(exc),
            }
        )
        return failure(str(exc))
