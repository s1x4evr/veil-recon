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
from wrappers.scope import RateLimitError, ScopeViolationError, enforce_scope
from wrappers.validation import ValidationError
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
from .redaction import redact_text
from .redaction import sanitize_args  # noqa: F401 — реэкспорт для обратной совместимости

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
    # Batch 13A: быстрое офлайн-чтение CSV-индекса Exploit-DB — не должно
    # блокироваться фоновыми сканами (слот исполнения у них заняте).
    "exploit_search",
    # Workflow-оркестратор: list/status — мгновенные чтения, run только
    # спавнит фоновый воркер и не держит слот (слоты занимают шаги внутри).
    "workflow_list",
    "workflow_run",
    "workflow_status",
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


def _promote_tool_error(result: Any) -> Any:
    """Batch 13A (дефект 3): честный внешний статус.

    Инструмент, вернувший из execute() собственный {"status": "error", ...},
    не должен оборачиваться в {"status": "success", "data": {"status": "error"}}
    — иначе внешний контракт (MCP / API / execute_nested) трактует сбой
    апстрима как успешное исполнение. Полный payload инструмента сохраняется
    в `data` error-конверта.
    """
    if isinstance(result, dict) and result.get("status") == "error":
        envelope = failure(
            str(result.get("error") or "tool reported an error"),
            str(result.get("code") or "tool_error"),
        )
        envelope["data"] = result
        return envelope
    return result


def _merge_degraded_reasons(result: dict) -> list[str]:
    """Batch 16 (PR-5): слить degraded_reasons инструмента без дублей.

    `soft_timeout` имеет приоритет (ставится первым); пустой список дополняется
    генерическим "partial", чтобы деградация никогда не выглядела пустой.
    """
    reasons: list[str] = []
    for raw in result.get("degraded_reasons") or []:
        reason = str(raw)[:160]
        if reason and reason not in reasons:
            reasons.append(reason)
    if result.get("timed_out") and "soft_timeout" not in reasons:
        reasons.insert(0, "soft_timeout")
    if not reasons:
        reasons = ["partial"]
    return reasons


def _promote_tool_partial(result: Any) -> Any:
    """Batch 16 (PR-5): промоушен внутреннего status: "partial" на верхний уровень.

    Аналог Batch 13A для error: результат инструмента {"status": "partial", ...}
    (обрезанный по soft_timeout скан, отказ части источников агрегатора) не
    должен оборачиваться во внешний {"status": "success", ...} — частичный
    ответ не равнозначен полному. Полный payload сохраняется в `data`, а
    degraded/degraded_reasons/soft_timeout_meta поднимаются на верхний уровень.
    """
    if isinstance(result, dict) and result.get("status") == "partial":
        envelope: dict[str, Any] = {
            "status": "partial",
            "data": result,
            "error": result.get("error"),
            "code": str(result.get("code") or "partial_result"),
            "degraded": True,
            "degraded_reasons": _merge_degraded_reasons(result),
        }
        if result.get("soft_timeout_meta") is not None:
            envelope["soft_timeout_meta"] = result["soft_timeout_meta"]
        return envelope
    return result


def _redact_partial_output(result: Any) -> Any:
    """Batch 16 (PR-5): прогнать сырые строки частичного вывода через redact_text.

    Кусок оборванного вывода может содержать секреты апстрима (заголовки,
    токены в URL); маскируем до enforce_max_output/аудита. Примечение: это
    единственный шаг пайплайна, который применяется ТОЛЬКО к partial/degraded
    ответам — полный контракт остальных инструментов не меняем.
    """
    if not isinstance(result, dict):
        return result
    if result.get("status") != "partial" and not result.get("degraded"):
        return result
    for key in ("stdout", "raw_output", "text_content"):
        val = result.get(key)
        if isinstance(val, str) and val:
            result[key] = redact_text(val)
    return result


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

        enforce_scope(tool, args)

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
        result = _promote_tool_error(result)
        result = _redact_partial_output(result)
        result = _enforce_max_output(result, max_output)
        result = _maybe_graph_ingest(tool, result)
        result = _promote_tool_partial(result)

        finish_event: dict[str, Any] = {
            "event": "nested_tool_finish",
            "parent": parent_tool,
            "tool": tool,
            "status": result.get("status") if isinstance(result, dict) else "unknown",
        }
        if isinstance(result, dict) and (result.get("degraded") or result.get("status") == "partial"):
            finish_event["degraded"] = True
            finish_event["degraded_reasons"] = result.get("degraded_reasons")
        audit(finish_event)
        return result if isinstance(result, dict) else {"status": "success", "value": result}
    except ScopeViolationError as exc:
        audit(
            {
                "event": "nested_scope_violation",
                "parent": parent_tool,
                "tool": tool,
                "target": exc.target,
                "reason": exc.reason,
                "error": str(exc),
            }
        )
        return {
            "status": "error",
            "code": "scope_violation",
            "http_status": 403,
            "error": str(exc),
            "target": exc.target,
            "reason": exc.reason,
        }
    except RateLimitError as exc:
        audit(
            {
                "event": "nested_rate_limited",
                "parent": parent_tool,
                "tool": tool,
                "target": exc.target,
                "retry_after": exc.retry_after,
                "error": str(exc),
            }
        )
        return {
            "status": "error",
            "code": "rate_limited",
            "http_status": 429,
            "error": str(exc),
            "target": exc.target,
            "retry_after": exc.retry_after,
        }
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

        # 2.5. Scope Firewall & per-target rate limit (PR-9)
        if not pre_validated:
            enforce_scope(tool, args)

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
        # Batch 16 (PR-5): TTL лока с запасом +15s перекрывает весь цикл мягкого
        # таймаута: раннер гарантирует soft_timeout + grace <= effective_timeout
        # (resolve_soft_timeout в wrappers/common.py), поэтому блокировка точно
        # живёт дольше самого инструмента и не освобождается раньше процесса.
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

            result = _promote_tool_error(result)
            # Batch 20B (P2.3): max_output и graph_ingest выполняются ДО промоушена
            # partial — иначе результат уже лежит внутри {"status": "partial",
            # "data": <raw>}: _enforce_max_output не видел бы длинных списков внутри
            # result["data"], а graph_ingest (dnsx/naabu/httpx) не находил бы
            # probes/records/open_ports на верхнем уровне и частичные прогоны
            # не ингностились бы в fact_graph.db.
            # Слот исполнения освобождается контекст-менеджером execution_slot
            # в любом случае (гарантия finally).
            result = _redact_partial_output(result)
            result = _enforce_max_output(result, max_output)
            result = _maybe_graph_ingest(tool, result)
            result = _promote_tool_partial(result)

            finish_event: dict[str, Any] = {
                "event": "tool_finish",
                "tool": tool,
                "returncode": result.get("returncode") if isinstance(result, dict) else None,
                "status": result.get("status") if isinstance(result, dict) else "unknown",
            }
            if isinstance(result, dict) and (result.get("degraded") or result.get("status") == "partial"):
                finish_event["degraded"] = True
                finish_event["degraded_reasons"] = result.get("degraded_reasons")
            audit(finish_event)

            # Batch 13A (дефект 3): error-конверт, поднятый _promote_tool_error,
            # возвращается как есть — success() не должен снова оборачивать его
            # и превращать сбой апстрима в {"status": "success", "data": ...}.
            # Batch 16 (PR-5): то же для partial — частичный ответ не оборачиваем
            # в внешний success и не затираем им degraded-контракт.
            if isinstance(result, dict) and result.get("status") in ("error", "partial"):
                return result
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
        token = getattr(exc, "token", None)
        return {
            "status": "confirmation_required",
            # v1.2.5 (UX): токен остаётся в корне ответа (обратная
            # совместимость) и дублируется в data["token"], чтобы оба пути
            # чтения (root и data.*) работали одинаково (gateway_switch и др.).
            "token": token,
            "data": {"token": token},
            "error": str(exc),
            "code": "confirmation_required",
        }

    except ScopeViolationError as exc:
        audit(
            {
                "event": "tool_scope_violation",
                "tool": tool,
                "target": exc.target,
                "reason": exc.reason,
                "error": str(exc),
            }
        )
        return {
            "status": "error",
            "code": "scope_violation",
            "http_status": 403,
            "error": str(exc),
            "target": exc.target,
            "reason": exc.reason,
        }

    except RateLimitError as exc:
        audit(
            {
                "event": "tool_rate_limited",
                "tool": tool,
                "target": exc.target,
                "retry_after": exc.retry_after,
                "error": str(exc),
            }
        )
        return {
            "status": "error",
            "code": "rate_limited",
            "http_status": 429,
            "error": str(exc),
            "target": exc.target,
            "retry_after": exc.retry_after,
        }

    except ValidationError as exc:
        # Batch 19.1 (fix live-расхождения PR-8): ошибки валидации аргументов
        # (tools/*.validate) раньше схлопывались в общий except и уезжали как
        # code="tool_error" — неотличимые от сбоев исполнения апстрима. /execute
        # возвращает их как HTTP 200 error-конверт (етот except перехватывает
        # ValidationError раньше, чем handler в api/server.py успевает отдать
        # 400), поэтому помечаем класс ошибки прямо на wire: MCP-обёртка
        # (call_scanner_api) мапит code="validation_error" в единый конверт
        # {"status": "error", "code": "validation_error", "http_status": 400}.
        audit(
            {
                "event": "tool_validation_error",
                "tool": tool,
                "error": str(exc),
            }
        )
        return failure(str(exc), code="validation_error")

    except Exception as exc:
        audit(
            {
                "event": "tool_error",
                "tool": tool,
                "error": str(exc),
            }
        )
        return failure(str(exc))
