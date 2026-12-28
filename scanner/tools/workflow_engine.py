#!/usr/bin/env python3
"""Движок декларативных YAML-воркфлоу (комозитные пайплайны в духе Osmedeus).

Отличия от configs/runbooks/: ранбук — ТЕКСТОВЫЙ контракт-справочник для агента
(get_runbook), а воркфлоу — ИСПОЛНЯЕМЫЙ пайплайн: этот модуль оркестрирует
шаги ТОЛЬКО через wrappers.executor.execute_nested (политика, VPN-гейт,
аудит, лимиты вывода — наследуются автоматически), поддерживает стадии
с `parallel: true` (ThreadPoolExecutor), условия `when`
(always/alive/has_live_domains/has_ips), fan-out `each: <context_key>`
и встроенный polling асинхронных подзадач (execute_nested вернул job_id —
раннер опрашивает соответствующий *_status до завершения или таймаута шага).

Честная деградация: сбой/таймаут одного шага НЕ роняет воркфлоу целиком —
шаг помечается error/timeout/partial, воркфлоу выставляет degraded: true
и причины в degraded_reasons, остальные независимые шаги выполняются.

Состояние джобы живёт в jobs dir (единый каталог с testssl/nmap и прочими
async-тулами), поэтому универсальный job_status (GET /jobs/<uuid>) и
retention-свип api/jobs.py работают для workflow-джоб без изменений.
"""

from __future__ import annotations

import concurrent.futures
import re
import threading
import time
from pathlib import Path
from typing import Any, Callable

import yaml

from tools.registry import TOOL_MODULES
from wrappers.abort import is_aborted
from wrappers.common import BASE_DIR, atomic_write_json
from wrappers.executor import execute_nested
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, parse_literal

WORKFLOWS_DIR = Path(__file__).resolve().parents[1] / "configs" / "workflows"
JOBS_DIR = BASE_DIR / "jobs"

WORKFLOW_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
STEP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

ALLOWED_CONDITIONS = {"always", "alive", "has_live_domains", "has_ips"}
VALID_TARGET_TYPES = {"domain", "target_list"}
# Ключи контекста, допустимые для fan-out (`each:`) на стадии.
VALID_EACH_KEYS = {"targets", "live_domains", "unique_ips"}

MAX_TARGETS = 50

# Асинхронные инструменты -> их *_status-опросчик (контракт tools/*_status.py).
ASYNC_STATUS_TOOLS = {
    "testssl": "testssl_status",
    "nuclei_audit": "nuclei_status",
    "nmap": "nmap_status",
    "naabu": "naabu_status",
    "subfinder": "subfinder_status",
    "gobuster": "gobuster_status",
    "ffuf": "ffuf_status",
}
# Статусы «задача принята, выполняется» в ответе запускающего execute_nested.
ASYNC_ACCEPTED_STATUSES = {"queued", "running", "started", "accepted", "success"}
# Терминальные статусы из *_status-опросчика.
ASYNC_TERMINAL_STATUSES = {"finished", "partial", "error"}
# Терминальные статусы самой workflow-джобы (совпадают с TERMINAL_JOB_STATUSES
# api/jobs.py, чтобы retention-свип не трогал живые и удалял мёртвые job-файлы).
ACTIVE_JOB_STATUSES = ("queued", "starting", "running")
# PR-15: терминальные статусы, из которых разрешено возобновление workflow.
RESUMABLE_JOB_STATUSES = {"aborted", "error", "partial"}

PARENT_TOOL = "workflow"


# ============================================================
# Загрузка и валидация YAML
# ============================================================


def _workflows_policy() -> dict:
    """Секция `workflows:` из policy.yaml (дефолты, если секции нет)."""
    try:
        from wrappers.policy import load_policy

        section = load_policy().get("workflows")
        return section if isinstance(section, dict) else {}
    except Exception:
        return {}


def list_workflow_names() -> list[str]:
    if not WORKFLOWS_DIR.is_dir():
        return []
    return sorted(path.stem for path in WORKFLOWS_DIR.glob("*.yaml"))


def load_workflow(name: str) -> dict:
    """Загрузить и структурно провалидировать YAML-воркфлоу из configs/workflows/.

    Бросает ValidationError при любом нарушении схемы (неизвестное условие,
    незарегистрированный инструмент-шаг, отсутствующий файл и т.п.).
    """
    if not isinstance(name, str) or not WORKFLOW_NAME_RE.fullmatch(name):
        raise ValidationError(f"Invalid workflow name '{name}'.")

    target_file = WORKFLOWS_DIR / f"{name}.yaml"
    if not target_file.is_file():
        available = list_workflow_names()
        raise ValidationError(f"Workflow '{name}' not found. Available: {available}")

    try:
        with target_file.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except Exception as exc:
        raise ValidationError(f"Failed to parse workflow '{name}': {exc}") from exc

    return _validate_workflow(data, name)


def _validate_workflow(data: Any, name: str) -> dict:
    if not isinstance(data, dict):
        raise ValidationError(f"Workflow '{name}': root must be a mapping")

    target_type = str(data.get("target_type", "")).strip()
    if target_type not in VALID_TARGET_TYPES:
        raise ValidationError(
            f"Workflow '{name}': target_type must be one of {sorted(VALID_TARGET_TYPES)}, got {target_type!r}"
        )

    steps = data.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValidationError(f"Workflow '{name}': 'steps' must be a non-empty list")

    max_worker_timeout = int(_workflows_policy().get("max_worker_timeout", 1200))
    default_worker_timeout = int(_workflows_policy().get("default_worker_timeout", 600))
    try:
        worker_timeout = int(data.get("worker_timeout", default_worker_timeout))
    except (TypeError, ValueError):
        raise ValidationError(f"Workflow '{name}': worker_timeout must be an integer") from None
    if worker_timeout <= 0:
        raise ValidationError(f"Workflow '{name}': worker_timeout must be positive")
    worker_timeout = min(worker_timeout, max_worker_timeout)

    seen_ids: set[str] = set()
    normalized_steps: list[dict] = []
    for idx, step in enumerate(steps):
        normalized_steps.append(_validate_step(step, name, idx, seen_ids))

    return {
        "name": name,
        "version": str(data.get("version", "1.0")),
        "description": str(data.get("description", "")).strip(),
        "target_type": target_type,
        "worker_timeout": worker_timeout,
        "steps": normalized_steps,
    }


def _validate_step(step: Any, workflow_name: str, idx: int, seen_ids: set[str]) -> dict:
    where = f"Workflow '{workflow_name}' step #{idx}"
    if not isinstance(step, dict):
        raise ValidationError(f"{where}: must be a mapping")

    step_id = str(step.get("id", "")).strip()
    if not STEP_ID_RE.fullmatch(step_id):
        raise ValidationError(f"{where}: 'id' must match {STEP_ID_RE.pattern!r}")
    if step_id in seen_ids:
        raise ValidationError(f"{where}: duplicate step id '{step_id}'")
    seen_ids.add(step_id)

    when = str(step.get("when", "always")).strip() or "always"
    if when not in ALLOWED_CONDITIONS:
        raise ValidationError(f"{where} '{step_id}': unknown condition '{when}'. Allowed: {sorted(ALLOWED_CONDITIONS)}")

    each = step.get("each")
    if each is not None:
        each = str(each).strip()
        if each not in VALID_EACH_KEYS:
            raise ValidationError(f"{where} '{step_id}': 'each' must be one of {sorted(VALID_EACH_KEYS)}, got {each!r}")

    parallel = bool(step.get("parallel", False))
    try:
        max_workers = int(step.get("max_workers", 0))
    except (TypeError, ValueError):
        raise ValidationError(f"{where} '{step_id}': max_workers must be an integer") from None
    if max_workers < 0 or max_workers > 32:
        raise ValidationError(f"{where} '{step_id}': max_workers must be in 0..32")

    tasks = step.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        raise ValidationError(f"{where} '{step_id}': 'tasks' must be a non-empty list")

    normalized_tasks: list[dict] = []
    for t_idx, task in enumerate(tasks):
        normalized_tasks.append(_validate_task(task, where, step_id, t_idx))

    return {
        "id": step_id,
        "when": when,
        "parallel": parallel,
        "max_workers": max_workers,
        "each": each,
        "tasks": normalized_tasks,
    }


def _validate_task(task: Any, where: str, step_id: str, t_idx: int) -> dict:
    t_where = f"{where} '{step_id}' task #{t_idx}"
    if not isinstance(task, dict):
        raise ValidationError(f"{t_where}: must be a mapping")

    tool = str(task.get("tool", "")).strip()
    if tool not in TOOL_MODULES:
        raise ValidationError(f"{t_where}: tool '{tool}' is not registered in tools/registry.py")

    args = task.get("args", [])
    if not isinstance(args, list) or any(not isinstance(a, str) for a in args):
        raise ValidationError(f"{t_where}: 'args' must be a list of strings")

    try:
        timeout = int(task.get("timeout", 0))
    except (TypeError, ValueError):
        raise ValidationError(f"{t_where}: timeout must be an integer") from None
    if timeout < 0 or timeout > 3600:
        raise ValidationError(f"{t_where}: timeout must be in 0..3600")

    return {"tool": tool, "args": list(args), "timeout": timeout}


# ============================================================
# Условия и контекст
# ============================================================


def _condition_met(condition: str, state: dict) -> bool:
    if condition in ("", "always"):
        return True
    if condition == "alive":
        return bool(state.get("http_alive")) or bool(state.get("public_ips"))
    if condition == "has_live_domains":
        return bool(state.get("live_domains"))
    if condition == "has_ips":
        return bool(state.get("unique_ips"))
    # Достижимо только для невалидированного состояния — load_workflow отсёк.
    return False


def new_state(targets: list[str]) -> dict:
    return {
        "targets": list(targets),
        "http_alive": {},
        "dns_ips": {},
        "public_ips": set(),
        "redirects": [],
        "live_domains": [],
        "unique_ips": [],
    }


def _refresh_state(state: dict, step_result: dict) -> None:
    """Извлечь факты из результатов стадии: живые цели, публичные IP, редиректы."""
    for record in step_result.get("results") or []:
        tool = record.get("tool")
        payload = record.get("result")
        if not isinstance(payload, dict):
            continue
        status = str(payload.get("status") or "")
        if status not in ("success", "partial"):
            continue
        item = record.get("item")

        if tool == "httpx":
            probes = payload.get("probes") or []
            if probes:
                target_item = item or payload.get("target")
                if target_item:
                    state["http_alive"][str(target_item)] = True
                    # Живой IP-литерал из target_list — сам по себе уникальным IP для триажа.
                    if parse_literal(str(target_item)) is not None:
                        state["public_ips"].add(str(target_item))
                    for probe in probes:
                        if isinstance(probe, dict) and probe.get("location"):
                            state["redirects"].append({"from": str(target_item), "to": str(probe["location"])})
        elif tool == "dnsx":
            ips: list[str] = []
            for rec in payload.get("records") or []:
                if not isinstance(rec, dict):
                    continue
                ips.extend(str(ip) for ip in (rec.get("a") or []))
                ips.extend(str(ip) for ip in (rec.get("aaaa") or []))
                if ips:
                    target_item = item or payload.get("domain")
                    if target_item:
                        state["dns_ips"][str(target_item)] = list(dict.fromkeys(ips))
            state["public_ips"].update(ips)
        elif tool == "enrich_domain":
            state["public_ips"].update(str(ip) for ip in (payload.get("public_ips") or []))

    # Производные ключи для условий when / fan-out.
    state["live_domains"] = sorted(d for d in state["http_alive"] if parse_literal(d) is None)
    state["unique_ips"] = sorted(state["public_ips"])


def _build_summary(state: dict, targets: list[str]) -> dict:
    alive = set(state.get("http_alive") or {})
    dead = [t for t in targets if t not in alive]
    return {
        "live_domains": list(state.get("live_domains") or []),
        "dead_domains": dead,
        "unique_ips": list(state.get("unique_ips") or []),
        "redirects": list(state.get("redirects") or []),
    }


# ============================================================
# Polling асинхронных подзадач
# ============================================================


def _poll_async(
    tool: str,
    launch_result: dict,
    deadline: float,
    execute_fn: Callable,
    poll_interval: float,
    sleep_fn: Callable[[float], None],
) -> dict:
    """Опрашивать *_status до терминального статуса или дедлайна шага.

    execute_nested вернул {"job_id", "status in ASYNC_ACCEPTED_STATUSES"} —
    работа ушла в фоновый воркер инструмента; результат забирается polling'ом
    соответствующего *_status (контракт tools/*_status.py: finished/partial/error).
    """
    status_tool = ASYNC_STATUS_TOOLS.get(tool)
    job_id = str(launch_result.get("job_id") or "")
    if not status_tool or not job_id:
        return launch_result

    while True:
        sleep_fn(poll_interval)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return {
                "status": "timeout",
                "job_id": job_id,
                "error": f"{tool} job {job_id} did not finish within the step deadline",
            }
        try:
            probe = execute_fn(status_tool, [job_id], timeout=10, parent_tool=PARENT_TOOL)
        except Exception as exc:  # execute_nested сам не бросает, но mock может
            probe = {"status": "error", "error": str(exc)}
        if not isinstance(probe, dict):
            probe = {"status": "error", "error": f"{status_tool} returned non-dict result"}

        status = str(probe.get("status") or "")
        if status in ASYNC_TERMINAL_STATUSES:
            probe["job_id"] = job_id
            if status == "finished":
                probe["status"] = "success"
            return probe
        # running/queued/started — продолжаем опрос; прочий мусор (error
        # самого опросчика, например "Job not found") — честный терминал.
        if status not in ("running", "queued", "started"):
            probe["job_id"] = job_id
            if not probe.get("error"):
                probe["error"] = f"{status_tool} returned unexpected status '{status or 'unknown'}'"
            return probe


# ============================================================
# Выполнение шагов
# ============================================================


def _render_arg(template: str, target: str | None, item: str | None) -> str:
    rendered = template
    if target is not None:
        rendered = rendered.replace("{target}", str(target))
    if item is not None:
        rendered = rendered.replace("{item}", str(item))
    return rendered


def _tool_policy_timeout(tool: str) -> int:
    try:
        return int(check_tool(tool).get("timeout", 30))
    except Exception:
        return 30


def _normalize_status(result: dict) -> str:
    status = str(result.get("status") or "")
    if status in ("success", "partial"):
        return status
    if status == "timeout" or result.get("timed_out") or str(result.get("code") or "") == "timeout":
        return "timeout"
    return "error"


def _invoke_once(
    tool: str,
    args: list[str],
    item: str | None,
    task_timeout: int,
    deadline: float,
    execute_fn: Callable,
    poll_interval: float,
    sleep_fn: Callable[[float], None],
) -> dict:
    """Один вызов инструмента-шага: запуск + (для async) polling до терминала."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {
            "tool": tool,
            "item": item,
            "status": "timeout",
            "error": "worker_timeout budget exhausted before step start",
        }

    policy_timeout = _tool_policy_timeout(tool)
    effective_timeout = task_timeout if task_timeout > 0 else policy_timeout
    effective_timeout = max(1, min(effective_timeout, int(remaining)))

    try:
        result = execute_fn(tool, list(args), timeout=effective_timeout, parent_tool=PARENT_TOOL)
    except Exception as exc:  # execute_nested сам не бросает; mock/краш — сюда
        result = {"status": "error", "error": str(exc)}
    if not isinstance(result, dict):
        result = {"status": "success", "value": result}

    status_tool = ASYNC_STATUS_TOOLS.get(tool)
    job_id = result.get("job_id")
    if status_tool and job_id and str(result.get("status") or "") in ASYNC_ACCEPTED_STATUSES:
        # Дедлайн polling'а — общий бюджет воркфлоу (deadline), не effective_timeout
        # спавна: async-тул возвращается мгновенно, работа живёт дольше.
        result = _poll_async(tool, result, deadline, execute_fn, poll_interval, sleep_fn)

    record: dict[str, Any] = {"tool": tool, "item": item, "status": _normalize_status(result)}
    if record["status"] in ("success", "partial"):
        record["result"] = result
    else:
        record["error"] = str(result.get("error") or f"{tool} reported status '{record['status']}'")[:300]
        if result.get("job_id"):
            record["job_id"] = result["job_id"]
    return record


def _run_step(
    step: dict,
    state: dict,
    target: str | None,
    deadline: float,
    execute_fn: Callable,
    poll_interval: float,
    sleep_fn: Callable[[float], None],
) -> dict:
    step_result: dict[str, Any] = {
        "id": step["id"],
        "status": "success",
        "when": step["when"],
        "results": [],
    }

    if step.get("each"):
        items = list(state.get(step["each"]) or [])
        if not items:
            step_result["status"] = "skipped"
            step_result["skipped_reason"] = f"no items in context key '{step['each']}'"
            return step_result
    else:
        # Без fan-out запись результата привязывается к целевому домену —
        # иначе _refresh_state не сможет пометить его как alive.
        items = [target if target is not None else None]

    invocations: list[dict] = []
    for task in step["tasks"]:
        for item in items:
            invocations.append(
                {
                    "tool": task["tool"],
                    "args": [_render_arg(a, target, item) for a in task["args"]],
                    "item": item,
                    "timeout": task["timeout"],
                }
            )

    def _call_one(invocation: dict) -> dict:
        return _invoke_once(
            invocation["tool"],
            invocation["args"],
            invocation["item"],
            invocation["timeout"],
            deadline,
            execute_fn,
            poll_interval,
            sleep_fn,
        )

    if step["parallel"] and len(invocations) > 1:
        max_workers = step["max_workers"] or min(8, len(invocations))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Материализуем список фьючерсов ДО сбора результатов: генератор в
            # comprehension привёл бы к последовательному .result() и убил параллелизм.
            futures = [executor.submit(_call_one, inv) for inv in invocations]
            step_result["results"] = [f.result() for f in futures]
    else:
        step_result["results"] = [_call_one(inv) for inv in invocations]

    statuses = [record["status"] for record in step_result["results"]]
    if all(status in ("error", "timeout") for status in statuses):
        step_result["status"] = "error"
    elif any(status in ("error", "timeout", "partial") for status in statuses):
        step_result["status"] = "partial"
    return step_result


# ============================================================
# Оркестрация workflow-джобы
# ============================================================


def _default_poll_interval() -> float:
    try:
        interval = float(_workflows_policy().get("poll_interval_seconds", 4.0))
    except (TypeError, ValueError):
        interval = 4.0
    # Контракт задачи: интервал опроса 3–5 секунд.
    return min(5.0, max(3.0, interval))


def persist_job(job_file: str | Path | None, job: dict) -> None:
    if not job_file:
        return
    try:
        atomic_write_json(job_file, job)
    except OSError:
        # Персистентность состояния best-effort: воркфлоу продолжает выполняться.
        pass


def run_workflow(
    workflow: dict,
    targets: list[str],
    job_id: str,
    job_file: str | Path | None = None,
    execute_fn: Callable | None = None,
    poll_interval: float | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
    worker_pid: int | None = None,
    resume_from: dict | None = None,
) -> dict:
    """Прогнать все стадии workflow; состояние — в job-файл (атомарно после каждого шага).

    execute_fn/sleep_fn — точки подмены для юнит-тестов (по умолчанию —
    реальный execute_nested и time.sleep).

    PR-15: resume_from — прошлая workflow-джоба (валидная через
    validate_resumable_job). Успешные/пропущенные её шаги переносятся в новую
    джобу без повторного выполнения, их результаты восстанавливают контекст
    состояния (when-условия и fan-out each: видят прошлые факты); шаги с
    error/timeout/partial и все невыполненные выполняются заново.
    """
    execute_fn = execute_fn or execute_nested
    poll_interval = _default_poll_interval() if poll_interval is None else float(poll_interval)
    started = time.monotonic()
    deadline = started + int(workflow.get("worker_timeout", 600))

    state = new_state(targets)
    target_display = targets[0] if len(targets) == 1 else f"{len(targets)} targets"

    job: dict[str, Any] = {
        "job_id": job_id,
        "tool": PARENT_TOOL,
        "workflow": workflow["name"],
        "target_type": workflow["target_type"],
        "target": target_display,
        "targets": list(targets),
        "status": "running",
        "current_step": None,
        "completed_steps": [],
        "steps_results": {},
        "summary": {},
        "degraded": False,
        "degraded_reasons": [],
        "worker_pid": int(worker_pid or 0),
        "start_time": time.time(),
        "end_time": None,
        "elapsed_seconds": 0,
        "error": None,
    }

    # PR-15: перенос завершённых шагов прошлой джобы в новую (resume-контекст).
    resumed_steps: list[str] = []
    if resume_from is not None:
        prev_results = resume_from.get("steps_results")
        if not isinstance(prev_results, dict):
            prev_results = {}
        for step in workflow["steps"]:
            prev_result = prev_results.get(step["id"])
            if not isinstance(prev_result, dict):
                continue
            if str(prev_result.get("status") or "") in ("success", "skipped"):
                job["steps_results"][step["id"]] = prev_result
                job["completed_steps"].append(step["id"])
                resumed_steps.append(step["id"])
                # Восстановление контекста условий (alive/has_live_domains/each:)
                # из фактов прошлых шагов — иначе resume сломал бы when-цепочки.
                _refresh_state(state, prev_result)
        job["resumed_from"] = resume_from.get("job_id")
        job["resumed_steps"] = list(resumed_steps)

    persist_job(job_file, job)

    try:
        for step in workflow["steps"]:
            # PR-15: шаг уже восстановлен из resume_from — не выполняем повторно.
            if step["id"] in resumed_steps:
                continue
            # PR-10 kill-switch: между шагами проверяем abort (явный job_id —
            # для workflow-воркеров без contextvar; контекст — для инлайновых
            # прогонов). Текущий шаг не стартует; результаты пройденных шагов
            # остаются в job-файле.
            if is_aborted(job_id) or is_aborted():
                job["status"] = "aborted"
                job["aborted"] = True
                job["current_step"] = None
                job["error"] = "Workflow aborted by user"
                job["end_time"] = time.time()
                job["elapsed_seconds"] = round(time.monotonic() - started, 2)
                persist_job(job_file, job)
                return job

            job["current_step"] = step["id"]
            persist_job(job_file, job)

            if not _condition_met(step["when"], state):
                step_result = {
                    "id": step["id"],
                    "status": "skipped",
                    "when": step["when"],
                    "skipped_reason": f"condition '{step['when']}' not met",
                    "results": [],
                }
            else:
                step_result = _run_step(
                    step,
                    state,
                    targets[0] if len(targets) == 1 else None,
                    deadline,
                    execute_fn,
                    poll_interval,
                    sleep_fn,
                )

            job["steps_results"][step["id"]] = step_result
            job["completed_steps"].append(step["id"])
            _refresh_state(state, step_result)
            job["elapsed_seconds"] = round(time.monotonic() - started, 2)
            persist_job(job_file, job)
    except Exception as exc:  # Падение самого раннера — честный error джобы.
        job["status"] = "error"
        job["error"] = f"Workflow runner failure: {exc}"
        job["end_time"] = time.time()
        job["elapsed_seconds"] = round(time.monotonic() - started, 2)
        persist_job(job_file, job)
        return job

    # Итоговая деградация: сбой/таймаут/частичность хотя бы одного выполненного шага.
    executed = [result for result in job["steps_results"].values() if result["status"] != "skipped"]
    reasons: list[str] = []
    for result in executed:
        status = result["status"]
        if status == "skipped":
            continue
        if status in ("error", "timeout"):
            reasons.append(f"step '{result['id']}': {status}")
        elif status == "partial":
            failed = [r for r in result.get("results") or [] if r["status"] not in ("success",)]
            detail = ", ".join(f"{r['tool']}:{r['status']}" for r in failed[:3])
            reasons.append(
                f"step '{result['id']}': partial ({detail})" if detail else f"step '{result['id']}': partial"
            )
    # Дедупликация с сохранением порядка.
    deduped: list[str] = []
    for reason in reasons:
        if reason not in deduped:
            deduped.append(reason)

    job["degraded"] = bool(deduped)
    job["degraded_reasons"] = deduped
    if executed and all(result["status"] == "error" for result in executed):
        job["status"] = "error"
        job["error"] = "All executed workflow steps failed"
    elif deduped:
        job["status"] = "partial"
    else:
        job["status"] = "finished"

    job["summary"] = _build_summary(state, targets)
    job["current_step"] = None
    job["end_time"] = time.time()
    job["elapsed_seconds"] = round(time.monotonic() - started, 2)
    persist_job(job_file, job)
    return job


def validate_resumable_job(prev_job: dict | None, job_id: str) -> dict:
    """PR-15: проверить, что джобу можно возобновить; вернуть её или ValidationError.

    Допускаются только терминальные workflow-джобы со статусом из
    RESUMABLE_JOB_STATUSES (aborted/error/partial) с записанными workflow и
    targets — иначе resume невоспроизводим (нечем восстанавливать контекст).
    """
    if not isinstance(prev_job, dict):
        raise ValidationError(f"Workflow job '{job_id}' not found")
    if prev_job.get("tool") != PARENT_TOOL:
        raise ValidationError(f"Job '{job_id}' is not a workflow job")
    status = prev_job.get("status")
    if str(status or "") not in RESUMABLE_JOB_STATUSES:
        raise ValidationError(
            f"Job '{job_id}' has status '{status}' and cannot be resumed (allowed: {sorted(RESUMABLE_JOB_STATUSES)})"
        )
    workflow_name = prev_job.get("workflow")
    if not isinstance(workflow_name, str) or not workflow_name.strip():
        raise ValidationError(f"Job '{job_id}' has no recorded workflow name")
    targets = prev_job.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValidationError(f"Job '{job_id}' has no recorded targets")
    return prev_job


def read_job(job_id: str) -> dict | None:
    """Прочитать workflow job-файл из jobs dir; None — если не найден."""
    job_file = JOBS_DIR / f"{job_id}.json"
    if not job_file.is_file():
        return None
    try:
        import json

        with job_file.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def active_workflow_count() -> int:
    """Сколько workflow-джоб сейчас активны (для ограничения параллельных запусков)."""
    import json

    jobs_dir = JOBS_DIR
    if not jobs_dir.is_dir():
        return 0
    count = 0
    for job_file in jobs_dir.glob("*.json"):
        try:
            with job_file.open("r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            continue
        if (
            isinstance(meta, dict)
            and meta.get("tool") == PARENT_TOOL
            and str(meta.get("status") or "") in ACTIVE_JOB_STATUSES
            # Мёртвые сироты после рестарта контейнера (worker_pid не жив) не считаются.
            and worker_alive(meta.get("worker_pid"))
        ):
            count += 1
    return count


def worker_alive(pid: int | None) -> bool:
    """Жив ли процесс-владелец workflow-джобы (pid пишется при запуске)."""
    import os

    if not pid:
        return False
    try:
        os.kill(int(pid), 0)
    except (ProcessLookupError, PermissionError, OSError, ValueError):
        return False
    return True


def jobs_lock() -> threading.Lock:
    """Глобальный лок на submit workflow-джоб (check-and-set active_workflow_count)."""
    lock = getattr(jobs_lock, "_lock", None)
    if lock is None:
        lock = threading.Lock()
        jobs_lock._lock = lock  # type: ignore[attr-defined]
    return lock
