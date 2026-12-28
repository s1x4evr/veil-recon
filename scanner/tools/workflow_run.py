#!/usr/bin/env python3
"""Run a declarative workflow pipeline in the background (async, like nmap/naabu).

Валидирует цель(и) ДО запуска, кладёт стартовый job-файл в jobs dir и
стреляет workflow-раннер в демон-поток. Все вызовы инструментов внутри —
через execute_nested (политика, VPN-гейт и аудит наследуются). Прогресс —
workflow_status / universal job_status.
"""

from __future__ import annotations

import os
import re
import sys
import threading
import time
import uuid
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from wrappers.common import atomic_write_json  # noqa: E402
from wrappers.validation import (  # noqa: E402
    ValidationError,
    check_target,
    validate_dns_name,
    validate_ip_literal,
)
from tools.workflow_engine import (  # noqa: E402
    JOBS_DIR,
    MAX_TARGETS,
    active_workflow_count,
    jobs_lock,
    load_workflow,
    read_job,
    run_workflow,
    validate_resumable_job,
)

_SPLIT_RE = re.compile(r"[,\s]+")
# PR-15: job_id — строго UUID (никакого path traversal / каталожных сепараторов).
JOB_ID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


def _sanitize_target(raw: str) -> str:
    """Снять схему/путь/порт, как это делают остальные таргет-валидаторы."""
    value = str(raw).strip().lower()
    if "://" in value:
        value = value.split("://", 1)[1]
    for sep in ("/", "?", "#"):
        value = value.split(sep, 1)[0]
    if value.startswith("[") and "]" in value:  # [v6]:port → чистый IPv6 без скобок и порта
        value = value[1 : value.index("]")]
    elif value.count(":") == 1:  # host:port (не IPv6)
        host, port = value.split(":", 1)
        if port.isdigit():
            value = host
    return value.strip(" .")


def _validate_single_domain(raw: str) -> str:
    domain = _sanitize_target(raw)
    validate_dns_name(domain)
    ok, _, error = check_target(domain)
    if not ok:
        raise ValidationError(error or "invalid target")
    return domain


def validate(args: list[str]) -> list:
    # PR-15: режим возобновления — ["--resume"|"resume", <job_id>].
    if isinstance(args, list) and len(args) == 2 and str(args[0]).strip().lower() in ("--resume", "resume"):
        return _validate_resume(args[1])

    if not isinstance(args, list) or len(args) != 2:
        raise ValidationError("Usage: workflow_run <workflow_name> <target_or_targets>")

    name = str(args[0]).strip().lower()
    if name.endswith(".yaml"):
        name = name[:-5]
    workflow = load_workflow(name)  # Бросает ValidationError, если воркфлоу нет/битый.
    raw_target = str(args[1]).strip()
    if not raw_target:
        raise ValidationError("Target is required")

    if workflow["target_type"] == "domain":
        if _SPLIT_RE.search(raw_target):
            raise ValidationError(f"Workflow '{name}' expects a single domain, got multiple targets")
        validated: list[str] = [_validate_single_domain(raw_target)]
        return [name, validated]

    # target_list: до MAX_TARGETS целей через запятую/пробел.
    seen: set[str] = set()
    targets: list[str] = []
    for raw in _SPLIT_RE.split(raw_target):
        if not raw:
            continue
        candidate = _sanitize_target(raw)
        if not candidate:
            continue
        if candidate in seen:
            continue
        if _looks_like_ip_literal(candidate):
            validate_ip_literal(candidate)
        else:
            validate_dns_name(candidate)
            ok, _, error = check_target(candidate)
            if not ok:
                raise ValidationError(f"Invalid target '{candidate}': {error}")
        seen.add(candidate)
        targets.append(candidate)

    if not targets:
        raise ValidationError("Target list is empty")
    if len(targets) > MAX_TARGETS:
        raise ValidationError(f"Target list too large: {len(targets)} > {MAX_TARGETS} (split into batches)")
    validated_list: list[str] = list(targets)
    return [name, validated_list]


def _validate_resume(raw_job_id) -> list:
    """Провалидировать --resume <job_id>: джоба существует, resumable, воркфлоу цел."""
    job_id = str(raw_job_id or "").strip()
    if not JOB_ID_RE.fullmatch(job_id):
        raise ValidationError(f"Invalid job_id '{job_id}': expected a UUID")
    prev_job = validate_resumable_job(read_job(job_id), job_id)
    name = str(prev_job.get("workflow") or "").strip().lower()
    if name.endswith(".yaml"):
        name = name[:-5]
    load_workflow(name)  # Воркфлоу должен всё ещё существовать и быть валидным.
    return [name, list(prev_job["targets"]), job_id]


def _looks_like_ip_literal(value: str) -> bool:
    try:
        from wrappers.validation import parse_literal

        return parse_literal(value) is not None
    except Exception:
        return False


def _worker(job_file: Path, workflow: dict, job_id: str, targets: list[str], resume_from: dict | None = None) -> None:
    """Фоновый раннер: гоняет workflow и пишет финальное состояние в job-файл."""
    try:
        run_workflow(
            workflow,
            targets,
            job_id,
            job_file=job_file,
            worker_pid=os.getpid(),
            resume_from=resume_from,
        )
    except Exception as exc:  # Раннер обязан оставить честный terminal-статус.
        try:
            from tools.workflow_engine import read_job

            job = read_job(job_id) or {"job_id": job_id, "tool": "workflow"}
            job.update({"status": "error", "error": f"Workflow worker failure: {exc}", "current_step": None})
            atomic_write_json(job_file, job)
        except Exception:
            pass


def execute(args: list[str], timeout: int = 30) -> dict:
    resume_job_id: str | None = None
    if len(args) >= 3 and args[2]:
        resume_job_id = str(args[2])
    name, targets = args[0], list(args[1])
    workflow = load_workflow(name)

    # PR-15: прошлую джобу валидируем ДО создания новой — fail fast, без мусорного job-файла.
    resume_from: dict | None = None
    if resume_job_id:
        resume_from = validate_resumable_job(read_job(resume_job_id), resume_job_id)

    policy_section: dict = {}
    try:
        from wrappers.policy import load_policy

        section = load_policy().get("workflows")
        if isinstance(section, dict):
            policy_section = section
    except Exception:
        pass
    max_concurrent = int(policy_section.get("max_concurrent_jobs", 2))

    with jobs_lock():
        active = active_workflow_count()
        if active >= max_concurrent:
            raise ValidationError(f"Too many active workflow jobs ({active} >= {max_concurrent}); try again later")

        job_id = str(uuid.uuid4())
        JOBS_DIR.mkdir(parents=True, exist_ok=True)
        job_file = JOBS_DIR / f"{job_id}.json"
        atomic_write_json(
            job_file,
            {
                "job_id": job_id,
                "tool": "workflow",
                "workflow": name,
                "target_type": workflow["target_type"],
                "target": targets[0] if len(targets) == 1 else f"{len(targets)} targets",
                "targets": targets,
                "status": "queued",
                "current_step": None,
                "completed_steps": [],
                "steps_results": {},
                "summary": {},
                "degraded": False,
                "degraded_reasons": [],
                "worker_pid": os.getpid(),
                "start_time": time.time(),
                "end_time": None,
                "elapsed_seconds": 0,
                "error": None,
            },
        )

        worker = threading.Thread(
            target=_worker,
            args=(job_file, workflow, job_id, targets, resume_from),
            name=f"workflow-{job_id[:8]}",
            daemon=True,
        )
        worker.start()

    display = targets[0] if len(targets) == 1 else ", ".join(targets[:5]) + (" ..." if len(targets) > 5 else "")
    return {
        "status": "running",
        "job_id": job_id,
        "workflow": name,
        "target": display,
        "targets_count": len(targets),
        "worker_timeout": workflow["worker_timeout"],
        **({"resumed_from": resume_job_id} if resume_job_id else {}),
        "message": (
            f"Workflow '{name}' started in background. Poll progress via "
            f"workflow_status(job_id='{job_id}') or job_status(job_id='{job_id}')."
        ),
    }
