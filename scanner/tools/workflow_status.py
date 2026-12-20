#!/usr/bin/env python3
"""Workflow job status: step-by-step progress, degraded state and summary."""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.workflow_engine import (  # noqa: E402
    ACTIVE_JOB_STATUSES,
    JOBS_DIR,
    ValidationError,
    atomic_write_json,
    read_job,
    worker_alive,
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def validate(args: list[str]) -> list[str]:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: workflow_status <job_id>")
    job_id = str(args[0]).strip()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError(f"Invalid job_id: '{job_id}'")
    return [job_id]


def execute(args: list[str], timeout: int = 10) -> dict:
    job_id = args[0]
    job = read_job(job_id)
    if job is None:
        return {
            "status": "error",
            "job_id": job_id,
            "error": f"Job '{job_id}' not found in {JOBS_DIR}",
        }

    if job.get("tool") != "workflow":
        return {
            "status": "error",
            "job_id": job_id,
            "error": f"Job '{job_id}' is not a workflow job (tool={job.get('tool')!r})",
        }

    # Сирота: статус running, но процесс-владелец умер — честный error вместо вечного running.
    if str(job.get("status") or "") in ACTIVE_JOB_STATUSES and not worker_alive(job.get("worker_pid")):
        job["status"] = "error"
        job["error"] = job.get("error") or "Workflow worker process died before completion"
        job["current_step"] = None
        job["end_time"] = job.get("end_time") or time.time()
        try:
            atomic_write_json(JOBS_DIR / f"{job_id}.json", job)
        except OSError:
            pass

    return dict(job)
