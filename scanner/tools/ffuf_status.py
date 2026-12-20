#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous ffuf jobs."""

from __future__ import annotations

import json
import os
import re
import time

from tools.naabu_status import _worker_alive
from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
MAX_RESULTS = 500
UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: ffuf_status <job_id>")

    job_id = str(args[0]).strip()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format.")

    return [job_id.lower()]


def _recover_partial_results(job_id: str) -> list:
    out_json = os.path.join(JOBS_DIR, f"{job_id}_ffuf.json")
    if not os.path.isfile(out_json):
        return []
    try:
        with open(out_json, "r", encoding="utf-8", errors="replace") as f:
            raw_data = json.load(f)
        if isinstance(raw_data, dict) and isinstance(raw_data.get("results"), list):
            return raw_data["results"][:MAX_RESULTS]
    except (OSError, json.JSONDecodeError):
        pass
    return []


def execute(args: list, timeout: int = 10) -> dict:
    job_id = args[0]
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    if not os.path.isfile(job_file):
        return {"status": "error", "error": f"Job {job_id} not found."}

    try:
        with open(job_file, "r", encoding="utf-8") as f:
            job = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "error": f"Failed to read job state: {exc}"}

    if job.get("tool") not in (None, "ffuf"):
        return {
            "status": "error",
            "error": f"Job {job_id} belongs to tool '{job.get('tool')}', not 'ffuf'.",
        }

    status = job.get("status", "running")

    if status in ["finished", "partial", "error"]:
        # Batch 16 (PR-5): "partial" — терминальное состояние воркера, обрезанного
        # по мягкому дедлайну; часть результатов сохранена честно.
        result = {
            "status": status,
            "job_id": job_id,
            "url": job.get("url"),
            "results_count": len(job.get("results", [])),
            "results": job.get("results", []),
            "elapsed_seconds": job.get("elapsed_seconds"),
            "error": job.get("error"),
        }
        if status == "partial":
            result["degraded"] = True
            reasons = job.get("degraded_reasons")
            result["degraded_reasons"] = (
                [str(r) for r in reasons][:5]
                if isinstance(reasons, list) and reasons
                else (["soft_timeout"] if job.get("timed_out") else ["partial"])
            )
            if job.get("soft_timeout_meta") is not None:
                result["soft_timeout_meta"] = job["soft_timeout_meta"]
        return result

    worker_pid = job.get("worker_pid")
    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("ffuf").get("max_timeout", 900))
        except Exception:
            budget = 900.0
        if age <= budget:
            return {
                "status": "running",
                "job_id": job_id,
                "url": job.get("url"),
                "elapsed_seconds": round(age, 2),
                "message": "Worker is initializing.",
            }

    if _worker_alive(worker_pid):
        return {
            "status": "running",
            "job_id": job_id,
            "url": job.get("url"),
            "elapsed_seconds": job.get("elapsed_seconds", 0),
            "message": "Fuzzing is still in progress.",
        }

    recovered = _recover_partial_results(job_id)
    # Batch 20B (P2.5): восстановление после смерти воркера — честный "partial",
    # а не "finished" (аналог nuclei_status): скан не завершился сам, данные
    # собраны из(output)-файла за воркером до его гибели.
    final_status = "partial" if recovered else "error"
    err_msg = (
        "Worker exited before finalizing; partial results recovered from output file."
        if recovered
        else (job.get("error") or "Worker process died unexpectedly.")
    )

    job["status"] = final_status
    job["end_time"] = time.time()
    job["results"] = recovered
    job["error"] = err_msg
    if recovered:
        job["degraded_reasons"] = ["worker_exited"]
    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass

    result = {
        "status": final_status,
        "job_id": job_id,
        "url": job.get("url"),
        "results_count": len(recovered),
        "results": recovered,
        "elapsed_seconds": round(job["end_time"] - float(job.get("start_time") or job["end_time"]), 2),
        "error": err_msg,
    }
    if recovered:
        result["degraded"] = True
        result["degraded_reasons"] = ["worker_exited"]
    return result
