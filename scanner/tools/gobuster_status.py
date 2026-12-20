#!/usr/bin/env python3
"""Check progress and retrieve structured results for asynchronous gobuster jobs."""

from __future__ import annotations

import errno
import json
import os
import re
import time

from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

PREVIEW_FINDINGS = 50
JOB_MAX_FINDINGS = 500

UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: gobuster_status <job_id>")

    job_id = str(args[0]).strip()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format (UUID expected).")

    return [job_id.lower()]


def _worker_alive(pid) -> bool:
    """Return True when the recorded worker PID is still a live process."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError as exc:
        return exc.errno == errno.EPERM
    except Exception:
        return False
    return True


def _read_partial_results(results_file: str, mode: str) -> list[dict]:
    if not results_file or not os.path.isfile(results_file):
        return []

    try:
        from tools.gobuster import parse_gobuster_output

        with open(results_file, "r", encoding="utf-8", errors="replace") as f:
            return parse_gobuster_output(mode, f.read())
    except Exception:
        return []


def _finalize_job(job_file: str, job: dict, status: str, error: str | None) -> None:
    job["status"] = status
    if error:
        job["error"] = error
    if job.get("end_time") is None:
        job["end_time"] = time.time()
    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass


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

    if job.get("tool") not in (None, "gobuster"):
        return {
            "status": "error",
            "error": f"Job {job_id} belongs to tool '{job.get('tool')}', not 'gobuster'.",
        }

    status = job.get("status", "queued")

    base = {
        "job_id": job_id,
        "tool": "gobuster",
        "mode": job.get("mode"),
        "target": job.get("target"),
        "wordlist": job.get("wordlist_label"),
        "threads": job.get("threads"),
        "delay_ms": job.get("delay_ms"),
        "extensions": job.get("extensions"),
        "estimated_requests": job.get("estimated_requests"),
        "elapsed_seconds": job.get("elapsed_seconds"),
    }

    if status in ("finished", "partial", "error"):
        # Batch 16 (PR-5): "partial" — воркер обрезан по мягкому дедлайну,
        # часть находок сохранена честно (деградация вместо тихого finished).
        findings = job.get("findings", [])
        result = dict(base)
        result.update(
            {
                "status": status,
                "count": job.get("count", len(findings)),
                "findings": findings[:JOB_MAX_FINDINGS],
                "timeout": job.get("timeout", False),
                "returncode": job.get("returncode"),
                "error": job.get("error"),
            }
        )
        if status == "partial":
            result["degraded"] = True
            reasons = job.get("degraded_reasons")
            result["degraded_reasons"] = (
                [str(r) for r in reasons][:5]
                if isinstance(reasons, list) and reasons
                else (["soft_timeout"] if job.get("timed_out") else ["partial"])
            )
        return result

    mode = job.get("mode", "dir")
    partial = _read_partial_results(job.get("results_file", ""), mode)
    worker_pid = job.get("worker_pid")

    result = dict(base)
    result.update(
        {
            "status": status,
            "count": len(partial),
            "findings_preview": partial[:PREVIEW_FINDINGS],
        }
    )

    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("gobuster").get("max_timeout", 1800))
        except Exception:
            budget = 1800.0
        if age <= budget:
            result["message"] = "Gobuster worker is initializing."
            return result

    if _worker_alive(worker_pid):
        result["message"] = f"Gobuster is still running; {len(partial)} findings so far."
        return result

    if partial:
        recovered = partial[:JOB_MAX_FINDINGS]
        job["findings"] = recovered
        job["count"] = len(partial)
        # Batch 20B (P2.5): восстановление после смерти воркера — честный
        # "partial" (аналог nuclei_status), а не "finished": скан не завершился
        # сам, находки прочитаны из results-файла за воркером.
        job["degraded_reasons"] = ["worker_exited"]
        _finalize_job(
            job_file,
            job,
            "partial",
            "Worker exited before finalizing; partial results recovered from results file.",
        )
        result["status"] = "partial"
        result["findings"] = recovered
        result["degraded"] = True
        result["degraded_reasons"] = ["worker_exited"]
        result["error"] = job["error"]
        return result

    _finalize_job(job_file, job, "error", "Worker exited without producing results.")
    result["status"] = "error"
    result["error"] = job.get("error")
    return result
