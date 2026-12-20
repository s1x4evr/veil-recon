#!/usr/bin/env python3
"""Check status and retrieve results for asynchronous subfinder jobs."""

from __future__ import annotations

import errno
import json
import os
import re
import time

from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError


def _worker_alive(pid) -> bool:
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


JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: subfinder_status <job_id>")

    job_id = str(args[0]).strip().lower()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format. Expected UUIDv4.")

    return [job_id]


def _recent_jobs(tool: str, limit: int = 5) -> list[dict]:
    """JR-04: «Job not found» без подсказки — тупик для агента: он теряет
    результат пассивной разведки и вынужден повторять дорогой запрос."""
    recent: list[dict] = []
    try:
        names = os.listdir(JOBS_DIR)
    except OSError:
        return recent
    entries = []
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(JOBS_DIR, name)
        try:
            mtime = os.path.getmtime(path)
            with open(path, "r", encoding="utf-8") as f:
                meta = json.load(f)
        except (OSError, ValueError):
            continue
        if not isinstance(meta, dict) or meta.get("tool") != tool:
            continue
        entries.append(
            (
                mtime,
                {
                    "job_id": meta.get("job_id") or name[: -len(".json")],
                    "status": meta.get("status"),
                    "age_seconds": int(time.time() - mtime),
                    "count": meta.get("count"),
                },
            )
        )
    for _, entry in sorted(entries, key=lambda item: item[0], reverse=True)[:limit]:
        recent.append(entry)
    return recent


def execute(args: list, timeout: int = 5) -> dict:
    job_id = args[0]
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    if not os.path.isfile(job_file):
        return {
            "status": "error",
            "job_id": job_id,
            "error": "Job not found",
            "error_code": "job_not_found",
            "searched_path": job_file,
            "hint": (
                "The id is unknown to this container. Finished job files are kept for "
                f"{int(os.getenv('SCANNER_JOB_RETENTION_SECONDS', '3600'))}s and "
                "queued/running ones until they go terminal; ids do not survive an image "
                "rebuild. Use the job_id from the subfinder response, or one of recent_jobs."
            ),
            "recent_jobs": _recent_jobs("subfinder"),
        }

    try:
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        if data.get("tool") != "subfinder":
            return {
                "status": "error",
                "job_id": job_id,
                "error": f"Job belongs to '{data.get('tool')}', not 'subfinder'",
            }

        job_status = data.get("status", "unknown")
        worker_pid = data.get("worker_pid")
        alive = _worker_alive(worker_pid)

        if job_status in ("queued", "running") and not alive:
            age = time.time() - float(data.get("start_time") or time.time())
            try:
                budget = float(check_tool("subfinder").get("max_timeout", 240))
            except Exception:
                budget = 240.0

            if worker_pid is not None or age > budget:
                job_status = "error"
                data["status"] = "error"
                data["end_time"] = time.time()
                data["error"] = data.get("error") or "Worker process exited unexpectedly without finalizing job state."
                try:
                    atomic_write_json(job_file, data)
                except OSError:
                    pass

        # Batch 16 (PR-5): job-статус "partial" (воркер обрезан по мягкому
        # дедлайну, но часть поддоменов собрана) промоутится наверх как
        # частичный результат — честный degraded вместо тихого success.
        outer_status = "error" if job_status == "error" else ("partial" if job_status == "partial" else "success")
        result: dict = {
            "status": outer_status,
            "job_id": job_id,
            "job_status": job_status,
            "worker_alive": alive,
            "domain": data.get("domain"),
            "count": data.get("count", 0),
            "subdomains": data.get("subdomains", []),
            "sources": data.get("sources", []),
            "error": data.get("error"),
        }
        if job_status == "partial":
            result["degraded"] = True
            result["degraded_reasons"] = ["soft_timeout"] if data.get("timed_out") else ["partial"]
            if data.get("soft_timeout_meta") is not None:
                result["soft_timeout_meta"] = data["soft_timeout_meta"]
        return result

    except json.JSONDecodeError:
        return {
            "status": "error",
            "job_id": job_id,
            "error": "Job file is corrupted or currently being written",
        }
    except Exception as exc:
        return {
            "status": "error",
            "job_id": job_id,
            "error": str(exc),
        }
