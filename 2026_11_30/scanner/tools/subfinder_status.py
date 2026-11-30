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


def execute(args: list, timeout: int = 5) -> dict:
    job_id = args[0]
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    if not os.path.isfile(job_file):
        return {
            "status": "error",
            "job_id": job_id,
            "error": "Job not found",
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

        return {
            "status": "error" if job_status == "error" else "success",
            "job_id": job_id,
            "job_status": job_status,
            "worker_alive": alive,
            "domain": data.get("domain"),
            "count": data.get("count", 0),
            "subdomains": data.get("subdomains", []),
            "sources": data.get("sources", []),
            "error": data.get("error"),
        }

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