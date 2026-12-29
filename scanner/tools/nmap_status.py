#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous Nmap jobs."""

from __future__ import annotations

import errno
import json
import os
import re
import time

from tools.nmap import scan_report_incomplete, summarize_results, syn_proxy_degraded
from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: nmap_status <job_id>")

    job_id = str(args[0]).strip().lower()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format (UUID expected).")

    return [job_id]


def _first_result_mode(job: dict):
    """Batch 11: fallback-источник profile/mode — label первого результата."""
    results = job.get("results") or []
    if results and isinstance(results[0], dict):
        mode = results[0].get("mode")
        return mode if isinstance(mode, str) and mode else None
    return None


def _scan_meta(job: dict) -> dict:
    """ports/profile/mode на верхнем уровне ответа.

    Batch 11: если на верхнем уровне значения нет в метаданных job, берём их
    из results[0] (`mode` — label запущенной команды), чтобы потребителю не
    приходилось парсить вложенный results[].
    """
    first_mode = _first_result_mode(job)
    return {
        "profile": job.get("profile") or first_mode,
        "ports": job.get("ports"),
        "mode": job.get("mode") or first_mode,
    }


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


def execute(args: list, timeout: int = 10) -> dict:
    job_id = args[0]
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    if not os.path.isfile(job_file):
        return {"status": "error", "error": f"Job {job_id} not found."}

    try:
        with open(job_file, "r", encoding="utf-8") as f:
            job = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "error": f"Failed to read job file: {exc}"}

    if job.get("tool") != "nmap":
        return {
            "status": "error",
            "error": f"Job belongs to '{job.get('tool')}', not 'nmap'",
        }

    status = job.get("status", "queued")
    target = job.get("target")
    scan_meta = _scan_meta(job)
    profile = scan_meta["profile"]

    if status in ("finished", "error"):
        elapsed = job.get("elapsed_seconds")
        if elapsed is None and job.get("end_time") and job.get("start_time"):
            elapsed = round(job["end_time"] - job["start_time"], 2)

        result = {
            "status": status,
            "job_id": job_id,
            "profile": scan_meta["profile"],
            "target": target,
            "ports": scan_meta["ports"],
            "mode": scan_meta["mode"],
            "results": job.get("results", []),
            "elapsed_seconds": elapsed,
            "error": job.get("error"),
        }
        # Batch 10 (NM-02): эвристика SYN-прокси / ложных open на итоговом ответе.
        result.update(syn_proxy_degraded(result["results"]))
        # v1.2.5 (P2): агрегированные open_ports/parsed_hosts заполняются из
        # results[].stdout (ранее потребитель получал только сырые results[]).
        result.update(summarize_results(result["results"]))
        # v1.2.5 (P2): quick-таймаут / обрезанный вывод без единого блока
        # «Nmap scan report» — явные incomplete-поля; статус задания не
        # трогаем (state machine finished/error остаётся прежним).
        incomplete = scan_report_incomplete(result["results"])
        if incomplete:
            result["incomplete"] = True
            result["incomplete_reason"] = incomplete["incomplete_reason"]
            result["degraded"] = True
            merged_reasons = list(result.get("degraded_reasons") or [])
            for reason in incomplete["degraded_reasons"]:
                if reason not in merged_reasons:
                    merged_reasons.append(reason)
            result["degraded_reasons"] = merged_reasons
        return result

    worker_pid = job.get("worker_pid")
    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("nmap").get("max_timeout", 1800))
        except Exception:
            budget = 1800.0
        if age <= budget:
            return {
                "status": "running",
                "job_id": job_id,
                "profile": profile,
                "target": target,
                "ports": scan_meta["ports"],
                "mode": scan_meta["mode"],
                "elapsed_seconds": round(age, 2),
                "message": "Nmap worker is initializing.",
            }

    if _worker_alive(worker_pid):
        return {
            "status": "running",
            "job_id": job_id,
            "profile": profile,
            "target": target,
            "ports": scan_meta["ports"],
            "mode": scan_meta["mode"],
            "elapsed_seconds": round(time.time() - job.get("start_time", time.time()), 2),
            "message": "Nmap scan is currently running.",
        }

    job["status"] = "error"
    job["end_time"] = time.time()
    job["error"] = job.get("error") or "Nmap worker exited unexpectedly without finalizing job state."
    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass

    return {
        "status": "error",
        "job_id": job_id,
        "profile": profile,
        "target": target,
        "ports": scan_meta["ports"],
        "mode": scan_meta["mode"],
        "results": job.get("results", []),
        "error": job["error"],
    }
