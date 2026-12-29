#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous testssl scans."""

from __future__ import annotations

import json
import os
import re
import time

from tools.naabu_status import _worker_alive
from tools.testssl import assess_ip_target_testability, degraded_block
from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, parse_literal

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: testssl_status <job_id>")

    job_id = str(args[0]).strip().lower()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format (UUID expected).")

    return [job_id]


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

    if job.get("tool") != "testssl":
        return {
            "status": "error",
            "error": f"Job belongs to '{job.get('tool')}', not 'testssl'",
        }

    status = job.get("status", "running")

    if status in ["finished", "partial", "error"]:
        # Batch 16 (PR-5): "partial" — аудит обрезан по мягкому дедлайну,
        # часть находок в JSON-отчёте сохранена честно.
        result = {
            "status": status,
            "job_id": job_id,
            "target": job.get("target"),
            "port": job.get("port"),
            "findings": job.get("findings", []),
            "elapsed_seconds": job.get("elapsed_seconds"),
            "error": job.get("error"),
        }
        # Batch 10 (TS-02): degraded-флаги на верхнем уровне результата.
        result.update(degraded_block(result["findings"]))
        # v1.2.5 (P1): bare-IP цель без SNI — если сертификат не вытянут /
        # handshake провалился, «TLS1_2/TLS1_3 not offered» являются артефактами
        # хендшейка: помечаем not-testable, сырые scanProblem выносим в
        # отдельное поле, ложные findings очищаем (в suppressed_findings).
        job_sni = job.get("sni")
        job_target = str(job.get("target") or "")
        if job_sni is None and parse_literal(job_target) is not None:
            assessment = assess_ip_target_testability(result["findings"])
            if assessment["not_testable"]:
                result["findings"] = assessment["findings"]
                result["degraded"] = True
                reasons = list(result.get("degraded_reasons") or [])
                if "sni_required" not in reasons:
                    reasons.append("sni_required")
                result["degraded_reasons"] = reasons
                result["sni_required"] = True
                result["scan_problems"] = assessment["scan_problems"]
                if assessment["suppressed_findings"]:
                    result["suppressed_findings"] = assessment["suppressed_findings"]
                result["warning"] = (
                    "Target is a bare IP without SNI: the server did not present a certificate "
                    "(handshake failed); 'TLS1_2/TLS1_3 not offered' lines are handshake "
                    "artifacts, not confirmed vulnerabilities. Re-run against a domain (with SNI)."
                )
        if status == "partial":
            result["degraded"] = True
            reasons = list(result.get("degraded_reasons") or [])
            reasons.insert(0, "soft_timeout" if job.get("timed_out") else "partial")
            result["degraded_reasons"] = reasons
            if job.get("soft_timeout_meta") is not None:
                result["soft_timeout_meta"] = job["soft_timeout_meta"]
        return result

    worker_pid = job.get("worker_pid")
    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("testssl").get("max_timeout", 900))
        except Exception:
            budget = 900.0
        if age <= budget:
            return {
                "status": "running",
                "job_id": job_id,
                "target": job.get("target"),
                "elapsed_seconds": round(age, 2),
                "message": "testssl worker is initializing.",
            }

    if _worker_alive(worker_pid):
        return {
            "status": "running",
            "job_id": job_id,
            "target": job.get("target"),
            "elapsed_seconds": round(time.time() - job.get("start_time", time.time()), 2),
            "message": "testssl audit is still in progress.",
        }

    job["status"] = "error"
    job["end_time"] = time.time()
    job["error"] = job.get("error") or "Worker process died unexpectedly without finalizing testssl scan."
    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass

    return {
        "status": "error",
        "job_id": job_id,
        "target": job.get("target"),
        "error": job["error"],
    }
