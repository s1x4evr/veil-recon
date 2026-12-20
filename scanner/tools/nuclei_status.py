#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous Nuclei audit jobs."""

from __future__ import annotations

import errno
import json
import os
import re
import time

from tools.nuclei_audit import NUCLEI_TEMPLATES_DIR
from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")


def _templates_present() -> bool:
    """SC-02 preflight: nuclei without templates always fails with 'no templates provided'."""
    try:
        return os.path.isdir(NUCLEI_TEMPLATES_DIR) and any(os.scandir(NUCLEI_TEMPLATES_DIR))
    except OSError:
        return False


UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)

MAX_FINDINGS = 500


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: nuclei_status <job_id>")

    job_id = str(args[0]).strip().lower()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format (UUID expected).")

    return [job_id]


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


# Batch 21.1: разумный потолок на extracted-results (SAN/заголовки/technology
# list'ы бывают длинными; в ответе статуса 20 элементов достаточно).
MAX_EXTRACTED_RESULTS = 20


def _extract_finding(item: dict) -> dict | None:
    if not isinstance(item, dict):
        return None
    raw_info = item.get("info")
    info: dict = raw_info if isinstance(raw_info, dict) else {}

    # Batch 21.1: nuclei пишет `extracted-results` (имена заголовков для
    # http-missing-security-headers, "tls12"/"tls13", technology name для
    # tech-detect, issuer/SAN для ssl-*) и `matcher-name`. Без них находки
    # приходили обезличенными — агент не знал, КАКОЙ заголовок/протокол/tech.
    matcher_name = item.get("matcher-name") or item.get("matcher_name")
    if matcher_name is not None:
        matcher_name = str(matcher_name)
    extracted = item.get("extracted-results") or item.get("extracted_results") or []
    if not isinstance(extracted, list):
        extracted = []
    extracted = [str(entry) for entry in extracted[:MAX_EXTRACTED_RESULTS]]

    return {
        "template_id": item.get("template-id") or item.get("template_id"),
        "name": info.get("name"),
        "severity": info.get("severity"),
        "type": item.get("type"),
        "matched_at": item.get("matched-at") or item.get("matched_at"),
        "description": info.get("description", ""),
        "matcher_name": matcher_name,
        "extracted_results": extracted,
    }


def _parse_out_file(out_file) -> list[dict]:
    findings: list[dict] = []
    if not out_file or not os.path.isfile(out_file):
        return findings

    try:
        with open(out_file, "r", encoding="utf-8") as f:
            content = f.read().strip()
    except OSError as exc:
        raise OSError(f"Failed to read output: {exc}") from None

    if not content:
        return findings

    try:
        data = json.loads(content)
        items = data if isinstance(data, list) else [data]
        for item in items:
            f_item = _extract_finding(item)
            if f_item:
                findings.append(f_item)
        return findings
    except json.JSONDecodeError:
        pass

    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        items = record if isinstance(record, list) else [record]
        for item in items:
            f_item = _extract_finding(item)
            if f_item:
                findings.append(f_item)
    return findings


def _read_job(job_file: str) -> dict:
    try:
        with open(job_file, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read job file: {exc}") from None


def _write_job(job_file: str, job: dict) -> None:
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
        job = _read_job(job_file)
    except ValueError as exc:
        return {"status": "error", "error": str(exc)}

    if job.get("tool") != "nuclei_audit":
        return {
            "status": "error",
            "error": f"Job belongs to '{job.get('tool')}', not 'nuclei_audit'",
        }

    target = job.get("target")
    status = job.get("status", "queued")

    if status in ("finished", "partial", "error"):
        findings = _parse_out_file(job.get("out_file"))
        stored = job.get("findings")
        if stored is not None and len(stored) >= len(findings):
            findings = stored

        elapsed = job.get("elapsed_seconds")
        if elapsed is None and job.get("end_time") and job.get("start_time"):
            elapsed = round(job["end_time"] - job["start_time"], 2)

        payload = {
            "status": status,
            "complete": status == "finished" and not job.get("recovered", False),
            "recovered": bool(job.get("recovered", False)),
            "job_id": job_id,
            "target": target,
            "tags": job.get("tags"),
            "findings": findings[:MAX_FINDINGS],
            "count": len(findings),
            "elapsed_seconds": elapsed,
            "error": job.get("error"),
        }

        if status == "error" and not _templates_present():
            payload["preflight"] = {"nuclei_templates": NUCLEI_TEMPLATES_DIR, "present": False}
            payload["error"] = (
                f"{(job.get('error') or '').strip()} | template directory "
                f"{NUCLEI_TEMPLATES_DIR} is missing or empty (SC-02)"
            ).strip()

        # Batch 16 (PR-5): degraded-блок на верхнем уровне частичного ответа.
        if status == "partial":
            payload["degraded"] = True
            payload["degraded_reasons"] = ["soft_timeout" if job.get("timed_out") else "partial"]
            if job.get("soft_timeout_meta") is not None:
                payload["soft_timeout_meta"] = job["soft_timeout_meta"]

        return payload

    worker_pid = job.get("worker_pid")
    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("nuclei_audit").get("max_timeout", 300))
        except Exception:
            budget = 300.0
        if age <= budget:
            return {
                "status": "running",
                "job_id": job_id,
                "target": target,
                "elapsed_seconds": round(age, 2),
                "message": "Nuclei worker is initializing.",
            }

    if _worker_alive(worker_pid):
        return {
            "status": "running",
            "job_id": job_id,
            "target": target,
            "elapsed_seconds": round(time.time() - job.get("start_time", time.time()), 2),
            "message": "Audit is currently running.",
        }

    try:
        findings = _parse_out_file(job.get("out_file"))
    except OSError as exc:
        findings = []
        recovery_error = str(exc)
    else:
        recovery_error = (
            job.get("error") or "Worker exited without finalizing; partial results recovered from output file."
        )

    final_status = "partial" if findings else "error"
    job["status"] = final_status
    job["recovered"] = bool(findings)
    job["end_time"] = time.time()
    job["findings"] = findings[:MAX_FINDINGS]
    job["count"] = len(findings)
    job["error"] = recovery_error
    _write_job(job_file, job)

    return {
        "status": final_status,
        "complete": False,
        "recovered": bool(findings),
        "job_id": job_id,
        "target": target,
        "tags": job.get("tags"),
        "findings": findings[:MAX_FINDINGS],
        "count": len(findings),
        "error": recovery_error,
    }
