#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous Naabu scans."""

from __future__ import annotations

import errno
import json
import os
import re
import time

from storage.graph_ingest import ingest_tool_result
from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError

UUID_RE = re.compile(
    r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$",
    re.IGNORECASE,
)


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


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: naabu_status <job_id>")

    job_id = str(args[0]).strip()
    if not UUID_RE.fullmatch(job_id):
        raise ValidationError("Invalid job_id format.")

    return [job_id.lower()]


def _recent_jobs(tool: str, limit: int = 5) -> list[dict]:
    """JR-04: «Job not found» без подсказки — тупик. Перечисляем свежайшие
    задачи того же инструмента, чтобы агент мог восстановиться без повтора
    дорогого скана."""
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
                    "count": meta.get("open_count", meta.get("count")),
                },
            )
        )
    for _, entry in sorted(entries, key=lambda item: item[0], reverse=True)[:limit]:
        recent.append(entry)
    return recent


def execute(args: list, timeout: int = 10) -> dict:
    job_id = args[0]
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    if not os.path.isfile(job_file):
        return {
            "status": "error",
            "job_id": job_id,
            "error": f"Job {job_id} not found.",
            "error_code": "job_not_found",
            "searched_path": job_file,
            "hint": (
                "Job id is unknown to this container (retention window is "
                f"{int(os.getenv('SCANNER_JOB_RETENTION_SECONDS', '3600'))}s for "
                "finished jobs; ids do not survive a container rebuild). "
                "Use the job_id returned by this tool's own response."
            ),
            "recent_jobs": _recent_jobs("naabu"),
        }

    try:
        with open(job_file, "r", encoding="utf-8") as f:
            job = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        return {"status": "error", "error": f"Failed to read job state: {exc}"}

    if job.get("tool") not in (None, "naabu"):
        return {
            "status": "error",
            "error": f"Job {job_id} belongs to tool '{job.get('tool')}', not 'naabu'.",
        }

    status = job.get("status", "running")
    target = job.get("target")

    if status in ["finished", "partial", "error"]:
        # Batch 16 (PR-5): "partial" — скан обрезан по мягкому дедлайну, но
        # часть портов уже собрана и зафлашена воркером каждые 5 секунд.
        ports = job.get("ports") or job.get("open_ports") or []
        ports = sorted(list(set(ports)))

        if not ports and not job.get("retry_pass"):
            # NS-05: пустой отчёт без verification-pass нельзя публиковать как
            # «портов нет» — это ровно тот ложный negative, который ломал отчёт.
            result_note = (
                "Zero open ports without a verification pass: treat as UNVERIFIED, "
                "re-scan with nmap quick or a wider naabu profile before concluding."
            )
        else:
            result_note = None

        elapsed = job.get("elapsed_seconds")
        if elapsed is None and "start_time" in job and "end_time" in job:
            elapsed = round(job["end_time"] - job["start_time"], 2)

        result = {
            "status": status,
            "job_id": job_id,
            "target": target,
            "profile": job.get("profile"),
            "ports_spec": job.get("ports_spec"),
            "scan_params": job.get("scan_params"),
            "retry_pass": job.get("retry_pass", False),
            "open_ports": ports,
            "ports_str": job.get("ports_str") or ",".join(str(p) for p in ports),
            "count": len(ports),
            "elapsed_seconds": elapsed,
            "error": job.get("error"),
        }
        if status == "partial":
            result["degraded"] = True
            reasons = job.get("degraded_reasons")
            result["degraded_reasons"] = (
                [str(r) for r in reasons][:5] if isinstance(reasons, list) and reasons else ["soft_timeout"]
            )
        if result_note:
            result["unverified_zero_ports"] = True
            result["warning"] = result_note
        if len(ports) > 50:
            result["warning"] = (
                "High open-port count (>50): likely Cloudflare WARP early SYN-ACK or SYN reflector; "
                "re-verify on a no_WARP gateway profile (resolve via gateway_profiles)."
            )

        # Batch 10: авто-ингест открытых портов в граф фактов (best-effort).
        # Дедупликация: маркер graph_ingested в job-файле, чтобы повторные
        # опросы finished-задачи не пересоздавали рёбра (seen_count не растёт).
        if status in ("finished", "partial") and ports and not job.get("graph_ingested"):
            summary = ingest_tool_result(
                "naabu",
                {"status": "success", "target": target, "open_ports": ports},
            )
            if summary:
                result["graph_ingested"] = summary
                job["graph_ingested"] = summary
                try:
                    atomic_write_json(job_file, job)
                except OSError:
                    pass

        return result

    worker_pid = job.get("worker_pid")
    if worker_pid is None and status in ("queued", "starting", "running"):
        age = time.time() - float(job.get("start_time") or time.time())
        try:
            budget = float(check_tool("naabu").get("max_timeout", 900))
        except Exception:
            budget = 900.0
        if age <= budget:
            return {
                "status": "running",
                "job_id": job_id,
                "target": target,
                "profile": job.get("profile"),
                "ports_spec": job.get("ports_spec"),
                "elapsed_seconds": round(age, 2),
                "message": "Naabu worker is initializing.",
            }

    if _worker_alive(worker_pid):
        elapsed = int(time.time() - job.get("start_time", time.time()))
        return {
            "status": "running",
            "job_id": job_id,
            "target": target,
            "profile": job.get("profile"),
            "ports_spec": job.get("ports_spec"),
            "elapsed_seconds": elapsed,
            "message": "Scan is still in progress.",
        }

    open_ports = [
        int(p)
        for p in (job.get("ports") or job.get("open_ports") or [])
        if isinstance(p, (int, str)) and str(p).isdigit()
    ]
    out_file = job.get("out_file")
    if out_file and os.path.isfile(out_file):
        try:
            with open(out_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        p = record.get("port")
                        if p:
                            open_ports.append(int(p))
                    except (json.JSONDecodeError, ValueError):
                        continue
        except OSError:
            pass

    ports = sorted(list(set(open_ports)))
    # Batch 20B (P2.5): воркер умер до финализации — честный "partial" (аналог
    # nuclei_status), а не "finished": скан не завершился сам, порты собраны
    # из out-файла/состояния за воркером до его гибели.
    final_status = "partial" if ports else "error"
    err_msg = None if ports else (job.get("error") or "Naabu worker exited unexpectedly without finalizing scan.")

    job["status"] = final_status
    job["end_time"] = time.time()
    job["open_ports"] = ports
    job["ports"] = ports
    job["count"] = len(ports)
    job["error"] = err_msg
    if ports:
        job["degraded_reasons"] = ["worker_exited"]

    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass

    result = {
        "status": final_status,
        "job_id": job_id,
        "target": target,
        "profile": job.get("profile"),
        "ports_spec": job.get("ports_spec"),
        "open_ports": ports,
        "count": len(ports),
        "elapsed_seconds": int(job["end_time"] - job.get("start_time", job["end_time"])),
        "error": err_msg,
    }
    if ports:
        result["degraded"] = True
        result["degraded_reasons"] = ["worker_exited"]
    return result
