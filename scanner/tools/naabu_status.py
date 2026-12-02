#!/usr/bin/env python3
"""Check progress and retrieve results for asynchronous Naabu scans."""

from __future__ import annotations

import errno
import json
import os
import re
import time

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

    if job.get("tool") not in (None, "naabu"):
        return {
            "status": "error",
            "error": f"Job {job_id} belongs to tool '{job.get('tool')}', not 'naabu'.",
        }

    status = job.get("status", "running")
    target = job.get("target")

    if status in ["finished", "error"]:
        ports = job.get("ports") or job.get("open_ports") or []
        ports = sorted(list(set(ports)))

        elapsed = job.get("elapsed_seconds")
        if elapsed is None and "start_time" in job and "end_time" in job:
            elapsed = round(job["end_time"] - job["start_time"], 2)

        result = {
            "status": status,
            "job_id": job_id,
            "target": target,
            "profile": job.get("profile"),
            "ports_spec": job.get("ports_spec"),
            "open_ports": ports,
            "ports_str": job.get("ports_str") or ",".join(str(p) for p in ports),
            "count": len(ports),
            "elapsed_seconds": elapsed,
            "error": job.get("error"),
        }
        if len(ports) > 50:
            result["warning"] = (
                "High open-port count (>50): likely Cloudflare WARP early SYN-ACK or SYN reflector; "
                "re-verify on a no_WARP gateway profile (resolve via gateway_profiles)."
            )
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
    final_status = "finished" if ports else "error"
    err_msg = None if ports else (job.get("error") or "Naabu worker exited unexpectedly without finalizing scan.")

    job["status"] = final_status
    job["end_time"] = time.time()
    job["open_ports"] = ports
    job["ports"] = ports
    job["count"] = len(ports)
    job["error"] = err_msg

    try:
        atomic_write_json(job_file, job)
    except OSError:
        pass

    return {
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
