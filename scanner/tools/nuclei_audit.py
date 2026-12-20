#!/usr/bin/env python3
"""Safe configuration & technology discovery wrapper for Nuclei with SSRF IP-pinning."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.parse
import uuid

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, parse_and_validate_url, parse_literal

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

# SC-02: nuclei ships without templates in this image; without an explicit `-t` every
# run dies with `[FTL] Could not run nuclei: no templates provided for scan`.
NUCLEI_TEMPLATES_DIR = "/opt/tools/nuclei-templates"

# nuclei keeps a dedup/project file; keep it out of jobs/ (the retention sweep deletes
# stale *.json there) and out of $HOME (the worker runs with HOME=/home/scanner).
NUCLEI_PROJECT_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "nuclei-projects")

# NU-01: `exposure` добавлен в белый список — он нужен методичке (поиск
# открытых .git/.env/backup-архивов), но остаётся за теми же ограничителями
# ниже: -severity info,low и -exclude-tags cve,rce,sqli,xss,lfi,ssrf,fuzz,dos,
# default-login. Пассивный профиль не превращается в эксплуатационный.
ALLOWED_TAGS = {"tech", "ssl", "dns", "headers", "misconfig", "exposure"}

DEFAULT_TIMEOUT = 300

WORKER_TEMPLATE = r"""
import json
import os
import sys
import tempfile
import time

__SOFT_RUNNER__

cfg = json.loads(__CFG_JSON__)

job_file = cfg["job_file"]
out_file = cfg["out_file"]
nuclei_bin = cfg["nuclei_bin"]
pinned_url = cfg["pinned_url"]
host_header = cfg.get("host_header")
sni_host = cfg.get("sni_host")
tag_filter = cfg["tag_filter"]
worker_timeout = int(cfg["worker_timeout"])
soft_timeout = cfg.get("soft_timeout")
grace_seconds = cfg.get("grace_seconds")
templates_dir = cfg["templates_dir"]
project_dir = cfg["project_dir"]

start_time = time.time()


def _atomic_save(path, payload):
    parent = os.path.dirname(path) or "."
    fd, tmp_path = tempfile.mkstemp(prefix=".job_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tf:
            json.dump(payload, tf, indent=2)
            tf.flush()
            os.fsync(tf.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def update_status(status, err=None, extra=None):
    try:
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(time.time() - start_time, 2)
        if status in ("finished", "partial", "error"):
            data["end_time"] = time.time()
        if extra:
            data.update(extra)
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


update_status("running")

cmd = [
    nuclei_bin,
    "-u", pinned_url,
    "-json-export", out_file,
    "-silent",
    # SC-02: offline template set (see Dockerfile pinning).
    "-t", templates_dir,
    # SC-20: no update check; `-ni` keeps nuclei from probing for a TTY.
    "-duc",
    "-ni",
    "-project-path", project_dir,
    "-tags", tag_filter,
    "-severity", "info,low",
    "-exclude-tags", "cve,rce,sqli,xss,lfi,ssrf,fuzz,dos,default-login",
    "-rate-limit", "50",
    "-bulk-size", "10",
    "-concurrency", "5",
    "-timeout", "5",
]
if host_header:
    cmd.extend(["-H", f"Host: {host_header}"])
if sni_host and pinned_url.startswith("https://"):
    cmd.extend(["-sni", sni_host])

try:
    # Batch 16 (PR-5): мягкий дедлайн — SIGTERM nuclei + grace-окно до SIGKILL,
    # чтобы nuclei успел сбросить уже собранные находки в -json-export.
    proc = _run_soft(
        cmd,
        timeout=worker_timeout,
        soft_timeout=soft_timeout,
        grace_seconds=grace_seconds,
    )
    if proc.get("soft_timed_out"):
        soft_meta = {
            "soft_timeout_seconds": soft_timeout if soft_timeout is not None else worker_timeout,
            "elapsed_seconds": proc.get("elapsed_seconds"),
            "terminated_by": proc.get("terminated_by"),
            "grace_seconds": grace_seconds,
        }
        update_status(
            "partial",
            # Batch 20A (P1.1): реальный elapsed вместо планового worker_timeout.
            err="Audit stopped at soft timeout after "
            + str(proc.get("elapsed_seconds"))
            + "s; collected findings kept",
            extra={"timed_out": True, "soft_timeout_meta": soft_meta},
        )
        sys.exit(0)
except Exception as exc:
    update_status("error", err=str(exc))
    sys.exit(1)

status = "finished" if proc.get("returncode", 0) == 0 else "error"
err = None
if proc.get("returncode", 0) != 0:
    err = "nuclei exited with code " + str(proc.get("returncode")) + ": " + (
        (proc.get("stderr") or "").strip()[-1500:] or "no output"
    )
update_status(status, err=err)
"""


def _pin_url(raw_url: str, pinned_ip: str) -> tuple[str, str | None]:
    parsed = urllib.parse.urlsplit(raw_url)
    hostname = parsed.hostname or ""
    if parse_literal(hostname) is not None:
        return raw_url, None

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
    new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urllib.parse.urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))
    return pinned_url, parsed.netloc


def validate(args: list) -> list:
    """Validate target and audit options with SSRF IP-pinning."""
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: nuclei_audit <target_host_or_url> [tag_filter]")

    raw_target = str(args[0]).strip()
    if not raw_target.startswith(("http://", "https://")):
        target_url = f"https://{raw_target}"
    else:
        target_url = raw_target

    norm_url, hostname, _, public_ips = parse_and_validate_url(target_url)
    pinned_url, host_header = _pin_url(norm_url, public_ips[0])

    tag_filter = "tech,ssl,headers"
    if len(args) == 2:
        requested_tags = [t.strip().lower() for t in str(args[1]).split(",")]
        invalid = [t for t in requested_tags if t not in ALLOWED_TAGS]
        if invalid:
            raise ValidationError(f"Unauthorized tags: {invalid}. Allowed tags: {sorted(list(ALLOWED_TAGS))}")
        tag_filter = ",".join(requested_tags)

    return [norm_url, pinned_url, host_header or "", hostname, tag_filter]


def _find_nuclei() -> str:
    return shutil.which("nuclei") or "/opt/tools/bin/nuclei"


def _templates_missing() -> bool:
    """SC-02 preflight: True when the offline template set is unavailable."""
    return not os.path.isdir(NUCLEI_TEMPLATES_DIR) or not any(os.scandir(NUCLEI_TEMPLATES_DIR))


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if len(args) == 5:
        display_url, pinned_url, host_header, clean_host, tag_filter = args
    else:
        display_url, pinned_url, host_header, clean_host, tag_filter = validate(list(args))

    try:
        os.makedirs(JOBS_DIR, mode=0o775, exist_ok=True)
    except OSError as exc:
        return {"status": "error", "error": f"Cannot create jobs directory {JOBS_DIR}: {exc}"}

    nuclei_bin = _find_nuclei()
    if not os.path.isfile(nuclei_bin):
        return {"status": "error", "error": f"nuclei binary not found: {nuclei_bin}"}

    if _templates_missing():
        return {
            "status": "error",
            "error": (
                f"nuclei template directory is missing or empty: {NUCLEI_TEMPLATES_DIR} "
                "(rebuild the scanner image; nuclei would fail with "
                "'no templates provided for scan')"
            ),
            "preflight": {"nuclei_templates": NUCLEI_TEMPLATES_DIR, "present": False},
        }

    try:
        policy_cfg = check_tool("nuclei_audit")
        worker_timeout = int(policy_cfg.get("max_timeout", max(timeout, DEFAULT_TIMEOUT)))
    except Exception:
        policy_cfg = {}
        worker_timeout = max(int(timeout), DEFAULT_TIMEOUT)

    job_id = str(uuid.uuid4())
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
    out_file = os.path.join(JOBS_DIR, f"{job_id}.out")
    project_dir = os.path.join(NUCLEI_PROJECT_DIR, job_id)
    try:
        os.makedirs(project_dir, mode=0o775, exist_ok=True)
    except OSError as exc:
        return {
            "status": "error",
            "error": f"Cannot create nuclei project directory {project_dir}: {exc}",
        }

    sni_host = clean_host if parse_literal(clean_host) is None else None

    job_meta = {
        "job_id": job_id,
        "tool": "nuclei_audit",
        "target": display_url,
        "pinned_url": pinned_url,
        "clean_host": clean_host,
        "tags": tag_filter,
        "out_file": out_file,
        "status": "queued",
        "worker_pid": None,
        "start_time": time.time(),
        "end_time": None,
        "elapsed_seconds": 0,
        "error": None,
    }

    atomic_write_json(job_file, job_meta)

    cfg = {
        "job_file": job_file,
        "out_file": out_file,
        "nuclei_bin": nuclei_bin,
        "pinned_url": pinned_url,
        "host_header": host_header,
        "sni_host": sni_host,
        "tag_filter": tag_filter,
        "worker_timeout": worker_timeout,
        # Batch 20A (P1.1): policy.soft_timeout (90s) относится к синхронному
        # спавну, бюджет воркера — worker_timeout (max_timeout, 300s). Передаём
        # soft_timeout=None (или явный worker_soft_timeout) — _run_soft сам
        # отступит grace_seconds от реального worker_timeout.
        "soft_timeout": policy_cfg.get("worker_soft_timeout"),
        "grace_seconds": policy_cfg.get("grace_seconds"),
        "templates_dir": NUCLEI_TEMPLATES_DIR,
        "project_dir": project_dir,
    }

    worker_script = WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(json.dumps(cfg))
    )

    subprocess.Popen(
        [sys.executable or "python3", "-c", worker_script],
        close_fds=True,
        start_new_session=True,
    )

    return {
        "status": "accepted",
        "job_id": job_id,
        "message": (
            f"Informational audit started for {display_url} "
            f"(worker timeout {worker_timeout}s). Check status via nuclei_status."
        ),
        "target": display_url,
        "tags": tag_filter,
    }
