#!/usr/bin/env python3
"""Asynchronous web fuzzer wrapper around ffuf with SSRF IP-pinning."""

from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit
import uuid

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, parse_and_validate_url, parse_literal

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
WORDLISTS_ROOT = Path("/opt/tools/wordlists").resolve()
DEFAULT_WORDLIST = "/opt/tools/wordlists/seclists/Discovery/Web-Content/common.txt"

WORKER_TEMPLATE = r"""#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import time

__SOFT_RUNNER__

cfg = json.loads(__CFG_JSON__)
job_file = cfg["job_file"]
out_json = cfg["out_json"]
pinned_url = cfg["pinned_url"]
host_header = cfg["host_header"]
sni_host = cfg.get("sni_host")
wordlist = cfg["wordlist"]
binary = cfg["binary"]
worker_timeout = int(cfg.get("worker_timeout", 540))
soft_timeout = cfg.get("soft_timeout")
grace_seconds = cfg.get("grace_seconds")
start_time = float(cfg["start_time"])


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


def update(status, results=None, err=None, extra=None):
    try:
        now = time.time()
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(now - start_time, 2)
        if status in ["finished", "partial", "error"]:
            data["end_time"] = now
        if results is not None:
            data["results"] = results
        if extra:
            data.update(extra)
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


update("running")
cmd = [
    binary,
    "-u", pinned_url,
    "-H", f"Host: {host_header}",
    "-w", wordlist,
    "-of", "json",
    "-o", out_json,
    "-s",
    "-t", "20",
    "-rate", "50",
    # SC-28: without this ffuf starts an interactive console that keeps stdin open and
    # can hang a non-interactive worker.
    "-noninteractive",
]
if sni_host:
    # SC-07 analogue: ffuf dials the pinned IP, so TLS ServerName must be restored.
    # `-sni` does not accept the FUZZ keyword, hence the guard in validate().
    cmd.extend(["-sni", sni_host])

try:
    # Batch 16 (PR-5): мягкий дедлайн — SIGTERM всей группе + grace-окно,
    # ffuf успевает дописать буферизованные результаты в out_json до SIGKILL.
    proc = _run_soft(
        cmd,
        timeout=worker_timeout,
        soft_timeout=soft_timeout,
        grace_seconds=grace_seconds,
    )
    timed_out = bool(proc.get("soft_timed_out"))
    soft_meta = None
    if timed_out:
        soft_meta = {
            "soft_timeout_seconds": soft_timeout if soft_timeout is not None else worker_timeout,
            "elapsed_seconds": proc.get("elapsed_seconds"),
            "terminated_by": proc.get("terminated_by"),
            "grace_seconds": grace_seconds,
        }

    results = []
    if os.path.isfile(out_json):
        try:
            with open(out_json, "r", encoding="utf-8") as rf:
                raw_data = json.load(rf)
                results = raw_data.get("results", [])
            os.remove(out_json)
        except Exception:
            pass
    elif proc.get("returncode", 0) != 0:
        err_msg = (proc.get("stderr") or "").strip()[-1000:] or f"ffuf exited with code {proc.get('returncode')}"
        update("error", err=err_msg)
        sys.exit(1)

    if timed_out:
        if results:
            # Валидные результаты есть -> честный partial (не тихий finished).
            update(
                "partial",
                results=results,
                err=f"ffuf stopped at soft timeout; {len(results)} result(s) kept",
                extra={"timed_out": True, "soft_timeout_meta": soft_meta},
            )
        else:
            # Ноль результатов -> честный error (timeout), никогда не success.
            update(
                "error",
                err=f"ffuf timed out at soft deadline; no results collected",
                extra={"timed_out": True, "soft_timeout_meta": soft_meta},
            )
            sys.exit(1)
    else:
        update("finished", results=results)
except Exception as exc:
    update("error", err=str(exc))
    sys.exit(1)
"""


def _pin_url_to_ip(raw_url: str, target_ip: str) -> tuple[str, str]:
    """Replace hostname in URL with validated IP literal and return (pinned_url, host_header)."""
    parsed = urlsplit(raw_url)
    host_header = parsed.netloc
    ip_obj = ipaddress.ip_address(target_ip)
    ip_host = f"[{target_ip}]" if ip_obj.version == 6 else target_ip
    new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
    pinned_url = urlunsplit((parsed.scheme, new_netloc, parsed.path, parsed.query, parsed.fragment))
    return pinned_url, host_header


def _sni_host(raw_url: str) -> str | None:
    """Hostname to restore as TLS SNI, or None when it is unusable for `-sni`."""
    parsed = urlsplit(raw_url)
    hostname = parsed.hostname or ""
    if parsed.scheme != "https" or not hostname:
        return None
    if parse_literal(hostname) is not None or "FUZZ" in hostname.upper():
        # ffuf: "-sni ... does not support FUZZ keyword".
        return None
    return hostname


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: ffuf <url_with_FUZZ> [wordlist_path]")

    raw_url = str(args[0]).strip()
    if "FUZZ" not in raw_url:
        raise ValidationError("URL must contain the 'FUZZ' keyword (e.g. 'https://example.com/FUZZ')")

    test_url = raw_url.replace("FUZZ", "test")
    _, _, _, public_ips = parse_and_validate_url(test_url)
    pinned_url, host_header = _pin_url_to_ip(raw_url, public_ips[0])

    wordlist = DEFAULT_WORDLIST
    if len(args) == 2:
        try:
            resolved_wl = Path(str(args[1]).strip()).resolve(strict=True)
        except OSError:
            raise ValidationError(f"Wordlist file not found: {args[1]}") from None

        if WORDLISTS_ROOT not in resolved_wl.parents or not resolved_wl.is_file():
            raise ValidationError("Wordlist must be a valid file inside /opt/tools/wordlists/")
        wordlist = str(resolved_wl)

    return [raw_url, pinned_url, host_header, wordlist, _sni_host(raw_url)]


def execute(args: list, timeout: int = 600) -> dict:
    if len(args) == 5:
        raw_url, pinned_url, host_header, wordlist, sni_host = args
    else:
        raw_url, pinned_url, host_header, wordlist, sni_host = validate(list(args))
    binary = shutil.which("ffuf") or "/opt/tools/bin/ffuf"

    try:
        policy_cfg = check_tool("ffuf")
        policy_loaded = True
        worker_timeout = int(policy_cfg.get("max_timeout", max(timeout, 600)))
    except Exception:
        policy_cfg = {}
        policy_loaded = False
        worker_timeout = max(int(timeout), 600)

    job_id = str(uuid.uuid4())
    os.makedirs(JOBS_DIR, exist_ok=True)
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
    out_json = os.path.join(JOBS_DIR, f"{job_id}_ffuf.json")

    now_ts = time.time()
    initial_state = {
        "job_id": job_id,
        "tool": "ffuf",
        "url": raw_url,
        "wordlist": wordlist,
        "status": "queued",
        "worker_pid": None,
        "start_time": now_ts,
        "end_time": None,
        "elapsed_seconds": 0,
        "results": [],
        "error": None,
    }
    atomic_write_json(job_file, initial_state)

    cfg = {
        "job_file": job_file,
        "out_json": out_json,
        "pinned_url": pinned_url,
        "host_header": host_header,
        "sni_host": sni_host,
        "wordlist": wordlist,
        "binary": binary,
        "worker_timeout": worker_timeout,
        # Batch 20A (P1.1): policy.soft_timeout (570s) относится к синхронному
        # спавну, бюджет воркера — worker_timeout (max_timeout, 900s).
        # Передаём soft_timeout=None (или явный worker_soft_timeout) —
        # _run_soft сам отступит grace_seconds от реального worker_timeout.
        "soft_timeout": policy_cfg.get("worker_soft_timeout") if policy_loaded else None,
        "grace_seconds": policy_cfg.get("grace_seconds") if policy_loaded else None,
        "start_time": now_ts,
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
        "status": "success",
        "job_id": job_id,
        "message": f"ffuf fuzzing started for {raw_url}",
        "url": raw_url,
    }
