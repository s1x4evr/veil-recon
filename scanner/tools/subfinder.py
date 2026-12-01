#!/usr/bin/env python3
"""Asynchronous passive subdomain enumeration wrapper combining Subfinder and Findomain."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import uuid

from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    validate_dns_hostname,
)

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
DEFAULT_TIMEOUT = 180


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: subfinder <domain>")

    domain = validate_dns_hostname(args[0])
    return [domain]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]

    subfinder_bin = shutil.which("subfinder") or "/opt/tools/bin/subfinder"
    findomain_bin = shutil.which("findomain") or "/opt/tools/bin/findomain"

    if not os.path.isfile(subfinder_bin) and not shutil.which("subfinder"):
        return {"status": "error", "error": f"Subfinder binary not found: {subfinder_bin}"}

    try:
        policy_cfg = check_tool("subfinder")
        worker_budget = int(policy_cfg.get("max_timeout", max(timeout, DEFAULT_TIMEOUT)))
    except Exception:
        worker_budget = max(int(timeout), DEFAULT_TIMEOUT)

    job_id = str(uuid.uuid4())
    os.makedirs(JOBS_DIR, exist_ok=True)
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
    now_ts = time.time()

    initial_state = {
        "job_id": job_id,
        "tool": "subfinder",
        "domain": domain,
        "status": "queued",
        "worker_pid": None,
        "start_time": now_ts,
        "end_time": None,
        "count": 0,
        "subdomains": [],
        "sources": [],
        "error": None,
    }
    atomic_write_json(job_file, initial_state)

    sub_timeout = max(30, int(worker_budget * 0.7))
    find_timeout = max(15, worker_budget - sub_timeout)

    cfg_json = json.dumps({
        "job_file": job_file,
        "domain": domain,
        "subfinder_bin": subfinder_bin,
        "findomain_bin": findomain_bin,
        "sub_timeout": sub_timeout,
        "find_timeout": find_timeout,
    })

    worker_script = f"""import json
import os
import subprocess
import sys
import tempfile
import time

cfg = json.loads({repr(cfg_json)})
job_file = cfg['job_file']
domain = cfg['domain']
subfinder_bin = cfg['subfinder_bin']
findomain_bin = cfg['findomain_bin']
sub_timeout = int(cfg.get('sub_timeout', 120))
find_timeout = int(cfg.get('find_timeout', 40))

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

def update_status(status, subdomains=None, sources=None, err=None):
    try:
        with open(job_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        data['status'] = status
        data['worker_pid'] = os.getpid()
        if status in ('finished', 'error'):
            data['end_time'] = time.time()
        if subdomains is not None:
            clean_list = sorted(list(set(subdomains)))
            data['subdomains'] = clean_list
            data['count'] = len(clean_list)
        if sources is not None:
            data['sources'] = sources
        if err:
            data['error'] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass

update_status('running')
all_subdomains = set()
used_sources = []
errors = []

try:
    cmd_sub = [subfinder_bin, "-d", domain, "-silent", "-json", "-all", "-t", "20", "-duc"]
    res_sub = subprocess.run(cmd_sub, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=sub_timeout)

    for line in res_sub.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            host = rec.get("host")
            if host:
                all_subdomains.add(host.lower().strip())
        except Exception:
            all_subdomains.add(line.lower().strip())

    if res_sub.returncode != 0:
        errors.append((res_sub.stderr or "").strip() or f"subfinder exited with code {{res_sub.returncode}}")
    else:
        used_sources.append("subfinder")

    if os.path.isfile(findomain_bin) or os.path.exists(findomain_bin):
        cmd_find = [findomain_bin, "-t", domain, "-q"]
        res_find = subprocess.run(cmd_find, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=find_timeout)
        for line in res_find.stdout.splitlines():
            host = line.strip().lower()
            if host and "." in host and not host.startswith("searching"):
                all_subdomains.add(host)
        if res_find.returncode == 0:
            used_sources.append("findomain")
        else:
            errors.append((res_find.stderr or "").strip() or f"findomain exited with code {{res_find.returncode}}")

    if not used_sources and not all_subdomains:
        update_status('error', subdomains=[], sources=[], err='; '.join(errors) or 'All passive sources failed')
        sys.exit(1)

    update_status(
        'finished',
        subdomains=list(all_subdomains),
        sources=used_sources,
        err='; '.join(errors) if errors else None,
    )

except subprocess.TimeoutExpired:
    if all_subdomains:
        update_status('finished', subdomains=list(all_subdomains), sources=used_sources, err='Subdomain enumeration reached timeout; partial results saved')
    else:
        update_status('error', subdomains=[], sources=used_sources, err='Subdomain enumeration timed out')
        sys.exit(1)
except Exception as exc:
    update_status('error', subdomains=list(all_subdomains), sources=used_sources, err=str(exc))
    sys.exit(1)
"""

    subprocess.Popen(
        [sys.executable or "python3", "-c", worker_script],
        close_fds=True,
        start_new_session=True,
    )

    return {
        "status": "success",
        "job_id": job_id,
        "message": f"Subdomain enumeration job started for '{domain}'",
        "domain": domain,
    }