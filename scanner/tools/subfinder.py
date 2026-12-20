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

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    validate_dns_hostname,
)

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")
DEFAULT_TIMEOUT = 180

# Batch 16 (PR-5): шаблон воркера пассивной разведки. __SOFT_RUNNER__ заменяется
# на самодостаточную копию раннера мягкого таймаута (wrappers/common.py),
# __CFG_JSON__ — на repr(cfg_json).
WORKER_TEMPLATE = r"""import json
import os
import sys
import tempfile
import time

__SOFT_RUNNER__

cfg = json.loads(__CFG_JSON__)
job_file = cfg['job_file']
domain = cfg['domain']
subfinder_bin = cfg['subfinder_bin']
findomain_bin = cfg['findomain_bin']
sub_timeout = int(cfg.get('sub_timeout', 120))
find_timeout = int(cfg.get('find_timeout', 40))

# Batch 16: явные мягкие дедлайны из policy.yaml (опциональны, float|None).
sub_soft_timeout = cfg.get('sub_soft_timeout')
find_soft_timeout = cfg.get('find_soft_timeout')
grace_seconds = cfg.get('grace_seconds')
sub_soft_timeout = float(sub_soft_timeout) if sub_soft_timeout is not None else None
find_soft_timeout = float(find_soft_timeout) if find_soft_timeout is not None else None
grace_seconds = float(grace_seconds) if grace_seconds is not None else None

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

def update_status(status, subdomains=None, sources=None, err=None, extra=None):
    try:
        with open(job_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        data['status'] = status
        data['worker_pid'] = os.getpid()
        if status in ('finished', 'partial', 'error'):
            data['end_time'] = time.time()
        if subdomains is not None:
            clean_list = sorted(list(set(subdomains)))
            data['subdomains'] = clean_list
            data['count'] = len(clean_list)
        if sources is not None:
            data['sources'] = sources
        if extra:
            data.update(extra)
        if err:
            data['error'] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass

update_status('running')
all_subdomains = set()
used_sources = []
errors = []
soft_hit = False
soft_meta = None

try:
    cmd_sub = [subfinder_bin, "-d", domain, "-silent", "-json", "-all", "-t", "20", "-duc"]
    res_sub = _run_soft(cmd_sub, timeout=sub_timeout, soft_timeout=sub_soft_timeout, grace_seconds=grace_seconds)

    for line in res_sub.get('stdout', '').splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            host = rec.get("host")
            if host:
                all_subdomains.add(host.lower().strip())
        except Exception:
            # Batch 16: оборванный/битый JSON не должен попадать в результаты
            # как «hostname». Plain-text fallback — только для чистых строк-доменов.
            if line.startswith("{") or line.startswith("["):
                continue
            if any(ch in line for ch in '{}"') or any(ch.isspace() for ch in line):
                continue
            if "." not in line:
                continue
            all_subdomains.add(line.lower().strip())

    if res_sub.get('soft_timed_out'):
        soft_hit = True
        soft_meta = {'phase': 'subfinder', 'elapsed_seconds': res_sub.get('elapsed_seconds'),
                     'terminated_by': res_sub.get('terminated_by')}

    if res_sub.get('returncode', 0) != 0:
        errors.append((res_sub.get('stderr') or '').strip() or f"subfinder exited with code {res_sub.get('returncode')}")
    else:
        used_sources.append("subfinder")

    if os.path.isfile(findomain_bin) or os.path.exists(findomain_bin):
        cmd_find = [findomain_bin, "-t", domain, "-q"]
        res_find = _run_soft(cmd_find, timeout=find_timeout, soft_timeout=find_soft_timeout, grace_seconds=grace_seconds)
        for line in res_find.get('stdout', '').splitlines():
            host = line.strip().lower()
            if host and "." in host and not host.startswith("searching"):
                all_subdomains.add(host)
        if res_find.get('soft_timed_out'):
            soft_hit = True
            soft_meta = {'phase': 'findomain', 'elapsed_seconds': res_find.get('elapsed_seconds'),
                         'terminated_by': res_find.get('terminated_by')}
        if res_find.get('returncode', 0) == 0:
            used_sources.append("findomain")
        else:
            errors.append((res_find.get('stderr') or '').strip() or f"findomain exited with code {res_find.get('returncode')}")

    if not used_sources and not all_subdomains:
        if soft_hit:
            # Batch 16: таймаут и НОЛЬ результатов -> честный error (не пустой success).
            update_status('error', subdomains=[], sources=used_sources,
                          err='Subdomain enumeration timed out at soft deadline; no results collected',
                          extra={'timed_out': True, 'soft_timeout_meta': soft_meta})
        else:
            update_status('error', subdomains=[], sources=[], err='; '.join(errors) or 'All passive sources failed')
        sys.exit(1)

    if soft_hit:
        # Валидные поддомены есть -> честный partial (деградация вместо тихого finished).
        update_status('partial', subdomains=list(all_subdomains), sources=used_sources,
                      err='Subdomain enumeration stopped at soft timeout; partial results kept',
                      extra={'timed_out': True, 'soft_timeout_meta': soft_meta})
    else:
        update_status(
            'finished',
            subdomains=list(all_subdomains),
            sources=used_sources,
            err='; '.join(errors) if errors else None,
        )

except Exception as exc:
    update_status('error', subdomains=list(all_subdomains), sources=used_sources, err=str(exc))
    sys.exit(1)
"""


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: subfinder <domain>")

    domain = validate_dns_hostname(args[0])
    return [domain]


def _optional_float(value) -> float | None:
    """Batch 16: мягкий дедлайн из policy как float|None (мусор → None)."""
    if value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    domain = args[0]

    subfinder_bin = shutil.which("subfinder") or "/opt/tools/bin/subfinder"
    findomain_bin = shutil.which("findomain") or "/opt/tools/bin/findomain"

    if not os.path.isfile(subfinder_bin) and not shutil.which("subfinder"):
        return {"status": "error", "error": f"Subfinder binary not found: {subfinder_bin}"}

    policy_cfg = {}
    try:
        policy_cfg = check_tool("subfinder")
        worker_budget = int(policy_cfg.get("max_timeout", max(timeout, DEFAULT_TIMEOUT)))
    except Exception:
        policy_cfg = {}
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

    cfg_json = json.dumps(
        {
            "job_file": job_file,
            "domain": domain,
            "subfinder_bin": subfinder_bin,
            "findomain_bin": findomain_bin,
            "sub_timeout": sub_timeout,
            "find_timeout": find_timeout,
            # Batch 20A (P1.1): policy.soft_timeout (100s) относится к синхронному
            # спавну, бюджет фазы — sub_timeout (из max_timeout). Не передаём его
            # поверх sub_timeout: воркер получает None (или явный
            # worker_soft_timeout) и _resolve_soft сам отступит grace_seconds.
            # Явные sub_soft_timeout/find_soft_timeout в cfg воркер по-прежнему
            # поддерживает (test_subfinder_worker_partial_contract_direct).
            "sub_soft_timeout": _optional_float(policy_cfg.get("worker_soft_timeout")),
            "find_soft_timeout": _optional_float(policy_cfg.get("find_soft_timeout")),
            "grace_seconds": _optional_float(policy_cfg.get("grace_seconds")),
        }
    )

    # Batch 16 (PR-5): воркер исполняет фазы под раннером мягкого таймаута —
    # SIGTERM группе + grace-окно вместо жёсткого subprocess.run(timeout=...):
    # у subfinder/findomain есть шанс сбросить буферизованные результаты, а
    # частичный набор честно уходит в статус job-файла "partial".
    worker_script = WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(cfg_json)
    )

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
