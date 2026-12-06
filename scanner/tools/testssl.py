#!/usr/bin/env python3
"""Asynchronous TLS/SSL configuration audit using testssl.sh with IP-pinning & SNI."""

from __future__ import annotations

import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

from wrappers.common import atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, check_target, parse_literal, validate_port

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

WORKER_TEMPLATE = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import time

cfg = json.loads(__CFG_JSON__)
job_file = cfg["job_file"]
report_json = cfg["report_json"]
target_endpoint = cfg["target_endpoint"]
sni_host = cfg.get("sni_host")
pinned_ip = cfg.get("pinned_ip")
binary = cfg["binary"]
worker_timeout = int(cfg.get("worker_timeout", 600))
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


def update(status, findings=None, err=None):
    try:
        now = time.time()
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(now - start_time, 2)
        if status in ["finished", "error"]:
            data["end_time"] = now
        if findings is not None:
            data["findings"] = findings
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


update("running")
cmd = [
    binary,
    "--jsonfile", report_json,
    "--fast",
    "--quiet",
    "--warnings", "off",
    "--connect-timeout", "10",
    "--openssl-timeout", "10",
]
if sni_host:
    # TS-01: у testssl.sh 3.x нет опции `--sni` (boot: "unrecognized option
    # '--sni'" → exit 1, JSON-отчёт не создаётся). Канонический способ сохранить
    # SNI/Host при IP-pinning — передать домен URI и `--ip <pinned_ip>`:
    # SNI, сертификат и отчёт остаются по имени, а соединение идёт на валидированный IP.
    cmd.extend(["--ip", pinned_ip])
cmd.append(target_endpoint)

try:
    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=worker_timeout,
        check=False,
    )
    findings = []
    if os.path.isfile(report_json):
        try:
            with open(report_json, "r", encoding="utf-8") as rf:
                findings = json.load(rf)
            os.remove(report_json)
        except Exception as parse_exc:
            update("error", err=f"Failed to parse testssl report: {parse_exc}")
            sys.exit(1)

    if proc.returncode != 0 and not findings:
        err_msg = (proc.stderr or proc.stdout or "").strip()[-1500:] or f"testssl exited with code {proc.returncode}"
        update("error", err=err_msg)
        sys.exit(1)

    if not findings:
        update("error", err="testssl finished without collecting any TLS findings")
        sys.exit(1)

    update("finished", findings=findings)
except subprocess.TimeoutExpired:
    update("error", err=f"testssl timed out after {worker_timeout}s")
    sys.exit(1)
except Exception as exc:
    update("error", err=str(exc))
    sys.exit(1)
"""


# ============================================================
# Batch 10 (TS-02): degraded-эвристика по разобранному testssl-отчёту
# ============================================================

# Конкретные маркеры деградации в тексте findings testssl.sh.
_SCAN_PROBLEM_MARKERS = (
    "no server certificate could be retrieved",
    "sockets didn't work",
    "sockets didn't work.",
)

_TLS_FALLBACK_MARKERS = (
    "not supported",
    "couldn't",
    "failed",
    "error",
    "fallback",
    "falling back",
)


def _finding_items(findings) -> list:
    if isinstance(findings, dict):
        return [findings]
    if isinstance(findings, list):
        return [item for item in findings if isinstance(item, dict)]
    return []


def detect_degraded_findings(findings) -> list[str]:
    """Возвращает список причин деградации testssl-прогона (пустой — чистый прогон).

    Эвристики (Batch 10, TS-02):
    * ``cert_numbers == 0`` — сервер не отдал ни одного сертификата;
    * ``scanProblem`` (или текст ``No server certificate could be retrieved`` /
      ``Sockets didn't work``) — сам тестssl столкунулся с проблемой соединения;
    * падение ``TLS1_3`` при остальном успешном соединении — деградация стека.
    """
    reasons: list[str] = []
    cert_numbers_seen = False
    cert_numbers_value: int | None = None

    for item in _finding_items(findings):
        finding_id = str(item.get("id") or item.get("test_id") or "").strip()
        finding_text = str(item.get("finding") or item.get("description") or "").strip()
        low_id = finding_id.lower()
        low_text = finding_text.lower()

        if low_id == "cert_numbers":
            cert_numbers_seen = True
            raw_value = item.get("value", item.get("finding"))
            try:
                cert_numbers_value = int(str(raw_value).strip())
            except (TypeError, ValueError):
                cert_numbers_value = None

        if low_id.startswith("scanproblem") or any(marker in low_text for marker in _SCAN_PROBLEM_MARKERS):
            reason = f"scanProblem: {finding_text[:120]}" if finding_text else "scanProblem"
            if reason not in reasons:
                reasons.append(reason)

        if "tls1_3" in low_id.replace(" ", "").replace("-", "_") and any(
            marker in low_text for marker in _TLS_FALLBACK_MARKERS
        ):
            reason = f"tls1_3_degraded: {finding_text[:120]}" if finding_text else "tls1_3_degraded"
            if reason not in reasons:
                reasons.append(reason)

    if cert_numbers_seen and cert_numbers_value == 0 and "cert_numbers_zero" not in reasons:
        reasons.append("cert_numbers_zero")

    # Дедупликация с сохранением порядка.
    deduped: list[str] = []
    for reason in reasons:
        if reason not in deduped:
            deduped.append(reason)
    return deduped


def degraded_block(findings) -> dict:
    """Готовый degraded-блок для верхнего уровня результата: {degraded, degraded_reasons}."""
    reasons = detect_degraded_findings(findings)
    return {"degraded": bool(reasons), "degraded_reasons": reasons}


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: testssl <target_host_or_domain> [port]")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, public_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")
    if not public_ips:
        raise ValidationError("Target has no validated public IP")

    port = 443
    if len(args) == 2:
        port = validate_port(args[1])

    return [target, public_ips[0], port]


def execute(args: list, timeout: int = 600) -> dict:
    if len(args) == 3:
        target, pinned_ip, port = args[0], args[1], int(args[2])
    else:
        target, pinned_ip, port = validate(list(args))

    binary = shutil.which("testssl") or "/opt/tools/bin/testssl"
    if not os.path.isfile(binary) and not shutil.which("testssl"):
        return {"status": "error", "error": f"testssl.sh binary not found: {binary}"}

    # SC-01: testssl.sh aborts before any probe when hexdump is absent
    # ("Fatal error: You need to install hexdump for this program to work").
    if shutil.which("hexdump") is None:
        return {
            "status": "error",
            "error": (
                "testssl.sh needs `hexdump` (Debian package bsdextrautils) which is not "
                "installed in this image — rebuild the scanner image"
            ),
            "preflight": {"hexdump": "missing"},
        }

    job_id = str(uuid.uuid4())
    try:
        os.makedirs(JOBS_DIR, exist_ok=True)
    except OSError as exc:
        return {"status": "error", "error": f"Cannot create jobs directory {JOBS_DIR}: {exc}"}
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
    report_json = os.path.join(JOBS_DIR, f"{job_id}_testssl.json")

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip

    # TS-01: для домена endpoint остаётся доменным (SNI + Host заголовки
    # корректны), а pinning даёт `--ip`. Для IP-литерала endpoint — сам IP.
    sni_host = target if parse_literal(target) is None else None
    if sni_host is not None:
        target_endpoint = f"{sni_host}:{port}"
    else:
        target_endpoint = f"{ip_host}:{port}"

    try:
        policy_cfg = check_tool("testssl")
        worker_timeout = int(policy_cfg.get("max_timeout", max(timeout, 600)))
    except Exception:
        worker_timeout = max(int(timeout), 600)

    now_ts = time.time()
    initial_state = {
        "job_id": job_id,
        "tool": "testssl",
        "target": target,
        "pinned_ip": pinned_ip,
        "port": port,
        "endpoint": target_endpoint,
        "sni": sni_host,
        "status": "queued",
        "worker_pid": None,
        "start_time": now_ts,
        "end_time": None,
        "elapsed_seconds": 0,
        "findings": [],
        "error": None,
    }
    atomic_write_json(job_file, initial_state)

    cfg = {
        "job_file": job_file,
        "report_json": report_json,
        "target_endpoint": target_endpoint,
        "sni_host": sni_host,
        "pinned_ip": pinned_ip,
        "binary": binary,
        "worker_timeout": worker_timeout,
        "start_time": now_ts,
    }
    worker_script = WORKER_TEMPLATE.replace("__CFG_JSON__", repr(json.dumps(cfg)))

    subprocess.Popen(
        [sys.executable or "python3", "-c", worker_script],
        close_fds=True,
        start_new_session=True,
    )

    return {
        "status": "success",
        "job_id": job_id,
        "message": f"testssl audit started for {target}:{port} (pinned {pinned_ip})",
        "target": target,
        "pinned_ip": pinned_ip,
        "port": port,
        "endpoint": target_endpoint,
        "sni": sni_host,
    }
