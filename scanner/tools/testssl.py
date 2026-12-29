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

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, check_target, parse_literal, validate_port

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

WORKER_TEMPLATE = r"""#!/usr/bin/env python3
import json
import os
import sys
import tempfile
import time

__SOFT_RUNNER__

cfg = json.loads(__CFG_JSON__)
job_file = cfg["job_file"]
report_json = cfg["report_json"]
target_endpoint = cfg["target_endpoint"]
sni_host = cfg.get("sni_host")
pinned_ip = cfg.get("pinned_ip")
binary = cfg["binary"]
# Batch 21.2: системный openssl (3.x) вместо встроенного в testssl.sh 1.0.2 —
# см. execute() ниже; None -> testssl использует свой бинарник (как раньше).
openssl_bin = cfg.get("openssl_bin")
worker_timeout = int(cfg.get("worker_timeout", 600))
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


def update(status, findings=None, err=None, extra=None):
    try:
        now = time.time()
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(now - start_time, 2)
        if status in ["finished", "partial", "error"]:
            data["end_time"] = now
        if findings is not None:
            data["findings"] = findings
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
    "--jsonfile", report_json,
    "--quiet",
    "--warnings", "off",
    "--openssl-timeout", "10",
]
# Batch 21.2 (live 3-слойный бенчмарк):
# * `--fast` убран — testssl.sh 3.3dev печатает cmdline_fast_depreciation
#   ('--fast' can have some undesired side effects...); он не нужен при
#   явном наборе проб и сокращает отчёт.
# * `--connect-timeout 10` убран — в 3.3dev ломает bash /dev/tcp-сокеты
#   (массовые `line 12890: 5: Bad file descriptor` в sockread(), падение
#   детекции TLS 1.3 и все 32 симуляции клиентов с 'No connection');
#   `--openssl-timeout 10` сохранён — таймауты OpenSSL-проб им управляются.
if openssl_bin:
    # Без явного --openssl testssl.sh использует встроенный старый
    # bin/openssl.Linux.x86_64 (OpenSSL 1.0.2): не вытягивает сертификат
    # (cert_numbers: 0) и падает на TLS 1.3. Системный 3.0 — корректные
    # CN/SAN, Chain of trust: Ok, TLS 1.3 offered (OK).
    cmd.extend(["--openssl", openssl_bin])
if sni_host:
    # TS-01: у testssl.sh 3.x нет опции `--sni` (boot: "unrecognized option
    # '--sni'" → exit 1, JSON-отчёт не создаётся). Канонический способ сохранить
    # SNI/Host при IP-pinning — передать домен URI и `--ip <pinned_ip>`:
    # SNI, сертификат и отчёт остаются по имени, а соединение идёт на валидированный IP.
    cmd.extend(["--ip", pinned_ip])
cmd.append(target_endpoint)

try:
    # Batch 16 (PR-5): мягкий дедлайн — SIGTERM testssl.sh + grace-окно до
    # SIGKILL, чтобы процесс успел дописать JSON-отчёт (testssl.sh пишет его
    # в конце прогона, но часть проб уже могла попасть в файл).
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

    findings = []
    if os.path.isfile(report_json):
        try:
            with open(report_json, "r", encoding="utf-8") as rf:
                findings = json.load(rf)
            os.remove(report_json)
        except Exception as parse_exc:
            if timed_out:
                # Обрезанный по SIGTERM отчёт не парсится — это НОЛЬ валидных
                # находок, а не «повезло распарсить».
                findings = []
            else:
                update("error", err=f"Failed to parse testssl report: {parse_exc}")
                sys.exit(1)

    if proc.get("returncode", 0) != 0 and not findings:
        err_msg = (proc.get("stderr") or proc.get("stdout") or "").strip()[-1500:] or f"testssl exited with code {proc.get('returncode')}"
        update("error", err=err_msg)
        sys.exit(1)

    if not findings:
        if timed_out:
            # Таймаут и ноль находок -> честный error (timeout), не success.
            update(
                "error",
                err=f"testssl timed out at soft deadline; no findings collected",
                extra={"timed_out": True, "soft_timeout_meta": soft_meta},
            )
        else:
            update("error", err="testssl finished without collecting any TLS findings")
        sys.exit(1)

    if timed_out:
        # Часть отчёта собрана -> честный partial (деградация вместо finished).
        update(
            "partial",
            findings=findings,
            err="testssl stopped at soft timeout; partial findings kept",
            extra={"timed_out": True, "soft_timeout_meta": soft_meta},
        )
    else:
        update("finished", findings=findings)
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


# ============================================================
# v1.2.5 (P1): bare-IP цель без SNI — NOT TESTABLE вместо ложных findings
# ============================================================

# Маркер в тексте scanProblem: сертификат не вытянут (handshake не состоялся).
_CERT_RETRIEVAL_MARKER = "no server certificate could be retrieved"

# Префиксы id симуляций протоколов, которые при провале хендшейка testssl.sh
# печатает как «TLS1_2 not offered» — это артефакт, а не подтверждённая
# уязвимость.
_FALSE_VULN_ID_PREFIXES = ("tls1_2", "tls1_3")
_FALSE_VULN_TEXT_MARKER = "not offered"


def _normalized_finding_id(item) -> str:
    # testssl.sh использует id вида «TLS1.2»/«TLS1.3»/«cmdline_ip-target» —
    # нормализуем точку/дефис/пробел в подчёркивание для предикатов.
    raw = str(item.get("id") or item.get("test_id") or "")
    return raw.strip().lower().replace(" ", "").replace("-", "_").replace(".", "_")


def _finding_text(item) -> str:
    return str(item.get("finding") or item.get("description") or "").strip()


def assess_ip_target_testability(findings) -> dict:
    """v1.2.5 (P1): проверка testability TLS-прогона по голому IP (без SNI).

    Если сервер не отдал сертификат (scanProblem «No server certificate could
    be retrieved», ``cert_numbers == 0`` или ``cmdline_ip-target`` при нулевых
    протокольных findings), строки «TLS1_2/TLS1_3 not offered» — артефакты
    неудавшегося handshake, а не подтверждённые уязвимости. Функция:

    * выносит сырые тексты scanProblem в ``scan_problems``;
    * убирает ложные «not offered» findings из возвращаемого списка и
      сохраняет их в ``suppressed_findings`` (ключи ответа обратимы);
    * помечает ``not_testable``.
    """
    items = _finding_items(findings)

    scan_problems: list[str] = []
    cert_numbers_zero = False
    ip_target_cmdline = False
    protocol_findings = 0

    for item in items:
        finding_id = _normalized_finding_id(item)
        text = _finding_text(item)
        low_text = text.lower()

        if finding_id.startswith("scanproblem") or _CERT_RETRIEVAL_MARKER in low_text:
            problem = text[:300] if text else "scanProblem"
            if problem not in scan_problems:
                scan_problems.append(problem)

        if finding_id == "cert_numbers":
            try:
                if int(str(item.get("value", item.get("finding"))).strip()) == 0:
                    cert_numbers_zero = True
            except (TypeError, ValueError):
                pass

        if finding_id.startswith("cmdline"):
            ip_target_cmdline = True

        if finding_id.startswith("tls") and not finding_id.startswith("scanproblem"):
            protocol_findings += 1

    # «cmdline_ip-target при нулевых протоколах»: testssl получил IP-литерал и
    # не провёл ни одного протокольного проб.
    zero_protocols_ip_target = ip_target_cmdline and protocol_findings == 0

    not_testable = bool(scan_problems) or cert_numbers_zero or zero_protocols_ip_target

    if not not_testable:
        return {
            "not_testable": False,
            "scan_problems": [],
            "findings": findings if isinstance(findings, list) else items,
            "suppressed_findings": [],
            "cert_numbers_zero": False,
        }

    kept = []
    suppressed = []
    source_items = findings if isinstance(findings, list) else items
    for item in source_items:
        if isinstance(item, dict):
            finding_id = _normalized_finding_id(item)
            text = _finding_text(item)
            if any(finding_id.startswith(p) for p in _FALSE_VULN_ID_PREFIXES) and (
                _FALSE_VULN_TEXT_MARKER in text.lower()
            ):
                suppressed.append(item)
                continue
        kept.append(item)

    return {
        "not_testable": True,
        "scan_problems": scan_problems,
        "findings": kept,
        "suppressed_findings": suppressed,
        "cert_numbers_zero": cert_numbers_zero,
    }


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

    # Batch 21.2: системный openssl предпочтительнее встроенного в testssl.sh
    # (1.0.2 не тянет TLS 1.3 и не вытягивает сертификат — cert_numbers: 0).
    openssl_bin = shutil.which("openssl") or ("/usr/bin/openssl" if os.path.isfile("/usr/bin/openssl") else None)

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
        policy_cfg = {}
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
        "openssl_bin": openssl_bin,
        "worker_timeout": worker_timeout,
        # Batch 20A (P1.1): policy.soft_timeout (570s) относится к синхронному
        # спавну, бюджет воркера — worker_timeout (max_timeout, 900s).
        # Передаём soft_timeout=None (или явный worker_soft_timeout) —
        # _run_soft сам отступит grace_seconds от реального worker_timeout.
        "soft_timeout": policy_cfg.get("worker_soft_timeout"),
        "grace_seconds": policy_cfg.get("grace_seconds"),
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
        "message": f"testssl audit started for {target}:{port} (pinned {pinned_ip})",
        "target": target,
        "pinned_ip": pinned_ip,
        "port": port,
        "endpoint": target_endpoint,
        "sni": sni_host,
    }
