#!/usr/bin/env python3
"""Asynchronous Nmap wrapper with strict token-based operator confirmation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid

from wrappers.common import atomic_write_json
from wrappers.confirmation import confirmation_manager
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    check_target,
    is_public,
    parse_literal,
    validate_port,
)

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

PROFILE_NAMES = {
    "quick",
    "services",
    "default",
    "safe",
    "http",
    "mail",
    "os",
    "aggressive",
    "vuln",
    "vulners",
    "full-ports",
    "ids-audit",
    "ftp",
}

IDS_MODES = {
    "connect",
    "syn",
    "fin",
    "null",
    "xmas",
    "all",
}

IDS_AUDIT_MODES = (
    "connect",
    "syn",
    "fin",
    "null",
    "xmas",
)

MAX_USER_PORTS_WITHOUT_CONFIRMATION = 100
MAX_PORTS = 65535
DEFAULT_TIMEOUT = 600
MAX_OUTPUT_CHARS = 262144

# NM-01: контейнер работает от непривилегированного uid с CAP_NET_RAW — без
# --privileged raw-сканы (-sS/-O/-sF/-sN/-sX/-A) падают с "requires root privileges".
# --noninteractive запрещает интерактивные команды во время скана.
BASE_NMAP_FLAGS: tuple[str, ...] = ("--privileged", "--noninteractive")


class ConfirmationRequired(ValidationError):
    """Raised when an operation requires explicit operator approval."""

    def __init__(self, message: str, token: str | None = None):
        super().__init__(message)
        self.token = token


@dataclass(frozen=True)
class Profile:
    name: str
    requires_ports: bool
    requires_confirmation: bool


PROFILES = {
    "quick": Profile(name="quick", requires_ports=False, requires_confirmation=False),
    "services": Profile(name="services", requires_ports=True, requires_confirmation=False),
    "default": Profile(name="default", requires_ports=True, requires_confirmation=False),
    "safe": Profile(name="safe", requires_ports=True, requires_confirmation=False),
    "http": Profile(name="http", requires_ports=True, requires_confirmation=False),
    "mail": Profile(name="mail", requires_ports=True, requires_confirmation=False),
    "os": Profile(name="os", requires_ports=False, requires_confirmation=True),
    "aggressive": Profile(name="aggressive", requires_ports=True, requires_confirmation=True),
    "vuln": Profile(name="vuln", requires_ports=True, requires_confirmation=True),
    "vulners": Profile(name="vulners", requires_ports=True, requires_confirmation=True),
    "full-ports": Profile(name="full-ports", requires_ports=False, requires_confirmation=True),
    "ids-audit": Profile(name="ids-audit", requires_ports=True, requires_confirmation=True),
    "ftp": Profile(name="ftp", requires_ports=True, requires_confirmation=False),
}

WORKER_TEMPLATE = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import time

cfg = json.loads(__CFG_JSON__)
job_file = cfg["job_file"]
commands = cfg["commands"]
per_cmd_timeout = int(cfg["per_cmd_timeout"])
max_output = int(cfg["max_output"])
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


def update_status(status, results=None, err=None):
    try:
        now = time.time()
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(now - start_time, 2)
        if status in ("finished", "error"):
            data["end_time"] = now
        if results is not None:
            data["results"] = results
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


update_status("running")
all_results = []
any_failed = False
last_error = None

try:
    for item in commands:
        label = item["label"]
        cmd = item["cmd"]
        try:
            proc = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=per_cmd_timeout,
                check=False,
            )
            stdout = (proc.stdout or "")[:max_output]
            stderr = (proc.stderr or "")[:16384]
            all_results.append({
                "mode": label,
                "returncode": proc.returncode,
                "stdout": stdout,
                "stderr": stderr,
            })
            if proc.returncode != 0:
                any_failed = True
                last_error = stderr.strip() or f"nmap exited with code {proc.returncode}"
        except subprocess.TimeoutExpired:
            any_failed = True
            last_error = f"nmap timed out after {per_cmd_timeout}s"
            all_results.append({
                "mode": label,
                "returncode": -1,
                "stdout": "",
                "stderr": last_error,
            })
            break

    final_status = "error" if (any_failed and not any(r.get("stdout") for r in all_results)) else "finished"
    update_status(final_status, results=all_results, err=last_error if any_failed else None)
    sys.exit(0 if final_status == "finished" else 1)

except Exception as exc:
    update_status("error", results=all_results, err=str(exc))
    sys.exit(1)
"""


def _parse_ports(value: str) -> list[int]:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("ports must be a non-empty string")

    raw_ports = value.strip().split(",")
    ports: list[int] = []
    seen: set[int] = set()

    for raw_port in raw_ports:
        raw_port = raw_port.strip()
        if not raw_port:
            raise ValidationError("invalid port list format")
        try:
            port = validate_port(raw_port)
        except ValidationError:
            raise ValidationError(f"Invalid port: {raw_port}") from None

        if port not in seen:
            seen.add(port)
            ports.append(port)

    if len(ports) > MAX_PORTS:
        raise ValidationError("too many ports")

    return ports


def _validate_target(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("target must be a non-empty string")

    ok, public_ips, error = check_target(value.strip())
    if not ok:
        raise ValidationError(error)
    if not public_ips:
        raise ValidationError("target has no validated public IP")

    return public_ips[0]


def _extract_token(args: list[str]) -> tuple[list[str], str | None]:
    """Reject client --confirmed bypass flags and extract --confirm-token <val>."""
    clean_args: list[str] = []
    token: str | None = None

    idx = 0
    while idx < len(args):
        item = str(args[idx]).strip()
        if item.lower() in {"--confirmed", "--confirm"}:
            raise ValidationError(
                "Direct '--confirmed' flag is prohibited. Obtain a single-use operator token and pass '--confirm-token <CNF-...>'."
            )
        if item in {"--token", "--confirm-token", "--pin", "--confirm-pin"}:
            if idx + 1 >= len(args):
                raise ValidationError(f"{item} requires a token value")
            token = str(args[idx + 1]).strip()
            idx += 2
        elif item.startswith(("--token=", "--confirm-token=", "--pin=", "--confirm-pin=")):
            token = item.split("=", 1)[1].strip()
            idx += 1
        else:
            clean_args.append(item)
            idx += 1

    return clean_args, token


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError("nmap profile is required")

    clean_args, token = _extract_token(args)

    profile_name = clean_args[0]
    if profile_name not in PROFILE_NAMES:
        raise ValidationError(f"Unknown nmap profile. Allowed: {', '.join(sorted(PROFILE_NAMES))}")

    if len(clean_args) < 2:
        raise ValidationError("nmap target is required")

    target = _validate_target(clean_args[1])
    profile = PROFILES[profile_name]

    ports_arg: str | None = None
    mode_arg: str | None = None
    needs_confirm = profile.requires_confirmation

    if profile_name == "ids-audit":
        if len(clean_args) != 4:
            raise ValidationError("Usage: nmap ids-audit <target> <ports> <connect|syn|fin|null|xmas|all>")
        ports = _parse_ports(clean_args[2])
        ports_arg = ",".join(map(str, ports))
        mode_arg = clean_args[3]
        if mode_arg not in IDS_MODES:
            raise ValidationError(f"Invalid IDS mode: {mode_arg}")
        needs_confirm = True

    elif profile.requires_ports:
        if len(clean_args) != 3:
            raise ValidationError(f"Profile {profile_name} requires: <target> <ports>")
        ports = _parse_ports(clean_args[2])
        ports_arg = ",".join(map(str, ports))
        if (
            profile_name in {"services", "default", "safe", "http", "mail"}
            and len(ports) > MAX_USER_PORTS_WITHOUT_CONFIRMATION
        ):
            needs_confirm = True

    else:
        if len(clean_args) != 2:
            raise ValidationError(f"Profile {profile_name} accepts only <target>")

    if needs_confirm:
        payload_details = {
            "profile": profile_name,
            "target": target,
            "ports": ports_arg,
            "mode": mode_arg,
        }

        if token:
            if not confirmation_manager.verify_and_consume("nmap", token, payload_details):
                raise ValidationError("Invalid or expired confirmation token")
        else:
            generated_token = confirmation_manager.request_token("nmap", payload_details)
            raise ConfirmationRequired(
                f"Profile '{profile_name}' on target '{target}' requires operator confirmation. "
                f"Pass '--confirm-token {generated_token}' to execute.",
                token=generated_token,
            )

    return [
        profile_name,
        target,
        ports_arg,
        mode_arg,
        True,
    ]


def _build_command(nmap_bin: str, profile: str, target: str, ports: str | None) -> list[str]:
    base = [nmap_bin, *BASE_NMAP_FLAGS]
    if profile == "quick":
        # NM-02 (Batch 10): WARP-safe quick — TCP Connect (-sT) без raw-сокетов,
        # только top-100 портов и жёсткий rate-limit, чтобы не долбить общий
        # egress туннеля. Явные порты в профилях -sT/-sV (services/default/safe/
        # http/mail/ftp/vuln/vulners) — точечные L7-вызовы: connect-скан через
        # WARP работает без CAP_NET_RAW/euid==0, ничего extra не требуется.
        return [
            *base,
            "-sT",
            "-Pn",
            "-n",
            "--top-ports",
            "100",
            "-T2",
            "--max-rate",
            "40",
            "--max-retries",
            "2",
            "--open",
            target,
        ]
    if profile == "services":
        return [*base, "-sT", "-sV", "--version-intensity", "5", "-Pn", "-p", str(ports), target]
    if profile == "default":
        return [*base, "-sT", "-sV", "-sC", "-Pn", "--host-timeout", "180s", "-p", str(ports), target]
    if profile == "safe":
        return [*base, "-sT", "-sV", "--script", "safe", "-Pn", "--host-timeout", "180s", "-p", str(ports), target]
    if profile == "http":
        return [
            *base,
            "-sT",
            "-sV",
            "--script",
            "http-title,http-headers,http-methods,ssl-cert",
            "-Pn",
            "--host-timeout",
            "180s",
            "-p",
            str(ports),
            target,
        ]
    if profile == "mail":
        return [
            *base,
            "-sT",
            "-sV",
            "--script",
            "smtp-commands,smtp-ntlm-info,ssl-cert",
            "-Pn",
            "--host-timeout",
            "180s",
            "-p",
            str(ports),
            target,
        ]
    if profile == "os":
        return [*base, "-O", "-Pn", target]
    if profile == "aggressive":
        return [*base, "-A", "-Pn", "--host-timeout", "300s", "-p", str(ports), target]
    if profile == "vuln":
        return [*base, "-sT", "-sV", "--script", "vuln", "-Pn", "--host-timeout", "300s", "-p", str(ports), target]
    if profile == "vulners":
        return [*base, "-sT", "-sV", "--script", "vulners", "-Pn", "--host-timeout", "300s", "-p", str(ports), target]
    if profile == "ftp":
        return [
            *base,
            "-sT",
            "-sV",
            "--script",
            "ftp-anon,ftp-bounce,ftp-syst",
            "-Pn",
            "--host-timeout",
            "120s",
            "-p",
            str(ports),
            target,
        ]
    if profile == "full-ports":
        return [*base, "-sT", "-p-", "-Pn", "--min-rate", "1000", "--max-retries", "2", target]

    raise ValidationError(f"Unsupported nmap profile: {profile}")


def _build_ids_command(nmap_bin: str, mode: str, target: str, ports: str) -> list[str]:
    profiles = {
        "connect": ["-sT"],
        "syn": ["-sS"],
        "fin": ["-sF"],
        "null": ["-sN"],
        "xmas": ["-sX"],
    }
    if mode not in profiles:
        raise ValidationError(f"Unsupported IDS audit mode: {mode}")

    return [
        nmap_bin,
        *BASE_NMAP_FLAGS,
        *profiles[mode],
        "-Pn",
        "-p",
        ports,
        target,
    ]


# ============================================================
# Batch 10 (NM-02): парсер результатов + эвристика SYN-прокси
# ============================================================

# Строка normal-вывода nmap: "443/tcp   open  https" / "80/tcp  open|filtered http".
_NMAP_OPEN_LINE_RE = re.compile(r"^\s*(\d{1,5})/(tcp|udp)\s+(open|open\|filtered)\s+(\S+)")

SYN_PROXY_WARNING = (
    "High open/tcpwrapped port count suggests upstream SYN-proxy or firewall; "
    "verify with naabu connect-scan or targeted -sT -sV."
)

# Пороги эвристики: >=25 открытых портов на хосте ЛИБО >=10 открытых портов,
# из которых >80% — tcpwrapped (ложные open от SYN-proxy/firewall).
SYN_PROXY_HIGH_OPEN_COUNT = 25
SYN_PROXY_MIN_OPEN_PORTS = 10
SYN_PROXY_TCPWRAPPED_RATIO = 0.8


def parse_open_ports(results: list) -> tuple[int, int]:
    """Считает (open_ports, tcpwrapped_ports) по normal-выводу nmap из results."""
    open_count = 0
    tcpwrapped_count = 0
    if not isinstance(results, list):
        return 0, 0
    for item in results:
        if not isinstance(item, dict):
            continue
        stdout = item.get("stdout")
        if not isinstance(stdout, str):
            continue
        for line in stdout.splitlines():
            match = _NMAP_OPEN_LINE_RE.match(line)
            if not match:
                continue
            open_count += 1
            if match.group(4).startswith("tcpwrapped"):
                tcpwrapped_count += 1
    return open_count, tcpwrapped_count


# ============================================================
# v1.2.5 (P2): incomplete-детекция (quick-таймаут / обрезанный вывод)
# ============================================================

# Маркер таймаута в stderr, который проставляет воркер (nmap.py WORKER_TEMPLATE).
_NMAP_TIMEOUT_MARKER = "nmap timed out"

# Маркер завершившегося хост-блока normal-вывода nmap.
_NMAP_HOST_REPORT_MARKER = "Nmap scan report"


def scan_report_incomplete(results: list) -> dict:
    """v1.2.5 (P2): True, если результат скана неполон.

    Срабатывает, когда процесс завершился по таймауту (``nmap_timeout``) ЛИБО
    в stdout ни одного блока ``Nmap scan report`` (``missing_scan_report`` —
    quick-скан был убит/обрезан и не отдал ни одного хоста/порта). Внешний
    ``status`` задания не трогаем (state machine task-статусов остаётся
    finished/error) — деградация выражается явными полями ``incomplete`` /
    ``incomplete_reason`` / ``degraded_reasons``.
    """
    items = results if isinstance(results, list) else []
    reasons: list[str] = []

    for item in items:
        if not isinstance(item, dict):
            continue
        stderr = item.get("stderr")
        if item.get("returncode") == -1 or (isinstance(stderr, str) and _NMAP_TIMEOUT_MARKER in stderr.lower()):
            if "nmap_timeout" not in reasons:
                reasons.append("nmap_timeout")
            break

    has_host_report = any(
        isinstance(item, dict) and isinstance(item.get("stdout"), str) and _NMAP_HOST_REPORT_MARKER in item["stdout"]
        for item in items
    )
    if not has_host_report and "missing_scan_report" not in reasons:
        reasons.append("missing_scan_report")

    if not reasons:
        return {}

    return {
        "incomplete": True,
        "incomplete_reason": reasons[0],
        "degraded_reasons": reasons,
    }


def summarize_results(results: list) -> dict:
    """v1.2.5 (P2): агрегат open_ports/parsed_hosts из results[].stdout.

    Раньше nmap_status отдавал сырые results[], и потребитель, читающий
    ``data.results[].stdout``, не мог получить агрегированные порты, не
    парся stdout вручную. Здесь — детерминированный разбор тех же строк,
    что и ``parse_open_ports``.
    """
    items = results if isinstance(results, list) else []
    open_ports: list[dict] = []
    seen: set[tuple] = set()
    parsed_hosts = 0

    for item in items:
        if not isinstance(item, dict):
            continue
        stdout = item.get("stdout")
        if not isinstance(stdout, str):
            continue
        parsed_hosts += stdout.count(_NMAP_HOST_REPORT_MARKER)
        for line in stdout.splitlines():
            match = _NMAP_OPEN_LINE_RE.match(line)
            if not match:
                continue
            key = (int(match.group(1)), match.group(2))
            if key in seen:
                continue
            seen.add(key)
            open_ports.append(
                {
                    "port": key[0],
                    "protocol": match.group(2),
                    "service": match.group(4),
                }
            )

    return {
        "parsed_hosts": parsed_hosts,
        "open_ports": open_ports,
        "open_ports_count": len(open_ports),
    }


def syn_proxy_degraded(results: list) -> dict:
    """Эвристика SYN-прокси / ложных open (Batch 10, NM-02).

    Всегда возвращает ``{degraded, degraded_reasons}`` для явного флага в
    каждом завершённом ответе; при деградации добавляет ``warning``
    (по аналогии с ``testssl`` / ``enrich_domain``).
    """
    open_count, tcpwrapped_count = parse_open_ports(results)
    reasons: list[str] = []
    if open_count >= SYN_PROXY_HIGH_OPEN_COUNT:
        reasons.append(f"possible_syn_proxy_false_positives: {open_count} open ports")
    if open_count >= SYN_PROXY_MIN_OPEN_PORTS and tcpwrapped_count > open_count * SYN_PROXY_TCPWRAPPED_RATIO:
        reasons.append(f"tcpwrapped_majority: {tcpwrapped_count}/{open_count} open ports")
    block: dict[str, object] = {"degraded": bool(reasons), "degraded_reasons": reasons}
    if reasons:
        block["warning"] = SYN_PROXY_WARNING
    return block


def pre_validated_execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Server-side entrypoint verifying normalized arguments and marker."""
    if not isinstance(args, list) or len(args) != 5:
        raise ValidationError("Invalid normalized nmap arguments")

    profile, target, ports, mode, confirmed_marker = args

    if profile not in PROFILE_NAMES:
        raise ValidationError(f"Unknown nmap profile: {profile}")
    if confirmed_marker is not True:
        raise ValidationError("nmap arguments are not confirmed")

    if not isinstance(target, str):
        raise ValidationError("Invalid nmap target")
    addr = parse_literal(target)
    if addr is None or not is_public(addr) or addr.compressed != target:
        raise ValidationError("nmap target must be a normalized public IP literal")

    if ports is not None:
        if not isinstance(ports, str) or not re.fullmatch(r"\d{1,5}(?:,\d{1,5})*", ports):
            raise ValidationError("Invalid nmap ports specification")
        for part in ports.split(","):
            validate_port(part)

    if mode is not None and mode not in IDS_MODES:
        raise ValidationError(f"Invalid IDS mode: {mode}")

    return execute([profile, target, ports, mode], timeout=timeout)


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if not isinstance(args, list) or len(args) < 2:
        raise ValidationError("Invalid normalized nmap arguments")

    profile, target, ports, mode = args[0], args[1], args[2], args[3]

    nmap_bin = shutil.which("nmap") or "/usr/bin/nmap"
    if not os.path.isfile(nmap_bin):
        return {"status": "error", "error": f"nmap binary not found: {nmap_bin}"}

    commands: list[dict[str, object]] = []
    if profile == "ids-audit":
        if mode == "all":
            for audit_mode in IDS_AUDIT_MODES:
                commands.append(
                    {
                        "label": audit_mode,
                        "cmd": _build_ids_command(nmap_bin, audit_mode, target, str(ports)),
                    }
                )
        else:
            commands.append(
                {
                    "label": str(mode),
                    "cmd": _build_ids_command(nmap_bin, str(mode), target, str(ports)),
                }
            )
    else:
        commands.append(
            {
                "label": profile,
                "cmd": _build_command(nmap_bin, profile, target, ports),
            }
        )

    job_id = str(uuid.uuid4())
    try:
        os.makedirs(JOBS_DIR, mode=0o775, exist_ok=True)
    except OSError as exc:
        return {
            "status": "error",
            "job_id": job_id,
            "profile": profile,
            "target": target,
            "error": f"cannot create jobs directory {JOBS_DIR}: {exc}",
        }
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
    now_ts = time.time()

    job_meta = {
        "job_id": job_id,
        "tool": "nmap",
        "profile": profile,
        "target": target,
        "ports": ports,
        "mode": mode,
        "status": "queued",
        "worker_pid": None,
        "start_time": now_ts,
        "end_time": None,
        "elapsed_seconds": 0,
        "results": [],
        "error": None,
    }

    atomic_write_json(job_file, job_meta)

    try:
        policy_cfg = check_tool("nmap")
        worker_budget = int(policy_cfg.get("max_timeout", DEFAULT_TIMEOUT))
    except Exception:
        worker_budget = DEFAULT_TIMEOUT

    cfg = {
        "job_file": job_file,
        "commands": commands,
        "per_cmd_timeout": max(int(timeout), min(worker_budget, DEFAULT_TIMEOUT)),
        "max_output": MAX_OUTPUT_CHARS,
        "start_time": now_ts,
    }
    worker_script = WORKER_TEMPLATE.replace("__CFG_JSON__", repr(json.dumps(cfg)))

    subprocess.Popen(
        [sys.executable or "python3", "-c", worker_script],
        close_fds=True,
        start_new_session=True,
    )

    return {
        "status": "accepted",
        "job_id": job_id,
        "profile": profile,
        "target": target,
        "ports": ports,
        "mode": mode,
        "message": f"Nmap scan '{profile}' started for {target}. Check progress via nmap_status.",
    }
