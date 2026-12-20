#!/usr/bin/env python3
"""Asynchronous port discovery wrapper around Naabu with SSRF IP-pinning and deadline control."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import ValidationError, check_target

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

BUILTIN_PROFILES: dict[str, dict] = {
    "quick": {
        "description": "Essential external attack surface (Fast TCP + probed UDP)",
        "tcp": (
            "20-23,25,53,80,88,110-111,135,139,143,389,443,445,465,587,636,873,993,995,"
            "1433-1434,1521,1723,1883,2049,2222,2375-2376,2379-2380,3000,3128,3306,3389,"
            "5000,5060-5061,5432,5672,5900-5901,5984-5986,6379,6443,8000,8080-8083,8200,"
            "8443,8500,8888,9000,9090-9092,9100,9200,9443,10250,11211,15672,27017-27018"
        ),
        "udp": "53,123,161,500,1194,51820",
        "use_up": True,
    },
    # NS-01: `standard` на высоком RTT (no-WARP WireGuard ~100 мс) давал 0 портов
    # при дефолтных naabu-параметрах (rate 1000 pps, timeout 1s). Профиль теперь
    # явно задаёт умеренный rate, увеличенные retries/timeout и timing-шаблон.
    "standard": {
        "description": "Nmap Top 1000 TCP ports",
        "top_ports": 1000,
        "rate": 200,
        "retries": 5,
        "timeout": "3s",
        "timing": 2,
    },
    "extended": {
        "description": "Comprehensive infrastructure audit (Top 1000 + extra ports + probed UDP)",
        "top_ports": 1000,
        "tcp_extra": (
            "2375-2376,2379-2380,4243,5000,5984-5986,7001,8000-8009,8080-8089,8200,8443,"
            "8500,8888,9090-9093,9200,9300,9443,10250,10255,27017-27019,50000"
        ),
        "udp": "53,67-69,123,137-138,161-162,500,1194,1434,1701,1812-1813,1900,4500,5060-5061,51820",
        "use_up": True,
    },
    "web": {
        "description": "HTTP/HTTPS, proxies, and alternative web management ports",
        "tcp": "80-83,443-444,591,8000-8009,8080-8089,8090,8161,8443-8444,8500,8834,8888,9000,9090-9093,9443,10000",
    },
    "databases": {
        "description": "SQL, NoSQL, caches, and search engines",
        "tcp": "1433-1434,1521,2181,3050,3306,5432,5984,6379,7474,8529,9042,9200,9300,11211,27017-27019",
    },
    "infra_k8s": {
        "description": "Docker, Kubernetes, and cluster metrics",
        "tcp": "2375-2376,2379-2380,4243,6443,8001,8080,8443,8500,9090-9093,9100,10250,10255,10257,10259",
    },
    "network_mgmt": {
        "description": "Routers, switches, IPMI/BMC, and VPN endpoints",
        "tcp": "22,23,623,1723,2000,7547,8291,8728-8729",
        "udp": "161-162,500,1194,1701,4500,51820",
        "use_up": True,
    },
    "full": {
        "description": "Full TCP port scan (1-65535)",
        "tcp": "1-65535",
    },
}

PORT_SPEC_REGEX = re.compile(
    r"^(?:[ut]:)?\d{1,5}(?:-(?:[ut]:)?\d{1,5})?(?:,(?:[ut]:)?\d{1,5}(?:-(?:[ut]:)?\d{1,5})?)*$"
)

WORKER_TEMPLATE = r"""#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import time

__SOFT_RUNNER__

wrapper_cfg = json.loads(__CFG_JSON__)
job_file = wrapper_cfg["job_file"]
pinned_ip = wrapper_cfg["pinned_ip"]
cfg = wrapper_cfg["scan_cfg"]
naabu_bin = wrapper_cfg["naabu_bin"]
start_time = float(wrapper_cfg["start_time"])
total_budget = int(wrapper_cfg.get("total_budget", 300))
deadline = start_time + total_budget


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


def remaining_budget(cap: int) -> int:
    rem = int(deadline - time.time())
    if rem <= 5:
        raise subprocess.TimeoutExpired(cmd="naabu", timeout=total_budget)
    return min(cap, rem)


class _SoftDeadline(Exception):
    # Batch 16 (PR-5): фаза naabu упёрлась в мягкий дедлайн (SIGTERM-окно).
    pass


def run_scan(cmd, cap: int):
    # Запуск фазы naabu под раннером мягкого таймаута.
    #
    # Бюджет фазы = remaining_budget(cap); мягкий дедлайн отступает на grace
    # (SIGTERM группе naabu, затем SIGKILL с обязательным reap). После мягкого
    # дедлайна выбрасывается _SoftDeadline — семантически аналог жёсткого
    # TimeoutExpired из remaining_budget, но с честным grace-окном на сброс.
    timeout = remaining_budget(cap)
    grace = min(10.0, max(2.0, timeout * 0.1)) if timeout >= 15 else 0.0
    res = _run_soft(cmd, timeout=timeout, soft_timeout=timeout - grace, grace_seconds=grace)
    # Batch 16 регрессия (PR-5): до выброса _SoftDeadline разбираем буфер вывода —
    # порты, собранные до мягкого дедлайна, не должны пропадать (partial вместо error).
    parse_lines(res.get("stdout") or "")
    if res.get("soft_timed_out"):
        raise _SoftDeadline()
    return res


def update_status(status, ports=None, err=None, extra=None):
    try:
        now = time.time()
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(now - start_time, 2)
        if status in ["finished", "partial", "error"]:
            data["end_time"] = now
        if extra:
            data.update(extra)
        if ports is not None:
            sorted_ports = sorted(list(set(ports)))
            data["open_ports"] = sorted_ports
            data["ports"] = sorted_ports
            data["ports_str"] = ",".join(str(p) for p in sorted_ports)
            data["open_count"] = len(sorted_ports)
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


update_status("running")
discovered_ports = set()
last_flush = 0.0


def parse_lines(output_text):
    global last_flush
    added = False
    for line in output_text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
            if "port" in rec:
                discovered_ports.add(int(rec["port"]))
                added = True
        except Exception:
            if ":" in line:
                part = line.split(":")[-1]
                if part.isdigit():
                    discovered_ports.add(int(part))
                    added = True
    now = time.time()
    if added and (now - last_flush >= 5.0):
        update_status("running", ports=list(discovered_ports))
        last_flush = now


base_cmd = [
    naabu_bin,
    "-host",
    pinned_ip,
    "-s",
    wrapper_cfg.get("scan_type", "c"),
    # NS-03: host discovery поверх туннеля даёт ложные «host down» и, как
    # следствие, пустой отчёт без единого probe'а.
    "-Pn",
    "-json",
    "-silent",
    # SC-20: no update/version check on every scan invocation.
    "-duc",
]

# SC-19: one rate policy for every naabu invocation (upstream default is 1000 pps,
# which hammers the shared VPN egress and gets the tunnel rate-limited).
DEFAULT_TCP_RATE = 300
DEFAULT_TCP_RETRIES = 4
DEFAULT_TCP_TIMEOUT = "2s"
DEFAULT_UDP_RATE = 200

# NS-04: «0 портов» на высоком RTT чаще всего ложный отрицательный результат
# (туннель теряет SYN-ACK), а не реальное отсутствие сервисов. Одна повторная
# попытка с терпеливыми параметрами отличает «портов нет» от «скан не дожил».
VERIFY_RATE = 50
VERIFY_RETRIES = 8
VERIFY_TIMEOUT = "5s"
VERIFY_MIN_BUDGET = 120


def _tune_args(cfg, verify=False):
    if verify:
        rate = VERIFY_RATE
        retries = VERIFY_RETRIES
        timeout_value = VERIFY_TIMEOUT
    else:
        rate = int(cfg.get("rate") or DEFAULT_TCP_RATE)
        retries = int(cfg.get("retries") or DEFAULT_TCP_RETRIES)
        timeout_value = str(cfg.get("timeout") or DEFAULT_TCP_TIMEOUT)
    rate = max(1, min(rate, 1000))
    retries = max(0, min(retries, 10))
    args = ["-rate", str(rate), "-retries", str(retries), "-timeout", timeout_value]
    timing = cfg.get("timing")
    if timing is not None and not verify:
        args += ["-timing", str(max(0, min(int(timing), 5)))]
    return args


def _rate_arg(cfg):
    return _tune_args(cfg)


def _port_args(cfg):
    if "top_ports" in cfg:
        return ["-top-ports", str(cfg["top_ports"])]
    if "tcp" in cfg:
        return ["-p", cfg["tcp"]]
    if "custom_ports" in cfg:
        return ["-p", cfg["custom_ports"]]
    return []


try:
    if "custom_ports" in cfg:
        cmd = base_cmd + _rate_arg(cfg) + ["-p", cfg["custom_ports"]]
        if cfg.get("use_up", False):
            cmd.append("-uP")
        res = run_scan(cmd, 240)
        if res.get("returncode") != 0 and not (res.get("stdout") or "").strip():
            err_msg = (res.get("stderr") or "").strip() or f"Naabu exited with code {res.get('returncode')}"
            update_status("error", err=err_msg)
            sys.exit(1)
        parse_lines(res.get("stdout") or "")

    else:
        cmd_tcp = list(base_cmd) + _rate_arg(cfg) + _port_args(cfg)

        res_tcp = run_scan(cmd_tcp, 240)
        if res_tcp.get("returncode") != 0 and not (res_tcp.get("stdout") or "").strip():
            err_msg = (res_tcp.get("stderr") or "").strip() or f"Naabu TCP scan failed with code {res_tcp.get('returncode')}"
            update_status("error", err=err_msg)
            sys.exit(1)
        parse_lines(res_tcp.get("stdout") or "")

        # NS-04: verification pass при пустом результате.
        if not discovered_ports and _port_args(cfg) and deadline - time.time() > VERIFY_MIN_BUDGET:
            verify_cmd = base_cmd + _tune_args(cfg, verify=True) + _port_args(cfg)
            verify_rc = None
            try:
                res_verify = run_scan(verify_cmd, 300)
                verify_rc = res_verify.get("returncode")
                if res_verify.get("stdout"):
                    parse_lines(res_verify.get("stdout"))
            except (subprocess.TimeoutExpired, _SoftDeadline):
                pass
            update_status(
                "running",
                ports=list(discovered_ports),
                extra={
                    "retry_pass": True,
                    "retry_params": {
                        "rate": VERIFY_RATE,
                        "retries": VERIFY_RETRIES,
                        "timeout": VERIFY_TIMEOUT,
                        "returncode": verify_rc,
                    },
                },
            )

        if "tcp_extra" in cfg:
            cmd_extra = base_cmd + _rate_arg(cfg) + ["-p", cfg["tcp_extra"]]
            res_extra = run_scan(cmd_extra, 120)
            if res_extra.get("stdout"):
                parse_lines(res_extra.get("stdout"))

        if "udp" in cfg:
            udp_ports = ",".join(f"u:{p}" for p in cfg["udp"].split(","))
            udp_rate = int(cfg.get("udp_rate") or DEFAULT_UDP_RATE)
            udp_rate = max(1, min(udp_rate, 1000))
            cmd_udp = base_cmd + ["-rate", str(udp_rate), "-p", udp_ports]
            if cfg.get("use_up", False):
                cmd_udp.append("-uP")
            res_udp = run_scan(cmd_udp, 180)
            if res_udp.get("stdout"):
                parse_lines(res_udp.get("stdout"))

    update_status("finished", ports=list(discovered_ports))

except (subprocess.TimeoutExpired, _SoftDeadline):
    if discovered_ports:
        # Batch 16 (PR-5): порты собраны до мягкого дедлайна -> честный partial
        # (деградация вместо тихого finished): пустой остаток скана не значит
        # «порт закрыт».
        update_status(
            "partial",
            ports=list(discovered_ports),
            err="Scan stopped at soft deadline; partial ports saved",
            extra={"timed_out": True},
        )
    else:
        update_status("error", err="Scan execution timed out")
except Exception as exc:
    update_status("error", err=str(exc))
"""


def _raw_sockets_available() -> bool:
    """True if this process may open a raw TCP socket (needs CAP_NET_RAW/root)."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except OSError:
        return False
    probe.close()
    return True


def resolve_scan_type() -> str:
    """NS-02: SYN-скан требует CAP_NET_RAW.

    В контейнере `scanner` процесс работает от непривилегированного uid без
    CAP_NET_RAW (см. NM-01 в tools/nmap.py), поэтому connect-скан — и
    единственный возможный, и более предсказуемый поверх WireGuard-туннеля.
    SYN включается только явным override'ом и только если raw-сокеты реально
    доступны; при любом сомнении — connect.
    """
    requested = (os.getenv("SCANNER_NAABU_SCAN_TYPE") or "").strip().lower()
    if requested in ("syn", "s") and _raw_sockets_available():
        return "s"
    return "c"


def _validate_port_range(port_spec: str) -> None:
    if not PORT_SPEC_REGEX.match(port_spec):
        raise ValidationError(
            f"Invalid port specification format: '{port_spec}'. "
            "Examples: '80', '80,443', '8000-8080', 'u:53,u:123', '22,u:161,8080-8085'"
        )

    for item in port_spec.split(","):
        cleaned = re.sub(r"^[ut]:", "", item.strip())
        if "-" in cleaned:
            parts = cleaned.split("-")
            p1 = int(re.sub(r"^[ut]:", "", parts[0]))
            p2 = int(re.sub(r"^[ut]:", "", parts[1]))
            if not (1 <= p1 <= 65535 and 1 <= p2 <= 65535) or p1 > p2:
                raise ValidationError(f"Invalid port range: '{item}'. Ports must be between 1 and 65535.")
        else:
            p = int(cleaned)
            if not (1 <= p <= 65535):
                raise ValidationError(f"Invalid port number: '{item}'. Must be between 1 and 65535.")


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: naabu <target_ip_or_domain> [profile_name | custom_ports]")

    target = str(args[0]).strip().replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ok, resolved_ips, error = check_target(target)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")
    if not resolved_ips:
        raise ValidationError("Target has no validated public IP")

    spec = "quick"
    spec_type = "profile"

    if len(args) == 2:
        raw_spec = str(args[1]).strip()
        lower_spec = raw_spec.lower()

        if lower_spec in BUILTIN_PROFILES:
            spec = lower_spec
            spec_type = "profile"
        else:
            _validate_port_range(raw_spec)
            spec = raw_spec
            spec_type = "custom"

    return [target, resolved_ips[0], spec, spec_type]


def execute(args: list, timeout: int = 300) -> dict:
    if len(args) == 4:
        target, pinned_ip, spec, spec_type = args
    else:
        target, pinned_ip, spec, spec_type = validate(list(args))

    naabu_bin = shutil.which("naabu") or "/opt/tools/bin/naabu"
    if not os.path.isfile(naabu_bin) and not shutil.which("naabu"):
        return {"status": "error", "error": f"Naabu binary not found: {naabu_bin}"}

    job_id = str(uuid.uuid4())
    try:
        os.makedirs(JOBS_DIR, exist_ok=True)
    except OSError as exc:
        return {"status": "error", "error": f"Cannot create jobs directory {JOBS_DIR}: {exc}"}
    job_file = os.path.join(JOBS_DIR, f"{job_id}.json")

    now_ts = time.time()

    if spec_type == "profile":
        cfg = BUILTIN_PROFILES[spec]
        profile_name = spec
    else:
        has_udp = "u:" in spec
        cfg = {
            "custom_ports": spec,
            "use_up": has_udp,
        }
        profile_name = f"custom:{spec}"

    try:
        policy_cfg = check_tool("naabu")
        total_budget = int(policy_cfg.get("max_timeout", max(timeout, 300)))
    except Exception:
        total_budget = max(int(timeout), 300)

    scan_type = resolve_scan_type()
    scan_params = {
        "scan_type": scan_type,
        "rate": cfg.get("rate", 300),
        "retries": cfg.get("retries", 4),
        "timeout": cfg.get("timeout", "2s"),
        "timing": cfg.get("timing"),
        "host_discovery": False,
        "verification_pass": {
            "rate": 50,
            "retries": 8,
            "timeout": "5s",
            "on": "empty_tcp_result",
        },
    }

    initial_state = {
        "job_id": job_id,
        "tool": "naabu",
        "target": target,
        "pinned_ip": pinned_ip,
        "profile": profile_name,
        "ports_spec": spec,
        "status": "queued",
        "worker_pid": None,
        "start_time": now_ts,
        "end_time": None,
        "elapsed_seconds": 0,
        "open_ports": [],
        "ports": [],
        "ports_str": "",
        "open_count": 0,
        "scan_params": scan_params,
        "retry_pass": False,
        "error": None,
    }
    atomic_write_json(job_file, initial_state)

    wrapper_cfg = {
        "job_file": job_file,
        "pinned_ip": pinned_ip,
        "scan_cfg": cfg,
        "naabu_bin": naabu_bin,
        "start_time": now_ts,
        "total_budget": total_budget,
        "scan_type": scan_type,
    }
    worker_script = WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(json.dumps(wrapper_cfg))
    )

    subprocess.Popen(
        [sys.executable or "python3", "-c", worker_script],
        close_fds=True,
        start_new_session=True,
    )

    return {
        "status": "success",
        "job_id": job_id,
        "message": f"Naabu port scan started with target '{target}' ({pinned_ip}) using {profile_name}",
        "target": target,
        "pinned_ip": pinned_ip,
        "profile": profile_name,
        "scan_params": scan_params,
        "egress_requirement": "no_WARP",
    }
