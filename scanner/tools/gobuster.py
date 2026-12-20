#!/usr/bin/env python3
"""Safe asynchronous gobuster wrapper (dir / dns / vhost modes)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import uuid

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

from wrappers.common import SOFT_RUNNER_SNIPPET, atomic_write_json
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    check_target,
    validate_dns_hostname,
)

DEFAULT_TIMEOUT = 120

JOBS_DIR = os.path.join(os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"), "jobs")

GOBUSTER_BIN = shutil.which("gobuster") or "/opt/tools/bin/gobuster"

WORDLISTS_ROOT = Path(
    os.getenv(
        "SCANNER_WORDLISTS_DIR",
        "/opt/tools/wordlists/seclists",
    )
)

WORDLIST_ALIASES: dict[str, str] = {
    "common": "Discovery/Web-Content/common.txt",
    "quickhits": "Discovery/Web-Content/quickhits.txt",
    "big": "Discovery/Web-Content/big.txt",
    "raft-small-dirs": "Discovery/Web-Content/raft-small-directories.txt",
    "raft-small-files": "Discovery/Web-Content/raft-small-files.txt",
    "dirbuster-small": "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt",
    "dirbuster-medium": "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-medium.txt",
    "api": "Discovery/Web-Content/common-api-endpoints-mazen160.txt",
    "subdomains-5k": "Discovery/DNS/subdomains-top1million-5000.txt",
    "subdomains-20k": "Discovery/DNS/subdomains-top1million-20000.txt",
    "namelist": "Discovery/DNS/namelist.txt",
}

MODES = {"dir", "dns", "vhost"}

DEFAULT_WORDLIST: dict[str, str] = {
    "dir": "common",
    "vhost": "subdomains-5k",
    "dns": "subdomains-5k",
}

MAX_THREADS = 10
DEFAULT_THREADS = 10

DEFAULT_DELAY_MS = 100
MAX_DELAY_MS = 1000

HTTP_REQUEST_TIMEOUT = "10s"
DNS_REQUEST_TIMEOUT = "3s"

REQUEST_TIME_BASE_SECONDS = 1.5
WORKER_TIMEOUT_MIN = 300
WORKER_TIMEOUT_MAX = 1800

MAX_EXTENSIONS = 5
EXTENSION_RE = re.compile(r"^[a-z0-9]{1,6}$")

MAX_EXCLUDE_LENGTH_SPECS = 16
EXCLUDE_LENGTH_RE = re.compile(r"^\d{1,7}(?:-\d{1,7})?$")
WILDCARD_TRUE_TOKENS = {"1", "true", "yes", "on"}
WILDCARD_FALSE_TOKENS = {"0", "false", "no", "off", ""}

URL_PATH_RE = re.compile(r"^[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$")

MAX_FINDINGS_IN_JOB = 500
PREVIEW_FINDINGS = 50
MAX_WORDLIST_BYTES = 16 * 1024 * 1024

# Внутренний параллелизм ОДНОГО задания gobuster (сколько воркеров на скан);
# глобальный слот исполнения при этом = 1 (execution_slot в wrappers/limits.py).
INTERNAL_WORKERS = 3
LOCK_DIR = Path(
    os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner"),
    "locks",
    "gobuster",
)

_DIR_LINE_RE = re.compile(
    r"^(?P<path>.+?)\s+\(Status:\s*(?P<status>\d{3})\)"
    r"(?:\s+\[Size:\s*(?P<size>\d+)\])?"
    r"(?:\s+\[-->\s*(?P<location>[^\]]+)\])?\s*$"
)

_VHOST_LINE_RE = re.compile(
    r"^(?P<vhost>.+?)\s+Status:\s*(?P<status>\d{3})\s+"
    r"\[Size:\s*(?P<size>\d+)\]"
    r"(?:\s+\[-->\s*(?P<location>[^\]]+)\])?\s*$"
)

_DNS_LINE_RE = re.compile(
    r"^(?P<subdomain>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s+(?P<ips>[0-9a-fA-F.:]+(?:\s*,\s*[0-9a-fA-F.:]+)*))?"
    r"(?:\s+CNAME:\s*(?P<cname>[A-Za-z0-9._-]+))?\s*$"
)


def _parse_json_line(line: str) -> dict | None:
    if not line.startswith("{"):
        return None
    try:
        record = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(record, dict):
        return None
    return record


def parse_gobuster_output(mode: str, text: str) -> list[dict]:
    findings: list[dict] = []
    seen: set[str] = set()

    for raw_line in (text or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue

        record = _parse_json_line(line)
        if record is not None:
            finding = None

            if mode == "dns":
                if record.get("subdomain"):
                    finding = {
                        "subdomain": str(record["subdomain"]).strip(),
                        "ips": [
                            str(ip).strip() for ip in (record.get("ips") or record.get("ip") or []) if str(ip).strip()
                        ],
                        "cname": record.get("cname"),
                    }
            elif mode == "vhost":
                if record.get("vhost"):
                    finding = {
                        "vhost": str(record["vhost"]).strip(),
                        "status": record.get("status"),
                        "size": record.get("size"),
                        "redirect": record.get("redirect"),
                    }
            elif record.get("path"):
                finding = {
                    "path": str(record["path"]).strip(),
                    "status": record.get("status"),
                    "size": record.get("size"),
                    "redirect": record.get("redirect"),
                }

            if finding is None:
                continue

            key = json.dumps(finding, sort_keys=True)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
            continue

        if mode == "dir":
            match = _DIR_LINE_RE.match(line)
            if match:
                path = match.group("path").strip()
                if not path.startswith("/"):
                    path = "/" + path
                finding = {
                    "path": path,
                    "status": int(match.group("status")),
                    "size": (int(match.group("size")) if match.group("size") is not None else None),
                    "redirect": (match.group("location").strip() if match.group("location") else None),
                }
                key = f"dir:{path}:{finding['status']}"
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)

        elif mode == "vhost":
            match = _VHOST_LINE_RE.match(line)
            if match:
                finding = {
                    "vhost": match.group("vhost").strip(),
                    "status": int(match.group("status")),
                    "size": int(match.group("size")),
                    "redirect": (match.group("location").strip() if match.group("location") else None),
                }
                key = f"vhost:{finding['vhost']}:{finding['status']}"
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)

        elif mode == "dns":
            match = _DNS_LINE_RE.match(line)
            if match and match.group("subdomain"):
                subdomain = match.group("subdomain").strip()
                ips = [ip.strip() for ip in (match.group("ips") or "").split(",") if ip.strip()]
                finding = {
                    "subdomain": subdomain,
                    "ips": ips,
                    "cname": match.group("cname"),
                }
                key = f"dns:{subdomain}"
                if key not in seen:
                    seen.add(key)
                    findings.append(finding)

    return findings


def resolve_wordlist(value: str) -> tuple[str, str]:
    if not isinstance(value, str):
        raise ValidationError("Wordlist must be a string")

    value = value.strip()
    if not value:
        raise ValidationError("Wordlist is empty")

    if len(value) > 512:
        raise ValidationError("Wordlist path is too long")

    if value.lower() in WORDLIST_ALIASES:
        relative = WORDLIST_ALIASES[value.lower()]
        label = value.lower()
    else:
        relative = value
        label = value

    if os.path.isabs(relative) or relative.startswith("~"):
        raise ValidationError(
            f"Absolute paths are not allowed; use a SecLists alias or a path relative to {WORDLISTS_ROOT}"
        )

    candidate = WORDLISTS_ROOT / relative

    try:
        root = WORDLISTS_ROOT.resolve(strict=False)
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValidationError(
            f"Wordlist not found inside the container whitelist: {value}. "
            f"Available aliases: {', '.join(sorted(WORDLIST_ALIASES))}"
        ) from None

    if resolved != root and root not in resolved.parents:
        raise ValidationError(f"Wordlist escapes the whitelist directory: {value}")

    if not resolved.is_file():
        raise ValidationError(f"Wordlist is not a regular file: {value}")

    try:
        if resolved.stat().st_size > MAX_WORDLIST_BYTES:
            raise ValidationError(f"Wordlist is too large (max {MAX_WORDLIST_BYTES} bytes)")
    except OSError:
        raise ValidationError(f"Cannot stat wordlist: {value}") from None

    return str(resolved), label


def validate_extensions(raw: str) -> str:
    extensions = [ext.strip().lower().lstrip(".") for ext in raw.split(",") if ext.strip()]

    if not extensions:
        return ""

    if len(extensions) > MAX_EXTENSIONS:
        raise ValidationError(f"Too many extensions (max {MAX_EXTENSIONS})")

    for ext in extensions:
        if not EXTENSION_RE.fullmatch(ext):
            raise ValidationError(f"Illegal extension: '{ext}' (allowed: 1-6 chars, a-z0-9)")

    return ",".join(dict.fromkeys(extensions))


def validate_exclude_length(raw: str) -> str:
    specs = [s.strip() for s in raw.split(",") if s.strip()]
    if not specs:
        return ""

    if len(specs) > MAX_EXCLUDE_LENGTH_SPECS:
        raise ValidationError(f"Too many --exclude-length values (max {MAX_EXCLUDE_LENGTH_SPECS})")

    for spec in specs:
        if not EXCLUDE_LENGTH_RE.fullmatch(spec):
            raise ValidationError(f"Illegal --exclude-length value: '{spec}' (allowed: N or N-M, digits only)")
        if "-" in spec:
            lo, hi = spec.split("-", 1)
            if int(lo) > int(hi):
                raise ValidationError(f"Invalid --exclude-length range: '{spec}'")

    return ",".join(dict.fromkeys(specs))


def validate_wildcard(raw: str) -> bool:
    value = str(raw).strip().lower()
    if value in WILDCARD_TRUE_TOKENS:
        return True
    if value in WILDCARD_FALSE_TOKENS:
        return False
    raise ValidationError(f"Invalid --wildcard value: '{raw}' (expected true/false)")


def _validate_url(raw_target: str) -> tuple[str, list[str]]:
    if "://" not in raw_target:
        raw_target = f"https://{raw_target}"

    try:
        parsed = urllib.parse.urlparse(raw_target)
    except ValueError as exc:
        raise ValidationError(f"Invalid target URL: {raw_target}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValidationError("Only http:// and https:// URLs are allowed")

    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("URL must contain a host")

    if parsed.username or parsed.password:
        raise ValidationError("URL credentials are not allowed")

    if parsed.query or parsed.fragment:
        raise ValidationError("URL query strings and fragments are not allowed")

    port = None
    try:
        port = parsed.port
    except ValueError:
        raise ValidationError(f"Invalid port in URL: {raw_target}") from None

    ok, public_ips, error = check_target(hostname)
    if not ok:
        raise ValidationError(f"SSRF check rejected target '{hostname}': {error}")

    path = parsed.path or ""
    if len(path) > 256:
        raise ValidationError("URL path is too long")
    if ".." in path:
        raise ValidationError("URL path must not contain '..'")
    if path and not URL_PATH_RE.fullmatch(path):
        raise ValidationError(f"URL path contains illegal characters: {path}")
    if path and not path.startswith("/"):
        path = "/" + path

    if parse_ip_literal_safe(hostname) is not None and ":" in hostname:
        netloc = f"[{hostname}]"
    else:
        netloc = hostname
    if port is not None:
        netloc = f"{netloc}:{port}"

    return f"{scheme}://{netloc}{path}", public_ips


def parse_ip_literal_safe(value: str):
    try:
        import ipaddress

        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


def _acquire_job_slot():
    if fcntl is None:
        return None

    try:
        LOCK_DIR.mkdir(parents=True, exist_ok=True)
    except OSError:
        return None

    for slot in range(INTERNAL_WORKERS):
        slot_path = LOCK_DIR / f"slot{slot}.lock"
        try:
            fd = os.open(slot_path, os.O_RDWR | os.O_CREAT, 0o644)
        except OSError:
            return None

        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except (BlockingIOError, OSError):
            os.close(fd)

    return None


def validate(args: list) -> list:
    if not isinstance(args, list) or not args:
        raise ValidationError(
            "Usage: gobuster [dir|dns|vhost] <target> "
            "[wordlist] [threads] [extensions] [delay_ms] "
            "[wildcard] [exclude_length]"
        )

    rest = list(args)

    mode = "dir"
    if str(rest[0]).strip().lower() in MODES:
        mode = str(rest[0]).strip().lower()
        rest = rest[1:]

    if not rest:
        raise ValidationError("Target is required")

    if len(rest) > 7:
        raise ValidationError(
            "Too many arguments: gobuster [mode] <target> "
            "[wordlist] [threads] [extensions] [delay_ms] "
            "[wildcard] [exclude_length]"
        )

    raw_target = str(rest[0]).strip()
    if not raw_target:
        raise ValidationError("Target is empty")

    validated_ips: list[str] = []
    if mode == "dns":
        target = validate_dns_hostname(raw_target)
    else:
        target, validated_ips = _validate_url(raw_target)

    wordlist_label = str(rest[1]).strip() if len(rest) >= 2 else ""
    if not wordlist_label:
        wordlist_label = DEFAULT_WORDLIST[mode]
    wordlist_path, wordlist_label = resolve_wordlist(wordlist_label)

    threads = DEFAULT_THREADS
    if len(rest) >= 3 and str(rest[2]).strip():
        try:
            threads = int(str(rest[2]).strip())
        except ValueError:
            raise ValidationError("Threads must be an integer") from None
        if threads < 1 or threads > MAX_THREADS:
            raise ValidationError(f"Threads must be between 1 and {MAX_THREADS}")

    extensions = ""
    if len(rest) >= 4 and str(rest[3]).strip():
        if mode != "dir":
            raise ValidationError("Extensions are only supported in 'dir' mode")
        extensions = validate_extensions(str(rest[3]))

    delay_ms = DEFAULT_DELAY_MS
    if len(rest) >= 5 and str(rest[4]).strip():
        try:
            delay_ms = int(str(rest[4]).strip())
        except ValueError:
            raise ValidationError("Delay must be an integer (milliseconds)") from None
        if delay_ms < 0 or delay_ms > MAX_DELAY_MS:
            raise ValidationError(f"Delay must be between 0 and {MAX_DELAY_MS} ms")

    wildcard = False
    if len(rest) >= 6 and str(rest[5]).strip():
        if mode not in {"dir", "dns"}:
            raise ValidationError("--wildcard is only supported in 'dir' or 'dns' mode")
        wildcard = validate_wildcard(str(rest[5]))

    exclude_length = ""
    if len(rest) >= 7 and str(rest[6]).strip():
        if mode != "dir":
            raise ValidationError("--exclude-length is only supported in 'dir' mode")
        exclude_length = validate_exclude_length(str(rest[6]))

    if wildcard and exclude_length:
        raise ValidationError("Use either --wildcard or --exclude-length, not both")

    return [
        mode,
        target,
        wordlist_path,
        wordlist_label,
        str(threads),
        extensions,
        str(delay_ms),
        validated_ips,
        "1" if wildcard else "0",
        exclude_length,
    ]


WORKER_TEMPLATE = r"""
import json
import os
import sys
import tempfile
import time

__SOFT_RUNNER__

cfg = json.loads(__CFG_JSON__)

job_file = cfg["job_file"]
results_file = cfg["results_file"]
gobuster_bin = cfg["gobuster_bin"]
mode = cfg["mode"]
target = cfg["target"]
wordlist = cfg["wordlist"]
threads = int(cfg["threads"])
delay_ms = int(cfg.get("delay_ms", 100))
extensions = cfg["extensions"]
ext_count = int(cfg.get("ext_count", 0))
validated_ips = cfg.get("validated_ips") or []
request_time_base = float(cfg.get("request_time_base", 1.5))
max_findings = int(cfg["max_findings"])
wildcard = bool(cfg.get("wildcard", False))
exclude_length = cfg.get("exclude_length", "") or ""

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


def update_status(status, err=None, timeout_hit=False, returncode=None, stderr_tail=None):
    try:
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["status"] = status
        data["worker_pid"] = os.getpid()
        data["elapsed_seconds"] = round(time.time() - start_time, 2)
        if status in ("finished", "partial", "error"):
            data["end_time"] = time.time()
        if timeout_hit:
            data["timeout"] = True
            data["timed_out"] = True
        if returncode is not None:
            data["returncode"] = returncode
        if stderr_tail:
            data["stderr_tail"] = stderr_tail
        if err:
            data["error"] = str(err)
        _atomic_save(job_file, data)
    except Exception:
        pass


def save_findings(findings):
    try:
        with open(job_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        data["count"] = len(findings)
        data["findings"] = findings[:max_findings]
        _atomic_save(job_file, data)
    except Exception:
        pass


def parse_results():
    text = ""
    if os.path.isfile(results_file):
        try:
            with open(results_file, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            text = ""
    if not text.strip():
        return []
    from tools.gobuster import parse_gobuster_output
    return parse_gobuster_output(mode, text)


if validated_ips:
    try:
        from wrappers.validation import is_public, parse_literal

        for raw_ip in validated_ips:
            addr = parse_literal(raw_ip)
            if addr is None or not is_public(addr):
                update_status(
                    "error",
                    err="Validated IP set contains a non-public address: "
                    + str(raw_ip),
                )
                sys.exit(1)
    except SystemExit:
        raise
    except Exception as exc:
        update_status("error", err="Worker validation failed: " + str(exc))
        sys.exit(1)

entries = 0
try:
    with open(wordlist, "rb") as f:
        for _ in f:
            entries += 1
except OSError:
    entries = 0

per_request_seconds = request_time_base + (delay_ms / 1000.0)
effective_entries = entries * (1 + ext_count)
worker_timeout = int(
    effective_entries * per_request_seconds / max(1, threads)
)
worker_timeout = max(300, min(1800, worker_timeout))

cmd = [
    gobuster_bin, mode,
    "-w", wordlist,
    "-t", str(threads),
    "--delay", str(delay_ms) + "ms",
    "-q",
    "--no-progress",
    "--no-color",
    "--no-error",
    "-o", results_file,
]

if mode == "dir":
    cmd += ["-u", target, "--timeout", "10s", "-b", "404,403,401,429"]
    if wildcard:
        cmd += ["--force"]
    if exclude_length:
        cmd += ["--exclude-length", exclude_length]
    if extensions:
        cmd += ["-x", extensions]
elif mode == "vhost":
    cmd += ["-u", target, "--timeout", "10s", "--append-domain"]
elif mode == "dns":
    cmd += ["--domain", target, "--timeout", "3s", "--check-cname"]
    if wildcard:
        cmd += ["--wildcard"]

update_status("running")

try:
    # Batch 16 (PR-5): мягкий дедлайн — SIGTERM gobuster'у с grace-окном на
    # сброс результатов, затем SIGKILL (обязательный reap без зомби).
    proc = _run_soft(
        cmd,
        timeout=worker_timeout,
        soft_timeout=cfg.get("soft_timeout"),
        grace_seconds=cfg.get("grace_seconds"),
    )
    if proc.get("soft_timed_out"):
        findings = parse_results()
        save_findings(findings)
        if findings:
            # Частичные результаты есть -> честный partial вместо тихого finished.
            update_status(
                "partial",
                timeout_hit=True,
                err="Worker stopped at soft timeout after "
                + str(proc.get("elapsed_seconds"))
                + "s; partial results kept",
            )
        else:
            # Ноль находок -> честный error (timeout), никогда не success.
            # Batch 20A (P1.1): реальный elapsed вместо планового worker_timeout.
            update_status(
                "error",
                timeout_hit=True,
                err="Worker timed out at soft deadline after "
                + str(proc.get("elapsed_seconds"))
                + "s; no findings collected",
            )
            sys.exit(1)
        sys.exit(0)
except Exception as exc:
    update_status("error", err=str(exc))
    sys.exit(1)

findings = parse_results()
save_findings(findings)

stderr_tail = (proc.get("stderr") or "").strip()[-2000:]

if proc.get("returncode", 0) != 0 and not findings:
    update_status(
        "error",
        err=(
            "gobuster exited with code " + str(proc.get("returncode")) + ": "
            + (stderr_tail or "no output")
        ),
        returncode=proc.get("returncode"),
        stderr_tail=stderr_tail or None,
    )
    sys.exit(1)

update_status("finished", returncode=proc.get("returncode"), stderr_tail=stderr_tail or None)
"""


def _count_entries(wordlist_path: str) -> int:
    try:
        with open(wordlist_path, "rb") as f:
            return sum(1 for _ in f)
    except OSError:
        return 0


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Start an asynchronous gobuster job and return its job_id."""
    (
        mode,
        target,
        wordlist_path,
        wordlist_label,
        threads_str,
        extensions,
        delay_str,
        validated_ips,
        wildcard_str,
        exclude_length,
    ) = args

    threads = int(threads_str)
    delay_ms = int(delay_str)
    wildcard = str(wildcard_str) == "1"
    ext_count = len([e for e in extensions.split(",") if e]) if extensions else 0

    gobuster_bin = shutil.which("gobuster") or GOBUSTER_BIN
    if not os.path.isfile(gobuster_bin) and not shutil.which("gobuster"):
        return {
            "status": "error",
            "error": f"gobuster binary not found: {GOBUSTER_BIN}",
        }

    slot_fd = _acquire_job_slot()
    if slot_fd is None and fcntl is not None:
        return {
            "status": "error",
            "error": (
                f"Too many concurrent gobuster jobs "
                f"(max {INTERNAL_WORKERS}). Poll gobuster_status "
                "for running jobs or wait for them to finish."
            ),
        }

    try:
        job_id = str(uuid.uuid4())
        os.makedirs(JOBS_DIR, exist_ok=True)
        job_file = os.path.join(JOBS_DIR, f"{job_id}.json")
        results_file = os.path.join(JOBS_DIR, f"gobuster_{job_id}.results.txt")

        entries = _count_entries(wordlist_path)
        estimated_requests = entries * (1 + ext_count)

        initial_state = {
            "job_id": job_id,
            "tool": "gobuster",
            "mode": mode,
            "target": target,
            "wordlist": wordlist_path,
            "wordlist_label": wordlist_label,
            "threads": threads,
            "delay_ms": delay_ms,
            "extensions": extensions,
            "wildcard": wildcard,
            "exclude_length": exclude_length,
            "estimated_requests": estimated_requests,
            "results_file": results_file,
            "status": "queued",
            "start_time": time.time(),
            "end_time": None,
            "elapsed_seconds": 0,
            "worker_pid": None,
            "count": 0,
            "findings": [],
            "timeout": False,
            "returncode": None,
            "error": None,
        }
        atomic_write_json(job_file, initial_state)

        cfg = {
            "job_file": job_file,
            "results_file": results_file,
            "gobuster_bin": gobuster_bin,
            "mode": mode,
            "target": target,
            "wordlist": wordlist_path,
            "threads": threads,
            "delay_ms": delay_ms,
            "extensions": extensions,
            "ext_count": ext_count,
            "validated_ips": validated_ips,
            "request_time_base": REQUEST_TIME_BASE_SECONDS,
            "max_findings": MAX_FINDINGS_IN_JOB,
            "wildcard": wildcard,
            "exclude_length": exclude_length,
        }

        # Batch 20A (P1.1): policy.soft_timeout (25s) относится к синхронному
        # спавну (timeout: 30), а бюджет воркера — worker_timeout (300..1800s).
        # Воркер получает soft_timeout=None (или явный worker_soft_timeout,
        # если он появится в policy) — раннер сам отступит grace_seconds от
        # реального worker_timeout (_resolve_soft внутри WORKER_TEMPLATE).
        try:
            _pol = check_tool("gobuster")
            cfg["soft_timeout"] = _pol.get("worker_soft_timeout")
            cfg["grace_seconds"] = _pol.get("grace_seconds")
        except Exception:
            pass

        worker_script = WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
            "__CFG_JSON__", repr(json.dumps(cfg))
        )

        subprocess.Popen(
            [sys.executable or "python3", "-c", worker_script],
            close_fds=True,
            pass_fds=(slot_fd,) if slot_fd is not None else (),
            start_new_session=True,
        )
    except Exception:
        if slot_fd is not None:
            try:
                os.close(slot_fd)
            except OSError:
                pass
        raise

    if slot_fd is not None:
        try:
            os.close(slot_fd)
        except OSError:
            pass

    return {
        "status": "success",
        "job_id": job_id,
        "mode": mode,
        "target": target,
        "wordlist": wordlist_label,
        "threads": threads,
        "delay_ms": delay_ms,
        "wildcard": wildcard,
        "exclude_length": exclude_length,
        "estimated_requests": estimated_requests,
        "message": (
            f"Gobuster {mode} job started for '{target}' "
            f"(wordlist: {wordlist_label}, threads: {threads}, "
            f"delay: {delay_ms}ms, ~{estimated_requests} requests). "
            "Poll with gobuster_status <job_id>."
        ),
    }
