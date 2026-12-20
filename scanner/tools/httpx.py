#!/usr/bin/env python3
"""Safe httpx wrapper for probing HTTP/HTTPS services with DNS-rebinding protection."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from urllib.parse import urlparse, urlunparse

from wrappers.common import run_process_soft_timeout
from wrappers.policy import check_tool
from wrappers.validation import (
    ValidationError,
    check_target,
    validate_port,
)

DEFAULT_TIMEOUT = 60

# Batch 16 (PR-5): бинарник вынесен в константу (override через SCANNER_HTTPX_BIN)
# — интеграционные тесты подменяют его на sys.executable-заглушку.
HTTPX_BIN = os.getenv("SCANNER_HTTPX_BIN") or "/opt/tools/bin/httpx"
MAX_HEADER_LENGTH = 1024
MAX_HEADERS_COUNT = 10

HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")

DISALLOWED_HEADERS = {
    "proxy-authorization",
    "proxy-authenticate",
    "proxy-connection",
}


def validate_header(header: str) -> str:
    if not isinstance(header, str):
        raise ValidationError("Header must be a string")
    if len(header) > MAX_HEADER_LENGTH:
        raise ValidationError("Header exceeds maximum length")
    if "\r" in header or "\n" in header:
        raise ValidationError("Header contains illegal newline characters")
    if ":" not in header:
        raise ValidationError("Header must be in 'Name: Value' format")

    name, _, value = header.partition(":")
    name = name.strip()

    if not name or not HEADER_NAME_RE.match(name):
        raise ValidationError(f"Invalid header name: {name}")
    if name.lower() in DISALLOWED_HEADERS:
        raise ValidationError(f"Header '{name}' is not allowed")

    return f"{name}: {value.strip()}"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _hostname_matches_cert(hostname: str, tls: dict) -> bool:
    """Batch 21.3: точное совпадение или одноуровневый wildcard по SAN/CN.

    При IP-пиннинге httpx сверяет сертификат с IP-литералом и выставляет
    ложный tls.mismatched=True, даже когда SNI совпадает с subject_an/cn.
    """
    hostname = str(hostname or "").strip().lower()
    if not hostname or not isinstance(tls, dict):
        return False

    candidates: list[str] = []
    subject_an = tls.get("subject_an")
    if isinstance(subject_an, list):
        candidates.extend(str(name).strip().lower() for name in subject_an if name)
    subject_cn = tls.get("subject_cn")
    if isinstance(subject_cn, str) and subject_cn.strip():
        candidates.append(subject_cn.strip().lower())

    for candidate in candidates:
        if not candidate:
            continue
        if candidate == hostname:
            return True
        if candidate.startswith("*."):
            parent = candidate[2:]
            # Одноуровневый wildcard: host должен быть ровно на один уровень
            # глубже parent (sub.parent — да, sub.deep.parent — нет).
            if hostname.endswith(f".{parent}") and "." not in hostname[: -(len(parent) + 1)]:
                return True
    return False


def _build_pinned_target(raw_target: str, hostname: str, pinned_ip: str) -> tuple[str, str | None]:
    """Pin hostname to validated public IP and return (probe_target, default_host_header)."""
    if _is_ip_literal(hostname):
        return raw_target, None

    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip

    if raw_target.startswith(("http://", "https://")):
        parsed = urlparse(raw_target)
        host_header = parsed.netloc
        new_netloc = f"{ip_host}:{parsed.port}" if parsed.port else ip_host
        pinned_url = urlunparse((parsed.scheme, new_netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
        return pinned_url, host_header

    return ip_host, hostname


def validate(args: list) -> tuple[str, str, str | None, list[str], str | None]:
    """Validate httpx arguments.

    Returns:
        (display_target, probe_target, ports_arg, headers_list, sni_host)

    SC-07: for an https target pinned to a resolved IP the original hostname is kept
    separately so that execute() can pass it as `-sni`. Dialing the IP without SNI makes
    the TLS handshake fail on SNI-dependent origins (nginx default_server / certificate
    mismatch), and httpx then returns an empty probe list that used to look like a
    successful "no web services" result.
    """
    if not isinstance(args, list) or not args:
        raise ValidationError("Usage: httpx [-H 'Header: Value']... <target-or-url> [ports]")

    headers: list[str] = []
    positional_args: list[str] = []

    idx = 0
    while idx < len(args):
        arg = args[idx]
        if not isinstance(arg, str):
            raise ValidationError("All arguments must be strings")

        if arg in {"-H", "--header"}:
            if idx + 1 >= len(args):
                raise ValidationError(f"{arg} requires an argument")
            headers.append(validate_header(args[idx + 1]))
            idx += 2
        elif arg.startswith("-H") and len(arg) > 2:
            headers.append(validate_header(arg[2:]))
            idx += 1
        elif arg.startswith("-"):
            raise ValidationError(f"Unsupported httpx option: {arg}")
        else:
            positional_args.append(arg)
            idx += 1

    if not positional_args or len(positional_args) > 2:
        raise ValidationError("Usage: httpx [-H 'Header: Value']... <target-or-url> [ports]")

    if len(headers) > MAX_HEADERS_COUNT:
        raise ValidationError(f"Too many headers (max {MAX_HEADERS_COUNT})")

    raw_target = positional_args[0].strip()

    if raw_target.startswith(("http://", "https://")):
        parsed = urlparse(raw_target)
        hostname = parsed.hostname
    else:
        hostname = raw_target

    if not hostname:
        raise ValidationError("Invalid target host")

    ok, public_ips, error = check_target(hostname)
    if not ok:
        raise ValidationError(error)
    if not public_ips:
        raise ValidationError("Target has no validated public IP")

    probe_target, default_host = _build_pinned_target(raw_target, hostname, public_ips[0])
    has_custom_host = any(h.lower().startswith("host:") for h in headers)
    if default_host and not has_custom_host:
        headers.insert(0, f"Host: {default_host}")

    sni_host: str | None = None
    # Batch 20A (P1.3): -sni нужен и для голых доменов без схемы (ранбуки зовут
    # httpx(target="example.com", ports="80,443,8080,8443") и пингуются на IP);
    # исключение — явный http:// (SNI для plain-HTTP не используется).
    if default_host and not raw_target.lower().startswith("http://"):
        # `Host:` keeps vhost routing, `-sni` keeps TLS ServerName/cert chain meaningful.
        sni_host = hostname

    ports_arg = None
    if len(positional_args) == 2:
        raw_ports = [p.strip() for p in str(positional_args[1]).split(",") if p.strip()]
        for p in raw_ports:
            validate_port(p)
        ports_arg = ",".join(raw_ports)

    return raw_target, probe_target, ports_arg, headers, sni_host


def _classify_empty_result(returncode: int, probe_errors: list[str], stderr: str) -> str | None:
    """SC-20: explain why httpx produced no probes, or None when empty is legitimate."""
    if returncode != 0:
        return f"httpx exited with code {returncode}"
    if probe_errors:
        return "; ".join(probe_errors[:3])

    notable = [
        line.strip()
        for line in (stderr or "").splitlines()
        if line.strip() and ("[ERR]" in line or "rror" in line or "ailed" in line)
    ]
    if notable:
        return "; ".join(notable[:3])
    return None


def _soft_budget(timeout: int) -> tuple[float | None, float | None]:
    """Batch 16 (PR-5): (soft_timeout, grace_seconds) из policy.yaml.

    Значения зажимаются под effective timeout внутри run_process_soft_timeout
    (resolve_soft_timeout), поэтому переполнение конфига безопасно.
    """
    try:
        cfg = check_tool("httpx")
        return cfg.get("soft_timeout"), cfg.get("grace_seconds")
    except Exception:
        return None, None


def execute(args: list | tuple, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if isinstance(args, (tuple, list)) and len(args) == 5:
        display_target, probe_target, ports, headers, sni_host = args
    else:
        display_target, probe_target, ports, headers, sni_host = validate(list(args))

    command = [
        HTTPX_BIN,
        "-u",
        probe_target,
        "-silent",
        "-json",
        "-duc",  # SC-20: no version/update check on every probe
        "-nc",  # SC-20: no ANSI colors in captured output
        "-tech-detect",
        "-status-code",
        "-title",
        "-web-server",
        "-probe",
        "-tls-grab",
        "-follow-redirects=false",
    ]

    if sni_host:
        command.extend(["-sni", str(sni_host)])

    for header in headers:
        command.extend(["-H", header])

    if ports:
        command.extend(["-p", ports])

    soft_timeout, grace_seconds = _soft_budget(timeout)
    result = run_process_soft_timeout(
        command,
        timeout=timeout,
        soft_timeout=soft_timeout,
        grace_seconds=grace_seconds,
    )

    # Потоковый NDJSON-парсинг: обрезанная последней строка (SIGTERM/SIGKILL
    # в середине записи) молча отбрасывается, все валидные предыдущие —
    # сохраняются (контракт Batch 16: «пусто ≠ чисто»).
    probes: list[dict] = []
    probe_errors: list[str] = []
    for line in result["stdout"].splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(record, dict) and record.get("error"):
            # Batch 21.3: сохраняем контекст цели/порта — голый текст ошибки
            # не говорит, какой именно порт (:8080/:8443) дал таймаут.
            err_text = str(record["error"])
            if record.get("url"):
                err_text = f"{record['url']}: {err_text}"
            elif record.get("port") is not None:
                err_text = f":{record['port']}: {err_text}"
            probe_errors.append(err_text)
            continue

        # Batch 21.3: IP-пиннинг + SNI — httpx сверяет сертификат с IP и даёт
        # ложный tls.mismatched=True; если SNI реально совпадает с SAN/CN —
        # честно отражаем это вместо ложной тревоги для агента.
        if (
            sni_host
            and isinstance(record, dict)
            and isinstance(record.get("tls"), dict)
            and record["tls"].get("mismatched") is True
            and _hostname_matches_cert(str(sni_host), record["tls"])
        ):
            record["tls"]["mismatched"] = False
            record["tls"]["ip_pinning_sni_verified"] = True

        probes.append(record)

    if result.get("soft_timed_out"):
        soft_meta = {
            "soft_timeout_seconds": soft_timeout,
            "elapsed_seconds": result.get("elapsed_seconds"),
            "terminated_by": result.get("terminated_by"),
            "grace_seconds": grace_seconds,
        }
        if probes:
            # Есть валидные записи -> честный partial (не success, не error).
            return {
                "status": "partial",
                "target": display_target,
                "probes": probes,
                "errors": probe_errors[:10],
                "returncode": result.get("returncode"),
                "stderr": result.get("stderr"),
                "degraded": True,
                "degraded_reasons": ["soft_timeout"],
                "timed_out": True,
                "soft_timeout_meta": soft_meta,
                "error": f"httpx stopped at soft timeout; {len(probes)} probe(s) kept",
            }
        # Ни одной валидной записи -> честный error (timeout), НИКОГДА не
        # маскируем под пустой success/partial.
        return {
            "status": "error",
            "code": "timeout",
            "target": display_target,
            "probes": [],
            "errors": probe_errors[:10],
            "returncode": result.get("returncode"),
            "stderr": result.get("stderr"),
            "timed_out": True,
            "soft_timeout_meta": soft_meta,
            "error": f"httpx probe timed out at soft timeout ({soft_meta['elapsed_seconds']}s elapsed); no valid probes collected",
        }

    if not probes:
        reason = _classify_empty_result(result.get("returncode", 0), probe_errors, result.get("stderr", ""))
        if reason:
            return {
                "status": "error",
                "target": display_target,
                "probes": [],
                "errors": probe_errors[:10],
                "returncode": result.get("returncode"),
                "stderr": result.get("stderr"),
                "error": f"httpx probe failed: {reason}",
            }

    return {
        "status": "success",
        "target": display_target,
        "probes": probes,
        "errors": probe_errors[:10],
        "returncode": result.get("returncode"),
        "stderr": result.get("stderr"),
    }
