#!/usr/bin/env python3

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import socket
import ssl
import tempfile
import time

from datetime import datetime, timezone
from functools import wraps
from pathlib import Path


BASE_DIR = Path(
    os.getenv(
        "SCANNER_DATA_DIR",
        Path(__file__).resolve().parents[1],
    )
)

LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "audit.jsonl"

AUDIT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_HTTP_BYTES = 1024 * 1024  # 1 MB


def now() -> str:
    """Current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def ensure_log_dir() -> None:
    """Create log directory if missing."""
    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )


def _rotate_log_if_needed() -> None:
    """Rotate audit.jsonl -> audit.jsonl.1 when the size cap is hit."""
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > AUDIT_MAX_BYTES:
            backup = LOG_FILE.with_suffix(LOG_FILE.suffix + ".1")
            if backup.exists():
                backup.unlink()
            LOG_FILE.rename(backup)
    except OSError:
        pass


def audit(event: dict) -> None:
    """Append event to audit log."""
    ensure_log_dir()
    _rotate_log_if_needed()

    event["time"] = now()

    with LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as f:
        f.write(
            json.dumps(
                event,
                ensure_ascii=False,
            )
            + "\n"
        )


def atomic_write_json(target_path: str | Path, payload: dict) -> None:
    """Atomically write a JSON dictionary to disk via mkstemp + fsync + os.replace."""
    target = str(target_path)
    parent_dir = os.path.dirname(target) or "."
    try:
        os.makedirs(parent_dir, exist_ok=True)
    except OSError as exc:
        # Понятная ошибка вместо голого OSError от makedirs: вызывающий модуль
        # оборачивает её в свой статус-ответ.
        raise OSError(f"Cannot create directory {parent_dir!r}: {exc}") from exc
    fd, tmp_path = tempfile.mkstemp(prefix=".job_", suffix=".tmp", dir=parent_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            json.dump(payload, tmp_f, indent=2, ensure_ascii=False)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_limited_response(resp, max_bytes: int = DEFAULT_MAX_HTTP_BYTES) -> bytes:
    """Read HTTP response stream up to max_bytes and fail fast on oversized payloads."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Upstream HTTP response exceeded maximum size ({max_bytes} bytes)")
    return raw


def has_global_ipv6() -> bool:
    """EP-01: True если у контейнера есть непетлевой (global) IPv6-адрес.

    Без него любой IPv6-pin даёт мгновенный «Couldn't connect after 0 ms»,
    который в отчётах выглядит как «сервис лежит».
    """
    try:
        with open("/proc/net/if_inet6", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                # fields: address prefix length scope flags interface
                if len(parts) >= 4 and parts[2] == "00":
                    return True
    except OSError:
        return False
    return False


def order_pins(public_ips: list[str]) -> list[str]:
    """EP-01: IPv4 первыми — IPv6-pin при отсутствии IPv6-egress даёт
    мгновенный «Couldn't connect», поэтому он всегда идёт последним."""
    v4 = [ip for ip in public_ips if ipaddress.ip_address(ip).version == 4]
    v6 = [ip for ip in public_ips if ipaddress.ip_address(ip).version == 6]
    return v4 + v6


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HA-03: HTTPS-соединение, у которого TLS-идентичность и TCP-адрес разделены.

    Классический IP-pinning через URL с IP-литералом ломает SNI: http.client
    берёт server_hostname из host (то есть из IP), а при check_hostname=False
    передаёт None вовсе. Узел с обязательным SNI (Caddy, nginx virtual host)
    на handshake без SNI отвечает TLSV1_ALERT_INTERNAL_ERROR, и инструмент
    теряет весь контент.

    Здесь host остаётся настоящим именем хоста: SNI отправляется явно,
    сертификат сверяется с именем (а не с IP), а TCP-connect выполняется строго
    на заранее валидированный pinned IP. SNI сохраняется и на insecure-проходе
    (HA-02), иначе self-signed узел с обязательным SNI остаётся недостижимым.
    """

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        context: ssl.SSLContext | None = None,
        **kwargs,
    ) -> None:
        self._pinned_context = context if context is not None else ssl.create_default_context()
        super().__init__(host, port, context=self._pinned_context, **kwargs)
        # SSRF-guard: connect выполняется только на IP-литерал — повторного DNS
        # резолвинга на этапе соединения не происходит (DNS rebinding закрыт).
        self.pinned_ip = str(ipaddress.ip_address(pinned_ip))

    # typeshed не раскрывает source_address у базового класса; аннотация без
    # присваивания рантайм не меняет — значение ставит HTTPConnection.__init__.
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        # Прокси/CONNECT для pinned-запросов не используется: egress — это
        # туннель vpn-gate, а не HTTP-прокси.
        self.sock = self._pinned_context.wrap_socket(self.sock, server_hostname=self.host)


def success(
    data=None,
    code: str | None = None,
) -> dict:
    """Successful tool result."""
    return {
        "status": "success",
        "data": data,
        "error": None,
        "code": code,
    }


def failure(
    message: str,
    code: str = "tool_error",
) -> dict:
    """Failed tool result."""
    return {
        "status": "error",
        "data": None,
        "error": message,
        "code": code,
    }


def timed(func):
    """Add execution time measurement."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.time()

        result = func(
            *args,
            **kwargs,
        )

        if not isinstance(result, dict):
            result = {
                "status": "success",
                "data": result,
            }

        result["execution_time"] = round(
            time.time() - start,
            3,
        )

        return result

    return wrapper
