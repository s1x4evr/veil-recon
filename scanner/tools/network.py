#!/usr/bin/env python3

"""Safe network reachability wrapper.

Supported operations:

    network ip
    network check <host> <port>

Security properties:

- host is validated before any network connection;
- only globally routable public unicast IPs are accepted;
- all DNS results are validated;
- the validated IP is passed directly to connect();
- ports are restricted to 1..65535;
- shell/control characters are rejected;
- no arbitrary socket options are exposed.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.request

from wrappers.validation import (
    ERR_INVALID_HOST,
    ERR_PORT_RANGE,
    ValidationError,
    check_target,
    validate_port,
)


_DANGER_CHARS = set(";&|`$\n\r\t <>\\/")

_USAGE = "network ip | network check <host> <port>"

# r3-fix: строгий allowlist действий. Раньше любое неизвестное действие
# (например "ping") молча падало в ветку egress-IP вместо честной ошибки.
VALID_ACTIONS = frozenset({"ip", "check"})

# v1.2.5 (P1): явный бюджет TCP-коннекта на один порт. Раньше probe наследовал
# policy-таймаут инструмента (30s), из-за чего filtered-порты висели минуту,
# а аудит трактовал «молчание» как успех. Дефолт 4s покрывает RTT через
# VPN-шлюз и не даёт зависать пайплайну.
DEFAULT_CONNECT_TIMEOUT = 4.0

# v1.2.5 (P1, живой аудит VPS): на профилях с Cloudflare WARP прокси
# отвечает синтетическим SYN-ACK (~57 мс) даже на закрытый/filtered порт —
# одного create_connection() недостаточно. После коннекта читаем 1 байт:
# баннер ⇒ реальный open; EOF/RST ⇒ прокси-отказ;
# молчание ⇒ decoy-probe для детекции прозрачного SYN-прокси.
#
# v1.2.6 (D-1, живой аудит VPS): 0.6s слишком короткий бюджет для
# трансатлантического SSH через WARP — scanme.nmap.org:22 не успевал
# прислать баннер после локального SYN-ACK и проваливался в decoy
# (not_testable). Читаем целевой порт 2.0s (уСПЕВАЮТ баннерные SSH/SMTP/FTP
# через WARP), decoy-порт остаётся быстрым 0.6s, чтобы decoy-проверка не
# замедляла работу.
POST_CONNECT_READ_TIMEOUT = 2.0
DECOY_READ_TIMEOUT = 0.6


def _read_after_connect(sock, read_timeout: float = POST_CONNECT_READ_TIMEOUT) -> str:
    """v1.2.5: post-connect верификация — ``recv(1)`` с коротким таймаутом.

    Возвращает ``"banner"`` (реальный сервис отдал байты), ``"eof"``
    (соединение закрыто сразу после handshake — прокси-отказ) или
    ``"timeout"`` (тихий open-порт либо WARP/SYN-прокси на filtered-хосте).

    v1.2.6 (D-1): бюджет чтения задаётся аргументом — целевой порт получает
    ``POST_CONNECT_READ_TIMEOUT``, decoy — короткий ``DECOY_READ_TIMEOUT``.
    """
    try:
        sock.settimeout(read_timeout)
        chunk = sock.recv(1)
    except TimeoutError:
        return "timeout"
    except (ConnectionResetError, BrokenPipeError):
        return "eof"
    if isinstance(chunk, (bytes, bytearray)) and len(chunk) > 0:
        return "banner"
    return "eof"


def _decoy_probe(host_ip: str, port: int, connect_timeout: float) -> str:
    """v1.2.5: один decoy-probe на заведомо неcервисный порт того же хоста.

    Если transparent TCP/SYN-прокси (Cloudflare WARP) принимает handshake на
    ЛЮБОМ порту и молчит на ``recv(1)`` — decoy ведёт себя как целевой порт,
    значит raw-TCP-connect не способен проверить состояние порта на этом
    egress. Возвращает ``"syn_proxy"`` или ``"clean"`` (decoy отказал,
    закрылся или отдал баннер — прокси не маскирует хост).
    """
    decoy_port = 65533 if port != 65533 else 1
    try:
        sock = socket.create_connection((host_ip, decoy_port), timeout=min(connect_timeout, 2.0))
    except OSError:
        return "clean"
    with sock:
        # D-1 (v1.2.6): decoy остаётся быстрым — короткий бюджет чтения.
        verdict = _read_after_connect(sock, read_timeout=DECOY_READ_TIMEOUT)
    if verdict == "timeout":
        return "syn_proxy"
    return "clean"


def validate(args) -> list:
    """Validate network tool arguments.

    Validation is deliberately complete here because the scanner
    executor calls validate() before execute().
    """

    if not isinstance(args, list) or not args:
        raise ValidationError(f"Usage: {_USAGE}")

    action = str(args[0]).strip().lower()
    if action not in VALID_ACTIONS:
        raise ValidationError(
            f"Unsupported action '{args[0]}' for 'network'. Allowed actions: {sorted(VALID_ACTIONS)}. Usage: {_USAGE}"
        )

    if action == "ip":
        if len(args) != 1:
            raise ValidationError("Action 'ip' takes no additional arguments. Usage: network ip")
        return ["ip"]

    if len(args) != 3:
        raise ValidationError("Usage: network check <host> <port>")

    host = args[1]
    port_str = args[2]

    if not isinstance(host, str) or not host or any(char in host for char in _DANGER_CHARS):
        raise ValidationError(ERR_INVALID_HOST.format(host=host))

    ok, public_ips, error = check_target(host)

    if not ok:
        raise ValidationError(error)

    try:
        port = validate_port(port_str)
    except ValidationError:
        raise ValidationError(ERR_PORT_RANGE) from None

    # Store the validated IP in the returned argument list.
    #
    # This is important: execute() must not perform another DNS lookup.
    return [
        "check",
        public_ips[0],
        str(port),
    ]


def _discover_public_ip() -> str:
    """Best-effort discovery of the scanner's public egress IP.

    The container routes through the VPN gateway, so the egress IP is
    the VPN exit address. Queries a public echo service over HTTPS;
    failures are reported as errors instead of a fake loopback value.
    """
    last_error = None
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "ScannerNetworkCheck/1.0"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                candidate = resp.read().decode("utf-8", errors="replace").strip()
            addr = ipaddress.ip_address(candidate)
            if addr.version == 4 and not addr.is_private:
                return addr.compressed
            last_error = ValueError(f"unexpected echo value: {candidate!r}")
        except Exception as exc:  # noqa: BLE001
            last_error = exc
    raise RuntimeError(f"Public IP discovery failed: {last_error}")


def _probe_port(host_ip: str, port: int, connect_timeout: float) -> dict:
    """v1.2.5 (P1): TCP-connect probe с post-connect верификацией состояния.

    Возвращает структурированный per-port результат; пустой dict недопустим:
    любой путь (успех/отказ/таймаут/OSError) даёт ``reachable`` + ``state``.

    States:
        * ``open``         — handshake + ``recv(1)`` подтверждение (баннер ⇒
          ``verified_by="banner"``; тихий порт при чистом decoy ⇒
          ``verified_by="tcp_connect_decoy_clean"``); добавляется ``latency_ms``;
        * ``refused``      — ``ConnectionRefusedError`` на коннекте ИЛИ
          EOF/RST сразу после handshake (прокси-отказ, WARP RST);
        * ``timeout``      — ``TimeoutError``/``socket.timeout`` (filtered/drop);
        * ``unreachable``  — прочий ``OSError`` (no route, network down, ...);
        * ``not_testable`` — детектирован прозрачный TCP/SYN-прокси (WARP):
          handshake принимается на любом порту; ``syn_proxy_detected`` +
          ``decoy_port`` + ``egress_hint``.
    """
    start = time.monotonic()
    try:
        sock = socket.create_connection((host_ip, port), timeout=connect_timeout)
    except ConnectionRefusedError as exc:
        state = "refused"
        err = str(exc) or "connection refused"
    except TimeoutError as exc:
        # В Python >= 3.10 socket.timeout — алиас TimeoutError; одного
        # except достаточно для обоих.
        state = "timeout"
        err = str(exc) or "connection timed out"
    except OSError as exc:
        state = "unreachable"
        err = str(exc) or "host unreachable"
    else:
        latency_ms = int((time.monotonic() - start) * 1000)
        with sock:
            verdict = _read_after_connect(sock)

        if verdict == "banner":
            return {
                "host": host_ip,
                "port": port,
                "reachable": True,
                "state": "open",
                "status": "success",
                "verified_by": "banner",
                "latency_ms": latency_ms,
            }
        if verdict == "eof":
            # Прокси закрыл соединение сразу после апстрим-RST — реального
            # сервиса за портом нет (WARP synthetic SYN-ACK на закрытом порту).
            return {
                "host": host_ip,
                "port": port,
                "reachable": False,
                "state": "refused",
                "status": "error",
                "error": "connection closed immediately after handshake (proxy RST/EOF)",
            }

        # verdict == "timeout": сокет открыт, баннера нет — тихий open-порт
        # либо WARP/SYN-прокси на filtered-хосте. Один decoy-probe различает их.
        decoy_verdict = _decoy_probe(host_ip, port, connect_timeout)
        if decoy_verdict == "syn_proxy":
            decoy_port = 65533 if port != 65533 else 1
            return {
                "host": host_ip,
                "port": port,
                "reachable": False,
                "state": "not_testable",
                "status": "not_testable",
                "syn_proxy_detected": True,
                "degraded": True,
                "decoy_port": decoy_port,
                "egress_hint": (
                    "Transparent TCP/SYN proxy (e.g. Cloudflare WARP) accepted handshake on decoy port; "
                    "raw TCP connect cannot verify port state on this egress. Switch to a no_WARP profile "
                    "or verify with L7 tools (httpx/curl/nmap services)."
                ),
            }
        return {
            "host": host_ip,
            "port": port,
            "reachable": True,
            "state": "open",
            "status": "success",
            "verified_by": "tcp_connect_decoy_clean",
            "latency_ms": latency_ms,
        }

    return {
        "host": host_ip,
        "port": port,
        "reachable": False,
        "state": state,
        "status": "error",
        "error": err,
    }


def execute(
    args,
    timeout=30,
):
    """Execute a validated network operation."""

    if args[0] == "ip":
        try:
            public_ip = _discover_public_ip()
        except RuntimeError as exc:
            return {
                "returncode": 1,
                "stdout": json.dumps({"error": str(exc)}),
                "stderr": str(exc),
            }

        return {
            "returncode": 0,
            "stdout": json.dumps(
                {
                    "ip": public_ip,
                    "source": "egress-echo",
                }
            ),
            "stderr": "",
        }

    host_ip = args[1]

    try:
        port = int(args[2])
    except (TypeError, ValueError):
        result = {
            "host": host_ip,
            "port": args[2],
            "reachable": False,
            "state": "unreachable",
            "status": "error",
            "error": f"invalid port: {args[2]!r}",
        }
        return {
            "returncode": 1,
            "stdout": json.dumps(result),
            "stderr": result["error"],
        }

    try:
        connect_timeout = min(float(timeout), DEFAULT_CONNECT_TIMEOUT)
    except (TypeError, ValueError):
        connect_timeout = DEFAULT_CONNECT_TIMEOUT
    if connect_timeout <= 0:
        connect_timeout = DEFAULT_CONNECT_TIMEOUT

    try:
        result = _probe_port(host_ip, port, connect_timeout)
    except Exception as exc:  # noqa: BLE001 — страховка: пустой {} недопустим
        result = {
            "host": host_ip,
            "port": port,
            "reachable": False,
            "state": "unreachable",
            "status": "error",
            "error": str(exc) or exc.__class__.__name__,
        }

    return {
        "returncode": 0 if result.get("reachable") else 1,
        "stdout": json.dumps(result),
        "stderr": "" if result.get("reachable") else str(result.get("error") or ""),
    }
