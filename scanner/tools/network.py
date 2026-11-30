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


def validate(args) -> list:
    """Validate network tool arguments.

    Validation is deliberately complete here because the scanner
    executor calls validate() before execute().
    """

    if not isinstance(args, list):
        raise ValidationError(
            "network arguments must be a list"
        )

    if len(args) == 1 and args[0] == "ip":
        return ["ip"]

    if len(args) != 3 or args[0] != "check":
        raise ValidationError(
            "Usage: network check <host> <port>"
        )

    host = args[1]
    port_str = args[2]

    if (
        not isinstance(host, str)
        or not host
        or any(char in host for char in _DANGER_CHARS)
    ):
        raise ValidationError(
            ERR_INVALID_HOST.format(host=host)
        )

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
    port = int(args[2])

    try:
        with socket.create_connection(
            (host_ip, port),
            timeout=min(3.0, float(timeout)),
        ):
            result = {
                "host": host_ip,
                "port": port,
                "reachable": True,
                "status": "success",
            }

            return {
                "returncode": 0,
                "stdout": json.dumps(result),
                "stderr": "",
            }

    except Exception as exc:  # noqa: BLE001
        result = {
            "host": host_ip,
            "port": port,
            "reachable": False,
            "status": "error",
            "error": str(exc),
        }

        return {
            "returncode": 1,
            "stdout": json.dumps(result),
            "stderr": str(exc),
        }
