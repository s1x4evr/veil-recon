#!/usr/bin/env python3
"""Safe service and banner discovery without noisy vulnerability scripts."""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from wrappers.validation import ValidationError, check_target, validate_port

DEFAULT_TIMEOUT = 60
PORT_REGEX = re.compile(r"^[0-9,]+$")


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 2:
        raise ValidationError("Usage: service_fingerprint <target_host_or_ip> <ports_comma_separated>")

    raw_target = str(args[0]).strip()
    ok, public_ips, error = check_target(raw_target)
    if not ok:
        raise ValidationError(f"Target validation error: {error}")
    if not public_ips:
        raise ValidationError("Target has no validated public IP")

    ports = str(args[1]).strip()
    if not PORT_REGEX.match(ports):
        raise ValidationError("Ports must be comma-separated numbers (e.g. '80,443,8080')")
    for p in ports.split(","):
        if p:
            validate_port(p)

    return [raw_target, public_ips[0], ports]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    if len(args) == 3:
        display_target, pinned_ip, ports = args
    else:
        display_target, pinned_ip, ports = validate(list(args))

    host_timeout = max(15, int(timeout) - 5)

    cmd = [
        "nmap",
        # NM: явные флаги режима — nmap не должен попадать в интерактивный стоп
        # и обязан пробовать raw-сокет под ambient CAP_NET_RAW (uid 1001).
        "--privileged",
        "--noninteractive",
        "-sT",
        "-sV",
        "-Pn",
        "--version-intensity",
        "3",
        "--host-timeout",
        f"{host_timeout}s",
        "-p",
        ports,
        "-oX",
        "-",
        pinned_ip,
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

        if proc.returncode != 0 and not proc.stdout:
            return {"status": "error", "error": f"Nmap error: {proc.stderr.strip()}"}

        services = []
        try:
            root = ET.fromstring(proc.stdout)
            for port_elem in root.findall(".//port"):
                port_id = port_elem.get("portid")
                if port_id is None or not port_id.isdigit():
                    continue
                state = port_elem.find("state")
                state_val = state.get("state") if state is not None else "unknown"

                if state_val != "open":
                    continue

                service_elem = port_elem.find("service")
                svc_data = {
                    "port": int(port_id),
                    "service": service_elem.get("name", "unknown") if service_elem is not None else "unknown",
                    "product": service_elem.get("product", "") if service_elem is not None else "",
                    "version": service_elem.get("version", "") if service_elem is not None else "",
                    "extrainfo": service_elem.get("extrainfo", "") if service_elem is not None else "",
                    "ostype": service_elem.get("ostype", "") if service_elem is not None else "",
                    # Batch 21.4: tunnel="ssl" и <cpe> есть в nmap XML, но раньше
                    # терялись — агент не видел ни SSL-обёртки порта, ни CPE.
                    "tunnel": service_elem.get("tunnel", "") if service_elem is not None else "",
                    "cpes": (
                        [c.text.strip() for c in service_elem.findall("cpe") if c.text and c.text.strip()]
                        if service_elem is not None
                        else []
                    ),
                }
                services.append(svc_data)

        except ET.ParseError as err:
            return {"status": "error", "error": f"XML parse failed: {err}"}

        result = {
            "status": "success",
            "target": display_target,
            "pinned_ip": pinned_ip,
            "discovered_services": services,
            "count": len(services),
        }
        if not services:
            result["egress_hint"] = (
                "No open services captured; non-HTTP ports (SMTP/25, SMB/445, custom TCP) "
                "require a no_WARP gateway profile (resolve via gateway_profiles)."
            )
        return result

    except subprocess.TimeoutExpired:
        return {"status": "error", "error": f"Fingerprinting timed out after {timeout}s"}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}
