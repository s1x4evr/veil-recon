"""Shared validation policy for scanner MCP tools."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from urllib.parse import urlparse


ERR_SCHEME = "Only http:// and https:// URLs are allowed"
ERR_CREDENTIALS = "URL credentials are not allowed"
ERR_NO_HOST = "URL must contain a host"
ERR_EMPTY = "url is empty"
ERR_NONPUBLIC_LITERAL = "Non-public IP addresses are not allowed"
ERR_NONPUBLIC_RESOLVED = "Host resolves to a non-public IP address: {ip}"
ERR_PORT_RANGE = "port must be between 1 and 65535"
ERR_INVALID_HOST = "Invalid host: {host}"
ERR_UNRESOLVABLE = "Unable to resolve host: {host}"
ERR_INVALID_HOSTNAME = "Invalid hostname: {hostname}"
ERR_IP_NOT_ALLOWED = "IP addresses are not allowed here"

MAX_URL_LENGTH = 2048
HOSTNAME_MAX_LENGTH = 253
HOSTNAME_LABEL_MAX_LENGTH = 63

_IANA_SPECIAL_IPV4_DENY: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.1.0/24"),
    ipaddress.IPv4Network("192.12.109.0/24"),
    ipaddress.IPv4Network("192.31.196.0/24"),
    ipaddress.IPv4Network("192.52.193.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
)

_IANA_SPECIAL_IPV6_DENY: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("2001::/32"),  # Teredo
    ipaddress.IPv6Network("100::/64"),  # Discard-only
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation
)

_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9]"
    r"(?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9]"
    r"(?:[A-Za-z0-9-]*[A-Za-z0-9])?)*$"
)

_DNS_RECORD_RE = re.compile(
    r"^(?:_?[A-Za-z0-9](?:[A-Za-z0-9-_]*[A-Za-z0-9])?)"
    r"(?:\.(?:_?[A-Za-z0-9](?:[A-Za-z0-9-_]*[A-Za-z0-9])?))*$"
)


class ValidationError(Exception):
    """Raised when a target fails the security contract."""


def is_public(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    """Return True only for globally routable public unicast addresses."""

    if addr.version == 6:
        network = ipaddress.ip_network(
            f"{addr.compressed}/64",
            strict=False,
        ).network_address
        if str(network).lower().startswith(("::ffff:", "64:ff9b:", "::ffff:0:")):
            return False
        if any(addr in net for net in _IANA_SPECIAL_IPV6_DENY):
            return False

    if not addr.is_global:
        return False

    if addr.is_private:
        return False

    if addr.is_loopback:
        return False

    if addr.is_link_local:
        return False

    if addr.is_multicast:
        return False

    if addr.is_reserved:
        return False

    if addr.is_unspecified:
        return False

    if getattr(addr, "is_site_local", False):
        return False

    if addr.version == 4 and any(addr in net for net in _IANA_SPECIAL_IPV4_DENY):
        return False

    return True


def parse_literal(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return normalized IP address for a literal host, otherwise None."""

    if not isinstance(host, str):
        return None

    try:
        return ipaddress.ip_address(host.strip().strip("[]"))
    except ValueError:
        return None


def validate_ip_literal(
    value: str,
) -> str:
    """Validate an IP literal and return its normalized representation."""

    if not isinstance(value, str):
        raise ValidationError("IP address must be a string")

    value = value.strip()

    if not value:
        raise ValidationError("IP address is empty")

    address = parse_literal(value)

    if address is None:
        raise ValidationError(f"Invalid IP address: {value}")

    if not is_public(address):
        raise ValidationError(ERR_NONPUBLIC_LITERAL)

    return address.compressed


def validate_hostname(
    hostname: str,
) -> str:
    """Validate and normalize a strict DNS hostname for network connections."""

    if not isinstance(hostname, str):
        raise ValidationError("hostname must be a string")

    hostname = hostname.strip()

    if not hostname:
        raise ValidationError("hostname is empty")

    if len(hostname) > HOSTNAME_MAX_LENGTH:
        raise ValidationError("hostname exceeds maximum length")

    hostname = hostname.rstrip(".")

    if not hostname:
        raise ValidationError("hostname is empty")

    if not _HOSTNAME_RE.fullmatch(hostname):
        raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=hostname))

    labels = hostname.split(".")

    for label in labels:
        if not label or len(label) > HOSTNAME_LABEL_MAX_LENGTH:
            raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=hostname))

        if label.startswith("-") or label.endswith("-"):
            raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=hostname))

    return hostname


def validate_dns_hostname(
    hostname: str,
) -> str:
    """Validate a value that must be a hostname, not an IP literal."""

    hostname = validate_hostname(hostname)

    if parse_literal(hostname) is not None:
        raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=hostname))

    return hostname


def validate_dns_name(
    name: str,
) -> str:
    """Validate a DNS name, including service records with leading underscores."""

    if not isinstance(name, str):
        raise ValidationError("DNS name must be a string")

    name = name.strip()

    if not name:
        raise ValidationError("DNS name is empty")

    if len(name) > HOSTNAME_MAX_LENGTH:
        raise ValidationError("DNS name exceeds maximum length")

    name = name.rstrip(".")

    if not name:
        raise ValidationError("DNS name is empty")

    if parse_literal(name) is not None:
        raise ValidationError(ERR_IP_NOT_ALLOWED)

    if not _DNS_RECORD_RE.fullmatch(name):
        raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=name))

    for label in name.split("."):
        if not label or len(label) > HOSTNAME_LABEL_MAX_LENGTH:
            raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=name))

        if label.startswith("-") or label.endswith("-"):
            raise ValidationError(ERR_INVALID_HOSTNAME.format(hostname=name))

    return name


def resolve_all(
    hostname: str,
) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve hostname and return all unique A/AAAA addresses."""

    addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    seen: set[str] = set()

    try:
        infos = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror:
        return []

    for info in infos:
        raw_ip = str(info[4][0])
        normalized_ip = raw_ip.split("%", 1)[0]

        if normalized_ip in seen:
            continue

        seen.add(normalized_ip)

        try:
            addresses.append(ipaddress.ip_address(normalized_ip))
        except ValueError:
            continue

    return addresses


def check_target(
    host: str,
) -> tuple[bool, list[str], str]:
    """Validate host without making a TCP connection."""

    if not isinstance(host, str) or not host.strip():
        return (
            False,
            [],
            ERR_INVALID_HOST.format(host=repr(host)),
        )

    candidate = host.strip()

    literal = parse_literal(candidate)

    if literal is not None:
        if not is_public(literal):
            return (
                False,
                [],
                ERR_NONPUBLIC_LITERAL,
            )

        return (
            True,
            [literal.compressed],
            "",
        )

    try:
        candidate = validate_hostname(candidate)
    except ValidationError as exc:
        return (
            False,
            [],
            str(exc),
        )

    resolved = resolve_all(candidate)

    if not resolved:
        return (
            False,
            [],
            ERR_UNRESOLVABLE.format(host=candidate),
        )

    for address in resolved:
        if not is_public(address):
            return (
                False,
                [],
                ERR_NONPUBLIC_RESOLVED.format(ip=address.compressed),
            )

    # Batch 20A (P1.4): IPv4-приоритет — на dual-stack доменах в IPv4-only
    # VPN-туннеле IPv6-pin даёт мгновенный «Couldn't connect», а ~18
    # инструментов берут public_ips[0].
    ordered = [a.compressed for a in resolved if a.version == 4] + [a.compressed for a in resolved if a.version == 6]

    return (
        True,
        ordered,
        "",
    )


def parse_and_validate_url(
    value: str,
) -> tuple[str, str, int, list[str]]:
    """Validate HTTP(S) URL and return (normalized_url, hostname, port, validated_public_ips)."""

    if not isinstance(value, str) or not value.strip():
        raise ValidationError(ERR_EMPTY)

    raw = value.strip()

    if len(raw) > MAX_URL_LENGTH:
        raise ValidationError("url exceeds maximum length")

    parsed = urlparse(raw)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValidationError(ERR_SCHEME)

    if not parsed.netloc:
        raise ValidationError(ERR_NO_HOST)

    if parsed.username is not None or parsed.password is not None:
        raise ValidationError(ERR_CREDENTIALS)

    try:
        hostname = parsed.hostname
    except ValueError:
        raise ValidationError(ERR_NO_HOST) from None

    if not hostname:
        raise ValidationError(ERR_NO_HOST)

    try:
        explicit_port = parsed.port
    except ValueError:
        raise ValidationError(ERR_PORT_RANGE) from None

    if explicit_port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    else:
        port = validate_port(explicit_port)

    ok, public_ips, error = check_target(hostname)

    if not ok:
        raise ValidationError(error)

    if not public_ips:
        raise ValidationError(ERR_UNRESOLVABLE.format(host=hostname))

    return (
        raw,
        hostname,
        port,
        public_ips,
    )


def validate_url(
    value: str,
) -> str:
    """Validate HTTP(S) URL and verify target resolves strictly to public IPs."""

    url, _, _, _ = parse_and_validate_url(value)
    return url


def validate_port(
    port,
) -> int:
    """Validate TCP port number."""

    try:
        parsed = int(str(port))
    except (TypeError, ValueError):
        raise ValidationError(ERR_PORT_RANGE) from None

    if parsed < 1 or parsed > 65535:
        raise ValidationError(ERR_PORT_RANGE)

    return parsed


def validate_path_within(
    path: str,
    allowed_roots: list[str] | tuple[str, ...],
    *,
    allow_symlinks: bool = False,
) -> str:
    """Resolve path and enforce strict containment inside one of allowed_roots."""
    if not isinstance(path, str) or not path.strip():
        raise ValidationError("Path must be a non-empty string")

    raw_path = path.strip()

    if not allow_symlinks and os.path.islink(raw_path):
        raise ValidationError("Symbolic links are not allowed")

    resolved = os.path.realpath(os.path.abspath(raw_path))

    for root in allowed_roots:
        resolved_root = os.path.realpath(os.path.abspath(root))
        try:
            if os.path.commonpath([resolved, resolved_root]) == resolved_root:
                return resolved
        except ValueError:
            continue

    raise ValidationError(f"Path escapes allowed directories: {allowed_roots}")
