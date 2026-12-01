#!/usr/bin/env python3
"""Internal domain email exposure extractor with TLS chain verification."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import urllib.parse
import urllib.request

from wrappers.validation import ValidationError, check_target

DEFAULT_TIMEOUT = 15
MAX_BODY_SIZE = 2 * 1024 * 1024  # 2 MB
EMAIL_REGEX = re.compile(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+')


class _IPv4OnlyHTTPHandler(urllib.request.HTTPHandler):
    """Instance-scoped handler that resolves targets to IPv4 only."""

    def http_open(self, req):
        return self.do_open(
            _IPv4OnlyHTTPConnection,
            req,
        )


class _IPv4OnlyHTTPConnection(http.client.HTTPConnection):

    def connect(self):
        self.sock = self._create_connection(
            (self.host, self.port),
            self.timeout,
            getattr(self, "source_address", None),
        )

    def _create_connection(self, address, timeout, source_address):
        host, port = address
        infos = socket.getaddrinfo(
            host,
            port,
            socket.AF_INET,
            socket.SOCK_STREAM,
        )
        if not infos:
            raise OSError(f"No IPv4 addresses for {host}")
        last_error = None
        for info in infos:
            sockaddr = info[4]
            try:
                return socket.create_connection(
                    (str(sockaddr[0]), int(sockaddr[1])),
                    timeout,
                    source_address,
                )
            except OSError as exc:
                last_error = exc
        raise last_error or OSError(f"Cannot connect to {host}")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block redirects: the target is validated once, a 3xx hop could
    point at internal services (SSRF)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: email_harvest <domain_or_url>")

    raw_target = str(args[0]).strip()
    if not raw_target.startswith(("http://", "https://")):
        raw_target = "https://" + raw_target

    parsed = urllib.parse.urlparse(raw_target)
    domain = parsed.hostname or ""

    ok, resolved_ips, error = check_target(domain)
    if not ok:
        raise ValidationError(f"Target validation failed: {error}")

    ipv4 = next(
        (
            ip
            for ip in resolved_ips
            if ipaddress.ip_address(ip).version == 4
        ),
        None,
    )
    if ipv4 is None:
        raise ValidationError("Host has no validated IPv4 addresses")

    try:
        explicit_port = parsed.port
    except ValueError:
        raise ValidationError("Invalid port in target URL") from None

    port = explicit_port or (443 if parsed.scheme == "https" else 80)
    pinned_url = urllib.parse.urlunparse(
        (parsed.scheme, f"{ipv4}:{port}", parsed.path or "/", "", "", "")
    )

    return [pinned_url, domain, f"{domain}:{port}"]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    pinned_url, domain, host_header = args
    headers = {
        "User-Agent": "Mozilla/5.0 (Defensive Audit Scanner v1.0)",
        "Host": host_header,
    }

    found_emails: set[str] = set()
    truncated = False

    ssl_context = ssl.create_default_context()
    ssl_context.check_hostname = False

    https_handler = urllib.request.HTTPSHandler(context=ssl_context)
    opener = urllib.request.build_opener(
        _IPv4OnlyHTTPHandler,
        https_handler,
        _NoRedirectHandler,
    )

    try:
        req = urllib.request.Request(pinned_url, headers=headers)
        req_origin = pinned_url
        with opener.open(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            if "text/html" in content_type or "text/plain" in content_type:
                raw_bytes = resp.read(MAX_BODY_SIZE + 1)
                if len(raw_bytes) > MAX_BODY_SIZE:
                    truncated = True
                    raw_bytes = raw_bytes[:MAX_BODY_SIZE]
                html = raw_bytes.decode("utf-8", errors="ignore")
                matches = EMAIL_REGEX.findall(html)
                for email in matches:
                    email_clean = email.lower().rstrip(".")
                    if not email_clean.endswith((".png", ".jpg", ".gif", ".webp", ".svg")):
                        found_emails.add(email_clean)

        data_dir = os.getenv("SCANNER_DATA_DIR", "/opt/data/scanner")
        out_dir = os.path.join(data_dir, "emails")
        os.makedirs(out_dir, mode=0o750, exist_ok=True)
        out_file = os.path.join(out_dir, f"{domain}.json")

        result_data = {
            "target_domain": domain,
            "url": req_origin,
            "emails_found": sorted(list(found_emails)),
            "count": len(found_emails),
            "truncated": truncated,
        }

        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(result_data, f, indent=2)

        try:
            os.chmod(out_file, 0o640)
        except OSError:
            pass

        return {
            "status": "success",
            "count": len(found_emails),
            "emails": sorted(list(found_emails)),
            "truncated": truncated,
            "saved_to": out_file,
        }

    except Exception as exc:
        return {"status": "error", "error": f"{type(exc).__name__}: {exc}"}