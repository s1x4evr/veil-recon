#!/usr/bin/env python3
"""Compute Shodan-compatible MurmurHash3 and MD5 for a remote target's favicon."""

from __future__ import annotations

import codecs
import hashlib
import http.client
import io
import ipaddress
import re
import socket
import ssl
import urllib.error
import urllib.parse

# mmh3 ставится только в контейнерный venv (requirements.txt) — на хосте его нет.
import mmh3  # type: ignore[import-not-found]

from wrappers.common import PinnedHTTPSConnection
from wrappers.validation import (
    ValidationError,
    check_target,
    validate_port,
)

DEFAULT_TIMEOUT = 15
MAX_FAVICON_SIZE = 1024 * 1024  # 1 MB
MAX_REDIRECTS = 3
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
)


def _validate_single_url(raw_target: str) -> tuple[str, str, str]:
    """Validate URL/host against SSRF and return (normalized_url, pinned_url, host_header).

    FH-01: схема сохраняется как есть — явный `http://` НЕ поднимается до
    `https://` (иначе фавикон хоста, живущего только на 80/tcp, становится
    недостижимым, а отчёт теряет реальный результат). Без схемы по умолчанию
    берётся https.
    """
    target = raw_target.strip()
    # FH-01: схема сохраняется как есть — явный `http://` НЕ поднимается до
    # `https://` (иначе фавикон хоста, живущего только на 80/tcp, становится
    # недостижимым, а отчёт теряет реальный результат). Без схемы по умолчанию
    # берётся https; регистр схемы нормализуется, чтобы HTTP://host не
    # превращалось в «https://HTTP://host».
    scheme_match = re.match(r"^(https?)://(.*)$", target, re.IGNORECASE | re.DOTALL)
    if scheme_match:
        target = f"{scheme_match.group(1).lower()}://{scheme_match.group(2)}"
    else:
        target = f"https://{target}"

    parsed = urllib.parse.urlparse(target)
    hostname = parsed.hostname
    if not hostname:
        raise ValidationError(f"Invalid target URL or host: {raw_target}")

    ok, resolved_ips, error = check_target(hostname)
    if not ok:
        raise ValidationError(f"Target validation failed ({hostname}): {error}")
    if not resolved_ips:
        raise ValidationError(f"Host '{hostname}' has no validated public IP")

    port = parsed.port
    if port:
        validate_port(port)

    path = parsed.path
    if not path or path == "/":
        path = "/favicon.ico"

    normalized = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))
    pinned_ip = resolved_ips[0]
    ip_obj = ipaddress.ip_address(pinned_ip)
    ip_host = f"[{pinned_ip}]" if ip_obj.version == 6 else pinned_ip
    pinned_netloc = f"{ip_host}:{port}" if port else ip_host
    pinned_url = urllib.parse.urlunparse((parsed.scheme, pinned_netloc, path, "", "", ""))
    return normalized, pinned_url, parsed.netloc


def validate(args: list) -> list:
    """Validate initial arguments. Usage: favicon_hash <url-or-host> [--insecure]"""
    if not isinstance(args, list) or len(args) not in {1, 2}:
        raise ValidationError("Usage: favicon_hash <url-or-host> [--insecure]")

    insecure = False
    if len(args) == 2:
        if str(args[1]).strip() != "--insecure":
            raise ValidationError("Unsupported flag (only --insecure is allowed)")
        insecure = True

    normalized_url, pinned_url, host_header = _validate_single_url(str(args[0]))
    return [normalized_url, pinned_url, host_header, insecure]


def _fetch_url(
    url: str,
    pinned_url: str,
    host_header: str,
    timeout: int,
    insecure: bool = False,
) -> tuple[bytes, str, str | None]:
    """Fetch pinned URL without auto-redirects.

    FH-03: TLS-идентичность (SNI + сверка сертификата с hostname) держится на
    настоящем имени хоста, а TCP-connect идёт на валидированный pinned IP.
    Прежний пиннинг через URL с IP-литералом не отправлял SNI вовсе
    (server_hostname=None при check_hostname=False), и узел с обязательным SNI
    (Caddy/nginx vhost) обрывал handshake ещё до FH-02 fallback.
    """
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if not hostname:
        raise ValidationError(f"Invalid target URL: {url}")

    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    target_ip = urllib.parse.urlsplit(pinned_url).hostname
    if not target_ip:
        raise ValidationError(f"Pinned target has no IP literal: {pinned_url}")

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
        # Host и SNI несут настоящее имя — иначе виртуальный хост не может
        # выбрать сертификат, хотя соединение идёт на pinned IP.
        "Host": host_header,
        "Connection": "close",
    }

    if scheme == "https":
        ctx = ssl.create_default_context()
        # FH-02: insecure-проход отключает только проверку цепочки; проверка
        # имени и SNI остаются включёнными на обоих проходах.
        if insecure:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn = PinnedHTTPSConnection(hostname, port, pinned_ip=target_ip, timeout=timeout, context=ctx)
    else:
        literal = f"[{target_ip}]" if ipaddress.ip_address(target_ip).version == 6 else target_ip
        conn = http.client.HTTPConnection(literal, port, timeout=timeout)

    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        status = resp.status
        reason = resp.reason or ""
        location = resp.getheader("Location")
        content_type = resp.getheader("Content-Type", "")
        headers_map = resp.headers
        data = resp.read(MAX_FAVICON_SIZE + 1)
    finally:
        conn.close()

    # Схема меняется только здесь — по реальному 3xx от сервера (FH-01).
    if 300 <= status < 400:
        if location:
            return b"", "", urllib.parse.urljoin(url, location)
        raise urllib.error.HTTPError(url, status, reason, headers_map, io.BytesIO(data))

    if status >= 400:
        raise urllib.error.HTTPError(url, status, reason, headers_map, io.BytesIO(data))

    return data, content_type, None


def _tls_verification_error(exc: Exception) -> str | None:
    """FH-02: вернуть причину, если ошибка вызвана проверкой сертификата (не сетью)."""
    candidates = [exc]
    reason = getattr(exc, "reason", None)
    if reason is not None:
        candidates.append(reason)
    for candidate in candidates:
        if isinstance(candidate, ssl.SSLCertVerificationError):
            message = (
                getattr(candidate, "verify_message", None)
                or getattr(candidate, "reason", None)
                or candidate.strerror
                or str(candidate)
            )
            return str(message)
        if isinstance(candidate, ssl.SSLError):
            # Просроченный/недоверенный сертификат приходит как verify error.
            text = str(candidate).lower()
            if "certificate" in text or "cert_" in text:
                return str(candidate)
    return None


def _classify_network_error(exc: Exception) -> str:
    """D-3 (v1.2.6): код структурированной сетевой ошибки.

    Возвращает ``"timeout"`` / ``"tls_error"`` / ``"network_error"``. TLS-
    oшибки отделяются от сети по типу (ssl.SSLCertVerificationError/SSLError
    без(timeout-семантики) и по тексту (CERTIFICATE_VERIFY_FAILED и т.п.).
    """
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    reason = getattr(exc, "reason", None)
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout"
    if isinstance(exc, (ssl.SSLError, ssl.SSLCertVerificationError)):
        return "tls_error"
    if isinstance(reason, (ssl.SSLError, ssl.SSLCertVerificationError)):
        return "tls_error"
    text = str(exc).lower()
    if "timed out" in text or "timeout" in text:
        return "timeout"
    if "certificate" in text or "ssl" in text or "handshake" in text:
        return "tls_error"
    if isinstance(reason, OSError) or isinstance(exc, (ConnectionError, OSError)):
        return "network_error"
    return "network_error"


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    """Download favicon following safe redirects and compute cryptographic hashes.

    D-3 (v1.2.6): предсказуемый структурированный контракт — необработанное
    исключение наружу не уходит НИКОГДА (иначе MCP-обёртка скатывается в
    неструктурированный ``status: "raw"``):

    * иконка не найдена (HTTP 404/410) → ``status: "not_found"`, ``found: False``;
    * таймаут/TLS/сеть → ``status: "error"`, ``found: False``, ``code`` ∈
      ``timeout | tls_error | network_error``.
    """
    if len(args) == 4:
        current_url, current_pinned, current_host, insecure = args
    else:
        current_url, current_pinned, current_host, insecure = validate(list(args))

    history = [current_url]
    tls_verified = not bool(insecure)
    tls_error: str | None = None

    try:
        for _ in range(MAX_REDIRECTS + 1):
            try:
                data, content_type, redirect_target = _fetch_url(
                    current_url,
                    current_pinned,
                    current_host,
                    timeout=timeout,
                    insecure=bool(insecure),
                )
            except (ssl.SSLError, urllib.error.URLError) as tls_exc:
                reason = _tls_verification_error(tls_exc) if not insecure else None
                if reason is None:
                    raise
                # FH-02: self-signed / просроченный сертификат — не причина
                # терять находку. Повторяем ТОТ ЖЕ pinned URL с отключённой
                # проверкой цепочки; SSRF-валидация и IP-pinning не меняются.
                insecure = True
                tls_verified = False
                tls_error = reason
                continue

            if redirect_target:
                current_url, current_pinned, current_host = _validate_single_url(redirect_target)
                history.append(current_url)
                continue

            if len(data) > MAX_FAVICON_SIZE:
                return {
                    "status": "error",
                    "found": False,
                    "code": "network_error",
                    "target_url": current_url,
                    "error": "Favicon exceeds maximum allowed size (1 MB)",
                    "tls_verified": tls_verified,
                }

            if not data:
                return {
                    "status": "error",
                    "found": False,
                    "code": "network_error",
                    "target_url": current_url,
                    "error": "Empty response received (0 bytes)",
                    "tls_verified": tls_verified,
                }

            b64_encoded = codecs.encode(data, "base64")
            shodan_mmh3 = mmh3.hash(b64_encoded)
            # MD5 здесь — некриптографический fingerprint фавиконки (дедупликация),
            # usedforsecurity=False объявляет это явно и совместимо с FIPS-сборками.
            md5_hash = hashlib.new("md5", data, usedforsecurity=False).hexdigest()
            sha256_hash = hashlib.sha256(data).hexdigest()

            return {
                "status": "success",
                "found": True,
                "target_url": current_url,
                "initial_target": history[0],
                "redirect_chain": history if len(history) > 1 else None,
                "hostname": urllib.parse.urlparse(current_url).hostname,
                "content_type": content_type,
                "size_bytes": len(data),
                "tls_verified": tls_verified,
                "tls_error": tls_error,
                "shodan_hash": shodan_mmh3,
                "md5": md5_hash,
                "sha256": sha256_hash,
                "queries": {
                    "shodan": f"http.favicon.hash:{shodan_mmh3}",
                    "censys": f'services.http.response.favicons.md5_hash: "{md5_hash}"',
                    "fofa": f'icon_hash="{shodan_mmh3}"',
                },
            }

        return {
            "status": "error",
            "found": False,
            "code": "network_error",
            "target_url": current_url,
            "error": f"Exceeded maximum redirect limit ({MAX_REDIRECTS})",
            "tls_verified": tls_verified,
        }

    except urllib.error.HTTPError as exc:
        # D-3: 404/410 — штатный негатив (нет favicon.ico, как у example.com),
        # а не ошибка инструмента: структурированный not_found-контракт.
        if exc.code in (404, 410):
            return {
                "status": "not_found",
                "found": False,
                "http_status": exc.code,
                "message": "No favicon found",
                "target_url": current_url,
                "tls_verified": tls_verified,
            }
        return {
            "status": "error",
            "found": False,
            "code": "network_error",
            "target_url": current_url,
            "error": f"HTTP {exc.code}: {exc.reason}",
            "tls_verified": tls_verified,
        }
    except Exception as exc:  # noqa: BLE001 — D-3: наружу только структурированный конверт
        return {
            "status": "error",
            "found": False,
            "code": _classify_network_error(exc),
            "target_url": current_url,
            "error": str(exc),
            "tls_verified": tls_verified,
        }
