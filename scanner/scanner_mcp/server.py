#!/usr/bin/env python3

import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

# mcp ставится только в контейнерный venv (requirements.txt) — на хосте его нет.
from mcp.server.fastmcp import FastMCP  # type: ignore[import-not-found]

from scanner_mcp import audit as mcp_audit
from scanner_mcp.hosting import resolve_mcp_host
from wrappers.redaction import sanitize_args

API_URL = os.environ.get(
    "SCANNER_API_URL",
    "http://127.0.0.1:8080",
)

MCP_HOST = os.environ.get(
    "SCANNER_MCP_HOST",
    "0.0.0.0",
)

# P0.2: "auto" резолвится в адрес сети hermes-scanner (делает это
# start-scanner.sh); здесь — защита от прямого запуска сервера с
# compose-дефолтом "auto", иначе FastMCP получил бы невалидный host.
if MCP_HOST == "auto":
    MCP_HOST = resolve_mcp_host(os.environ.get("SCANNER_MCP_BIND_SUBNET", "172.18.0.0/16"))

MCP_PORT = int(
    os.environ.get(
        "SCANNER_MCP_PORT",
        "8081",
    )
)

API_TIMEOUT = float(
    os.environ.get(
        "SCANNER_API_TIMEOUT",
        "40",
    )
)

mcp = FastMCP(
    "scanner",
    host=MCP_HOST,
    port=MCP_PORT,
    stateless_http=True,
    json_response=True,
)


# ============================================================
# Low-level HTTP
# ============================================================


class ScannerAPIValidationError(RuntimeError):
    """Batch 19 / PR-8: клиентская ошибка валидации Scanner API (HTTP 400/413).

    API отдаёт 400 JSON-телом с текстом ошибки (ключ `error`/`detail`/`message`;
    обычно {"status": "error", "error": ...}, см. api/server.py _read_json /
    _parse_execution_request и ветки OverflowError/ValueError в do_POST). Раньше
    MCP-обёртка пробрасывала это как plain-text RuntimeError -> клиент видел MCP
    isError со «голым» текстом вместо единого JSON-конверта.
    Теперь call_scanner_api превращает такой ответ в предсказуемый конверт
    {"status": "error", "error": ..., "code": ..., "http_status": ...}.
    """

    def __init__(self, message: str, http_status: int, payload: dict):
        super().__init__(message)
        self.http_status = http_status
        self.payload = payload


# Batch 19.1: текст ошибки в JSON-теле API может приходтить под разными ключами
# (внутренний API — `error`, прокси/фреймворки — `detail`/`message`); извлекаем
# независимо от наличия ключа "status": "error".
_API_ERROR_KEYS = ("error", "detail", "message")


def _extract_api_error_text(parsed: dict | None) -> str | None:
    """Первый непустой строковый error/detail/message из JSON-тела API."""
    if not isinstance(parsed, dict):
        return None
    for key in _API_ERROR_KEYS:
        value = parsed.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _audit_describe(method: str, path: str, payload: dict | None) -> dict:
    """Batch 8: имя инструмента и обезличенная сводка аргументов для audit-лога."""
    if method == "POST" and path == "/execute" and isinstance(payload, dict):
        tool = str(payload.get("tool") or "unknown")
        # Batch 20A (P0.1): позиционные секреты (пароль usql в args[4]) маскируются
        # ДО summarize_args — голый секрет без ключа `password=` не видит redact_text().
        return {
            "tool": tool,
            "args_summary": mcp_audit.summarize_args(sanitize_args(tool, payload.get("args"))),
        }
    if method == "GET" and path == "/health":
        return {"tool": "scanner_health", "args_summary": ""}
    if method == "GET" and path.startswith("/jobs/"):
        return {"tool": "job_status", "args_summary": path[len("/jobs/") :].strip()}
    return {"tool": f"{method} {path}", "args_summary": ""}


def _audit_status(result: dict) -> str:
    """Маппинг статуса ответа Scanner API в контракт audit-лога (ok/error/confirmation_required)."""
    status = result.get("status")
    if status == "error":
        return "error"
    if status == "confirmation_required":
        return "confirmation_required"
    return "ok"


def _extract_job_id(result: dict):
    """job_id из ответа (синхронная обёртка /execute или /jobs-контракт), если есть."""
    candidate = result.get("job_id")
    if isinstance(candidate, str):
        return candidate
    for container in (result.get("data"), result.get("job")):
        if isinstance(container, dict) and isinstance(container.get("job_id"), str):
            return container["job_id"]
    return None


def _request(
    method: str,
    path: str,
    payload: dict | None = None,
    timeout: float = API_TIMEOUT,
) -> dict:
    # Batch 8: единый audit-хук каждого вызова MCP-инструмента.
    # Все MCP-тулзы диспетчеризуются через _request (execute_tool/call_scanner_api,
    # scanner_health, job_status), поэтому один choke-point покрывает весь сервер.
    audit_meta = _audit_describe(method, path, payload)
    audit_status = "error"
    audit_error_code: str | None = None
    audit_job_id = None
    started = time.monotonic()
    try:
        url = API_URL.rstrip("/") + "/" + path.lstrip("/")
        data = None
        headers = {
            "Accept": "application/json",
        }

        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            url,
            data=data,
            headers=headers,
            method=method,
        )

        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            # Batch 19 / PR-8: 400/413 — клиентские ошибки (кривой запрос, невалидные
            # аргументы, OverflowError). Batch 19.1: текст ошибки извлекаем из
            # error/detail/message НЕЗАВИСИМО от наличия ключа "status": "error"
            # (тело может приходить от прокси/фреймворка в другой схеме).
            # Отличаем их от прочих 4xx/5xx: полезный текст ошибки сохраняется,
            # конверт строит call_scanner_api. Не-JSON тела (4xx/5xx) остаются
            # RuntimeError, как раньше.
            if exc.code in (400, 413):
                try:
                    parsed = json.loads(body)
                except json.JSONDecodeError:
                    parsed = None
                if isinstance(parsed, dict):
                    error_text = _extract_api_error_text(parsed)
                    if error_text is not None:
                        raise ScannerAPIValidationError(
                            f"Scanner API returned HTTP {exc.code}: {error_text}",
                            http_status=exc.code,
                            payload=parsed,
                        ) from exc
            raise RuntimeError(f"Scanner API returned HTTP {exc.code}: {body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Scanner API connection failed: {exc}") from exc
        except TimeoutError as exc:
            raise RuntimeError("Scanner API request timed out") from exc

        try:
            result = json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Scanner API returned invalid JSON: {body}") from exc

        if not isinstance(result, dict):
            raise RuntimeError("Scanner API returned non-object JSON")

        audit_status = _audit_status(result)
        audit_job_id = _extract_job_id(result)
        return result
    except Exception as exc:
        audit_error_code = type(exc).__name__
        raise
    finally:
        mcp_audit.audit_call(
            {
                "tool": audit_meta["tool"],
                "args_summary": audit_meta["args_summary"],
                "status": audit_status,
                "duration_ms": round((time.monotonic() - started) * 1000, 1),
                "job_id": audit_job_id,
                "error_code": audit_error_code,
            }
        )


# ============================================================
# Synchronous Execution Core
# ============================================================


def _stringify_args(args: list) -> list[str]:
    """Batch 9.2: контракт Scanner API /execute — каждый элемент args СТРОКА.

    MCP-клиенты (LLM) регулярно присылают в list-параметры bool/числа (например
    head_only=True вместо флага -I или header как ["K: V"]) — раньше не-строка
    доходила до tools/curl.validate и падала с «All arguments must be strings».
    Приводим каждый элемент через str(); вложенные списки/словари отклоняются
    явно, чтобы не превращать их в невалидные python-repr аргументы.
    """
    out: list[str] = []
    for item in args:
        if isinstance(item, (list, tuple, dict)):
            raise TypeError(
                f"Argument {item!r} must be a plain string, number or boolean "
                "(nested lists/objects are not valid tool arguments)."
            )
        out.append(str(item))
    return out


def call_scanner_api(
    tool: str,
    args: list[str],
    timeout: float = API_TIMEOUT,
) -> dict:
    args = _stringify_args(args)
    effective_timeout = max(1, int(timeout))
    try:
        result = _request(
            "POST",
            "/execute",
            {
                "tool": tool,
                "args": args,
                "timeout": effective_timeout,
            },
            # Batch 13A.5: HTTP-клиент закладывает запас поверх бюджета инструмента
            # (+15s), чтобы внешний таймаут MCP не обрывал вызов раньше его собственного
            # таймаута Scanner API (иначе инструмент падает по сети вместо честной ошибки).
            timeout=float(effective_timeout) + 15.0,
        )
    except ScannerAPIValidationError as exc:
        # Batch 19 / PR-8: единый JSON-конверт клиентских ошибок валидации для
        # ВСЕХ инструментов — вместо plain-text MCP isError клиент получает
        # {"status": "error", "error": "...", "code": "validation_error",
        # "http_status": 400}. Полезный текст ValidationError (например
        # "Unsupported option(s) for 'list': [...] Allowed: [...]") сохраняется.
        return {
            "status": "error",
            "error": _extract_api_error_text(exc.payload) or str(exc),
            "code": "payload_too_large" if exc.http_status == 413 else "validation_error",
            "http_status": exc.http_status,
        }

    if result.get("status") == "error":
        # Batch 19.1 (fix live-расхождения PR-8): РЕАЛЬНЫЙ /execute возвращает
        # ошибки валидации аргументов (ValidationError из tools/*.validate) как
        # HTTP 200 + error-конверт {"status": "error", "code": "validation_error",
        # ...} — wrappers/executor.execute перехватывает их своим except до того,
        # как handler в api/server.py успевает отдать HTTP 400 (400 живёт только
        # для кривых запросов: невалидный JSON тела, отсутствующий 'tool' и т.п.).
        # Мапим помеченный код в тот же конверт, что и 400/413-ветка, чтобы
        # клиент видел идентичный контракт; прочие ошибки инструмента (сбои
        # апстрима) по-прежнему поднимаются как RuntimeError.
        if str(result.get("code") or "") == "validation_error":
            return {
                "status": "error",
                "error": str(result.get("error") or "validation error"),
                "code": "validation_error",
                "http_status": 400,
            }
        raise RuntimeError(str(result.get("error", "Scanner tool failed")))

    return result


def execute_tool(
    tool: str,
    args: list[str] | None = None,
    timeout: float = API_TIMEOUT,
) -> str:
    if args is None:
        args = []

    result = call_scanner_api(
        tool,
        args,
        timeout=timeout,
    )

    return json.dumps(
        result,
        ensure_ascii=False,
    )


# ============================================================
# Health & Status
# ============================================================


@mcp.tool()
def scanner_health() -> str:
    """Check whether the internal Scanner API is alive.

    Lightweight diagnostic operation.

    Returns the API health payload, including the veil-recon release label:
    ``version`` is the API contract version ("2.0"), while ``release`` is the
    project release read from scanner/VERSION (e.g. "1.2.6") and
    ``build_commit`` is the image build commit when provided at build time.
    """
    result = _request("GET", "/health")
    return json.dumps(result, ensure_ascii=False)


@mcp.tool()
def job_status(
    job_id: str,
) -> str:
    """Universal status and result checker for background jobs (nmap, subfinder, naabu, gobuster, nuclei_audit, testssl, ffuf, workflow_*).

    Args:
        job_id: 36-character UUID returned by the asynchronous job initiation
          tool.
    """
    if not isinstance(job_id, str) or not job_id.strip():
        raise ValueError("job_id must be a non-empty string")

    job_id = job_id.strip()
    if len(job_id) != 36:
        raise ValueError("Invalid job_id UUID length")

    encoded_job_id = urllib.parse.quote(job_id, safe="")
    result = _request("GET", f"/jobs/{encoded_job_id}")
    return json.dumps(result, ensure_ascii=False)


# ============================================================
# Synchronous Tools: Network, DNS & Protocols
# ============================================================


@mcp.tool()
def network(
    action: str = "ip",
    host: str | None = None,
    port: int | None = None,
    args: list[str] | None = None,
) -> str:
    """Execute network reachability check or public IP discovery.

    Args:
        action: 'ip' to check outbound scanner IP, or 'check' for TCP connectivity
          test. Only these two actions are allowed; any unknown action (e.g.
          'ping') is rejected with a structured validation error listing the
          allowed actions — it is never silently downgraded to 'ip'
          (r3-fix).
        host: Target hostname or IP (required when action='check').
        port: Target TCP port (required when action='check').
        args: Legacy argument list fallback (e.g. ['ip'] or ['check', '1.1.1.1',
          '80']).
    """
    if args:
        return execute_tool("network", args)
    action_clean = str(action or "").strip().lower()
    if action_clean not in ("ip", "check"):
        return json.dumps(
            {
                "status": "error",
                "error": (f"Unsupported action '{action}' for 'network'. Allowed actions: ['check', 'ip']."),
                "code": "validation_error",
                "http_status": 400,
            },
            ensure_ascii=False,
        )
    if action_clean == "check":
        if not host or port is None:
            raise ValueError("Both 'host' and 'port' are required for action='check'")
        return execute_tool("network", ["check", str(host).strip(), str(port)])
    return execute_tool("network", ["ip"])


@mcp.tool()
def dns(
    target: str | None = None,
    record_type: str = "A",
    args: list[str] | None = None,
) -> str:
    """Execute standard DNS forward lookup or reverse PTR query.

    Args:
        target: Hostname to resolve or IPv4 address for PTR lookup.
        record_type: DNS record type to query. Allowed values: 'A', 'AAAA',
          'MX', 'TXT', 'NS', 'CNAME', 'SOA', 'PTR', 'CAA', 'SRV'
          (case-insensitive; defaults to 'A'). IP targets accept 'PTR' only.
          An unknown record_type is rejected with a validation error listing
          the allowed types — it is never silently downgraded to 'A'
          (v1.2.6, D-4).
        args: Legacy argument list fallback (e.g. ['example.com', 'MX'] or
          ['1.1.1.1', 'PTR']).
    """
    if args:
        return execute_tool("dns", args, timeout=60.0)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    cmd_args = [str(target).strip()]
    if record_type:
        cmd_args.append(str(record_type).strip().upper())
    return execute_tool("dns", cmd_args, timeout=60.0)


@mcp.tool()
def dnsx(
    domain: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Perform multi-record DNS reconnaissance (A, AAAA, CNAME, MX, TXT, NS, SOA).

    Args:
        domain: Target domain name (e.g. 'example.com').
        args: Legacy argument list fallback.

    Validation errors (missing 'domain', malformed name) return the structured
    contract {"status": "error", "code": "validation_error", "http_status": 400,
    "error": ...} — the same shape httpx/nmap/dns validation errors use (r3-fix);
    the raw "status: raw" fallback string is never surfaced to the client.
    """
    if not args and not domain:
        return json.dumps(
            {
                "status": "error",
                "error": "Parameter 'domain' is required.",
                "code": "validation_error",
                "http_status": 400,
            },
            ensure_ascii=False,
        )
    if args:
        return execute_tool("dnsx", args, timeout=60.0)
    return execute_tool("dnsx", [str(domain).strip()], timeout=60.0)


@mcp.tool()
def doh_dns(
    domain: str | None = None,
    record_type: str = "A",
    args: list[str] | None = None,
) -> str:
    """Query DNS over HTTPS (DoH via Cloudflare) without generating direct UDP traffic.

    Args:
        domain: Target domain name or record path (e.g. '_dmarc.example.com').
        record_type: DNS record type: 'A', 'AAAA', 'MX', 'TXT', 'NS', 'SOA', 'CNAME'.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("doh_dns", args)
    if not domain:
        raise ValueError("Parameter 'domain' is required.")
    cmd_args = [str(domain).strip()]
    if record_type:
        cmd_args.append(str(record_type).strip().upper())
    return execute_tool("doh_dns", cmd_args)


@mcp.tool()
def whois(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Execute WHOIS domain or IP query.

    Args:
        target: Domain name or public IPv4 address.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("whois", args, timeout=60.0)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("whois", [str(target).strip()], timeout=60.0)


@mcp.tool()
def rdap(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Lookup domain or IP registration data via standardized RDAP protocol (RFC 7480).

    Args:
        target: Domain name or public IPv4 address (e.g. 'example.com' or
          '1.1.1.1').
        args: Legacy argument list fallback.

    Returns (contract, v1.2.7): ``events``, ``created_date``,
    ``expiration_date``, ``last_changed``, ``registrar``, ``abuse_email``,
    ``nameservers``. When the registry returns a response but carries no
    registration events (``created_date: null``, seen on parts of
    Dynadot/Verisign domains) the result stays ``status: success`` and adds
    ``degraded: true`` + ``degraded_reasons``: ``['registry_no_events']`` when
    ``events`` is empty, ``['missing_created_date']`` when other events exist.
    Full answers carry ``degraded: false`` + ``degraded_reasons: []``. Never
    read ``created_date: null`` as "domain without registration" — check
    ``degraded`` first.
    """
    if args:
        return execute_tool("rdap", args)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("rdap", [str(target).strip()])


@mcp.tool()
def jarm(
    host: str,
    port: int = 443,
) -> str:
    """Calculate the JARM active TLS fingerprint for a remote host using Go jarmscan.

    Args:
        host: Domain name or public IP address.
        port: TLS service port (default: 443).
    """
    return execute_tool("jarm", [str(host).strip(), str(port)])


@mcp.tool()
def gateway_status() -> str:
    """Check VPN gateway health, active AmneziaWG profile, outbound exit IP, location, and RTT."""
    return execute_tool("vpn_ctl", ["status"])


@mcp.tool()
def gateway_profiles() -> str:
    """List all available AmneziaWG configuration profiles on the VPN gateway and their status."""
    return execute_tool("vpn_ctl", ["list"])


@mcp.tool()
def gateway_switch(
    profile: str,
    confirm_token: str | None = None,
) -> str:
    """Switch the VPN gateway to a specific AmneziaWG configuration file.

    NO_WARP-class profiles (name matches no[_-]?warp, case-insensitive) disable WARP
    masking: the confirmation message carries an explicit NO_WARP warning, and only
    after operator confirmation the request is sent with allow_no_warp=true.
    On failure the gateway auto-rolls back to the previous profile; the 503 response
    includes rolled_back and restored_profile fields.

    Args:
        profile: Configuration filename from gateway_profiles (e.g. '02_de.conf').
        confirm_token: Single-use operator token (CNF-...) when confirmation is required.
    """
    if not profile or not str(profile).strip():
        raise ValueError("Parameter 'profile' is required.")
    cmd_args = ["switch", str(profile).strip()]
    if confirm_token:
        cmd_args.extend(["--confirm-token", confirm_token.strip()])
    return execute_tool("vpn_ctl", cmd_args)


@mcp.tool()
def gateway_rotate(
    confirm_token: str | None = None,
) -> str:
    """Rotate the VPN gateway to the next healthy AmneziaWG profile to obtain a fresh exit IP.

    Args:
        confirm_token: Single-use operator token (CNF-...) when confirmation is required.
    """
    cmd_args = ["rotate"]
    if confirm_token:
        cmd_args.extend(["--confirm-token", confirm_token.strip()])
    return execute_tool("vpn_ctl", cmd_args)


@mcp.tool()
def gateway_check() -> str:
    """Force an immediate live connectivity and handshake probe on the active VPN tunnel.

    Follows the same FAIL_THRESHOLD semantics as the watchdog: a single failure does
    not mark the gateway unhealthy; reaching the threshold triggers auto-failover.
    Returns 409 while a switch/rotate operation is in progress.
    """
    return execute_tool("vpn_ctl", ["check"])


@mcp.tool()
def speedtest(
    download_bytes: int = 15000000,
    upload_bytes: int = 5000000,
) -> str:
    """Measure outbound download/upload throughput (Mbps) and TTFB against Cloudflare speed endpoints.

    Args:
        download_bytes: Payload size to download in bytes (1000000 to 50000000, default 15000000).
        upload_bytes: Payload size to upload in bytes (1000000 to 50000000, default 5000000).
    """
    return execute_tool("speedtest", [str(download_bytes), str(upload_bytes)])


# ============================================================
# Synchronous Tools: HTTP, Web & Crawling
# ============================================================


@mcp.tool()
def curl(
    url: str | None = None,
    head_only: bool = False,
    headers: list[str] | None = None,
    args: list[str] | None = None,
) -> str:
    """Execute safe HTTP/HTTPS request with optional Host-spoofing and custom headers.

    Args:
        url: Complete HTTP or HTTPS URL (e.g. 'https://example.com').
        head_only: If True, executes 'curl -I' returning headers only.
        headers: List of custom header strings, up to 10 (e.g. ['Host:
          origin.domain', 'User-Agent: custom']).
        args: Legacy argument list fallback.
    """
    if args:
        # Legacy-путь: args от LLM могут содержать не-строки — сериализация
        # выполняется в call_scanner_api(_stringify_args), здесь только проверяем,
        # что список плоский.
        return execute_tool("curl", _stringify_args(args))
    if not url:
        raise ValueError("Parameter 'url' is required.")

    cmd_args = []
    if head_only:
        cmd_args.append("-I")
    if headers:
        for h in headers[:10]:
            cmd_args.extend(["-H", str(h)])
    cmd_args.append(str(url).strip())
    return execute_tool("curl", cmd_args)


@mcp.tool()
def httpx(
    target: str | None = None,
    ports: str | None = None,
    headers: list[str] | None = None,
    args: list[str] | None = None,
) -> str:
    """Execute safe ProjectDiscovery httpx probe for web technologies, status codes and TLS.

    Args:
        target: Target URL, hostname, or IP address.
        ports: Optional comma-separated ports to probe (e.g. '80,443,8443').
        headers: Optional list of headers (e.g. ['Host: target.com']).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("httpx", args, timeout=60.0)
    if not target:
        raise ValueError("Parameter 'target' is required.")

    cmd_args = []
    if headers:
        for h in headers[:10]:
            cmd_args.extend(["-H", str(h)])
    cmd_args.append(str(target).strip())
    if ports:
        cmd_args.append(str(ports).strip())
    return execute_tool("httpx", cmd_args, timeout=60.0)


@mcp.tool()
def browser_fetch(
    url: str,
    wait_selector: str = "",
    screenshot: bool = False,
    full_page: bool = False,
) -> str:
    """Fetch and inspect a webpage using a headless browser.

    Default mode extracts DOM, anti-bot challenge status, and tracking IDs:
    Yandex Metrika (ym, yaCounter) and Google Analytics (GA4, UA).
    With screenshot=True the call captures a PNG via the same browserless/
    Chromium (identical SSRF validation and IP pinning) and returns artifact
    metadata only (screenshot_path/screenshot_sha256/screenshot_bytes/viewport)
    — no base64 in the response. The PNG is stored under the shared osint-uploads
    volume (/opt/data/uploads/screenshots/<YYYY-MM-DD>/...; Hermes sees the same
    path) with size caps and automatic retention.

    Args:
        url: The web URL to inspect (e.g. 'https://example.com').
        wait_selector: Optional CSS selector to wait for before extracting DOM.
        screenshot: If True, capture a PNG screenshot instead of DOM extraction.
        full_page: If True (only meaningful with screenshot=True), capture the
          full scrollable page instead of the viewport.
    """
    cmd_args = [url]
    if wait_selector:
        cmd_args.append(wait_selector)
    elif screenshot:
        # Позиционный wait_selector остаётся пустым, чтобы опции не съехали.
        cmd_args.append("")
    if screenshot:
        options: dict = {"screenshot": True}
        if full_page:
            options["full_page"] = True
        cmd_args.append(json.dumps(options))
    return execute_tool("browser_fetch", cmd_args, timeout=45.0)


@mcp.tool()
def html_artifacts(
    url: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Extract tracking IDs (Yandex.Metrika, GA, GTM, VK), CMS templates, phones, and emails.

    Args:
        url: Target webpage URL or host to inspect.
        args: Legacy argument list fallback.

    Returns (contract, v1.2.6+ schema, restated in v1.2.7): trackers live under
    ``primary_anchors`` (``yandex_metrika``, ``google_analytics``, ``vk_pixel``,
    ``telegram_channels``), CMS markers under ``cms_attribution``
    (``meta_generator``, ``signals``, ``verdict``), and contacts/forms under
    ``extracted_entities`` (``phones``, ``emails``, ``forms``, ``schema_org``).
    There are NO flat top-level ``yandex_metrika``/``google_analytics`` keys —
    reading them returns None even on pages where trackers exist.
    """
    target_url = url or (args[0] if args else None)
    if not target_url:
        raise ValueError("Parameter 'url' is required.")
    return execute_tool("html_artifacts", [str(target_url).strip()])


@mcp.tool()
def favicon_hash(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Download /favicon.ico and compute Shodan MurmurHash3 and Censys MD5 hashes.

    Args:
        target: URL or hostname (e.g. 'https://example.com' or '198.51.100.10').
        args: Legacy argument list fallback.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("favicon_hash", [str(target_val).strip()])


@mcp.tool()
def katana(
    url: str | None = None,
    depth: int = 2,
    args: list[str] | None = None,
) -> str:
    """Crawl web application to discover endpoints and paths (ProjectDiscovery Katana).

    Args:
        url: Starting web URL or domain.
        depth: Crawl depth recursion limit (default: 2, max: 3).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("katana", args, timeout=60.0)
    if not url:
        raise ValueError("Parameter 'url' is required.")
    return execute_tool("katana", [str(url).strip(), str(depth)], timeout=60.0)


# ============================================================
# Synchronous Tools: OSINT & Threat Intelligence
# ============================================================


@mcp.tool()
def web_search(
    query: str,
    max_results: int = 10,
) -> str:
    """Search the web using multi-engine SearXNG (Google CSE, Bing, Yahoo, Seznam).

    Args:
        query: Search query string (e.g. '"110082992"' or '"ЕГРН" site:online').
        max_results: Maximum results to return (default 10, max 30).
    """
    # Batch 17 / PR-6: контракт /execute — плоский список СТРОК; раньше
    # max_results уходил как int (контракт-тесты test_mcp_contracts.py).
    cmd_args = [str(query).strip(), str(int(max_results))]
    return execute_tool("web_search", cmd_args)


@mcp.tool()
def crtsh(
    domain: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Search Certificate Transparency logs (crt.sh) for subdomains and historical TLS certificates.

    Args:
        domain: Target domain name (e.g. 'example.com').
        args: Legacy argument list fallback.
    """
    target_dom = domain or (args[0] if args else None)
    if not target_dom:
        raise ValueError("Parameter 'domain' is required.")
    return execute_tool("crtsh", [str(target_dom).strip()], timeout=60.0)


@mcp.tool()
def rapiddns(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Query RapidDNS for reverse IP lookup (co-hosted domains) or subdomain enumeration.

    Args:
        target: IPv4 address or domain name.
        args: Legacy argument list fallback.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("rapiddns", [str(target_val).strip()])


@mcp.tool()
def bgpview(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Lookup ASN, organization name, and CIDR prefix for an IP or domain.

    Args:
        target: IPv4 address or domain name.
        args: Legacy argument list fallback.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("bgpview", [str(target_val).strip()])


@mcp.tool()
def robtex_ip(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Lookup AS number, BGP route, GeoIP, and passive reverse DNS hostnames via Robtex.

    Args:
        target: IPv4 address or domain name.
        args: Legacy argument list fallback.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("robtex_ip", [str(target_val).strip()])


@mcp.tool()
def hackertarget_reverse(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Find co-hosted domains sharing the same IP address (Shared Hosting detection).

    Args:
        target: IPv4 address or domain name.
        args: Legacy argument list fallback.

    Response contract: the domain list field is `co_hosted_domains` (list of
    lowercase hostnames), plus `count`, `is_shared_hosting`, `ip`,
    `target_query`, `source: "hackertarget"`. The upstream HackerTarget API
    returns plain-text lines (no JSON fields), so the field name is defined
    by this wrapper; there is no `domains` alias. The upstream quota error
    ("API count exceeded") surfaces as {"status": "error", "error": ...};
    the API does not return numeric quota metadata.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("hackertarget_reverse", [str(target_val).strip()])


@mcp.tool()
def shodan_ip(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Zero-touch passive reconnaissance using free Shodan InternetDB API (ports, CVEs, hostnames).

    Args:
        target: IPv4 address or domain name.
        args: Legacy argument list fallback.

    Returns (contract, v1.2.7): open ports are under ``open_ports`` (NOT
    ``ports`` — that key does not exist in the response), plus ``ports_count``,
    ``vulns`` (CVE list), ``hostnames``, ``cpes`` and ``tags``. An empty
    ``open_ports`` list is a real "no data" signal, not a transport error.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("shodan_ip", [str(target_val).strip()])


@mcp.tool()
def shodan_cve(
    cve_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Retrieve threat intelligence for a CVE (EPSS exploit probability, CVSS score, CISA KEV).

    Args:
        cve_id: Standard CVE identifier (e.g. 'CVE-2021-44228').
        args: Legacy argument list fallback.
    """
    cve_val = cve_id or (args[0] if args else None)
    if not cve_val:
        raise ValueError("Parameter 'cve_id' is required.")
    return execute_tool("shodan_cve", [str(cve_val).strip()])


@mcp.tool()
def shodan_ctl(
    domain: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Extract subdomains and hostnames via free Shodan Certificate Transparency Logs.

    Args:
        domain: Target domain name (e.g. 'example.com').
        args: Legacy argument list fallback.
    """
    dom_val = domain or (args[0] if args else None)
    if not dom_val:
        raise ValueError("Parameter 'domain' is required.")
    return execute_tool("shodan_ctl", [str(dom_val).strip()])


@mcp.tool()
def cve_enrich(
    cve_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Get official EPSS exploit probability score from FIRST.org for a CVE.

    Args:
        cve_id: CVE identifier (e.g. 'CVE-2021-44228').
        args: Legacy argument list fallback.
    """
    cve_val = cve_id or (args[0] if args else None)
    if not cve_val:
        raise ValueError("Parameter 'cve_id' is required.")
    return execute_tool("cve_enrich", [str(cve_val).strip()])


@mcp.tool()
def abuseipdb_check(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check IP address reputation, abuse confidence score, and reported malicious incidents.

    Args:
        target: IPv4 address to check.
        args: Legacy argument list fallback.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("abuseipdb_check", [str(target_val).strip()])


@mcp.tool()
def abuse_ch(
    target: str | None = None,
    service: str = "auto",
    args: list[str] | None = None,
) -> str:
    """Query abuse.ch threat intelligence (ThreatFox C2, URLhaus, MalwareBazaar).

    Args:
        target: Indicator to check (IPv4, domain, URL, or MD5/SHA256 hash).
        service: Specific service to query: 'auto', 'threatfox', 'urlhaus', or
          'malwarebazaar'.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("abuse_ch", args)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    cmd_args = [str(target).strip()]
    if service and service != "auto":
        cmd_args.append(str(service).strip().lower())
    return execute_tool("abuse_ch", cmd_args)


@mcp.tool()
def virustotal(
    target: str | None = None,
    full: bool = False,
    args: list[str] | None = None,
) -> str:
    """Query VirusTotal v3 for threat intelligence, detections, and incident analysis.

    Args:
        target: Domain name, IPv4 address, or file hash (MD5/SHA256).
        full: If True, returns full multi-engine verbose report.
        args: Legacy argument list fallback.

    Returns (contract, v1.2.7): detection counts are under ``stats`` (NOT
    ``last_analysis_stats`` — that key never appears in the response); also
    ``priority_detections`` (priority-vendor verdicts), ``timeline``
    (``first_seen``/``last_seen``) and, for IP targets, ``network`` (asn,
    ``as_owner``, ``country``, ``regional_internet_registry``). Reading
    ``last_analysis_stats`` yields null and fakes "no detections".
    """
    if args:
        return execute_tool("virustotal", args)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    cmd_args = [str(target).strip()]
    if full:
        cmd_args.append("full")
    return execute_tool("virustotal", cmd_args)


@mcp.tool()
def otx(
    target: str,
    section: str = "auto",
) -> str:
    """Query AlienVault OTX for passive threat intelligence, IoCs, and threat pulses.

    Args:
        target: Domain name or IPv4 address to inspect.
        section: Target section hint: 'ip', 'domain', or 'auto' (default —
          auto-detection from the target shape). Unknown values are rejected
          by the backend validation.
    """
    args = [section, target] if section != "auto" else [target]
    return execute_tool("otx", args)


@mcp.tool()
def urlscan(
    query_or_url: str | None = None,
    action: str = "auto",
    args: list[str] | None = None,
) -> str:
    """Search or submit URLs to URLScan.io for threat triage, DOM and network inspection.

    Args:
        query_or_url: For search — a bare domain (e.g. 'example.com'), an
          IPv4 address, or an explicit URLScan filter like 'page.domain:x'
          (v1.2.6: bare domains are wrapped into the structured 'domain:'
          filter automatically). For submit — the target URL.
        action: 'auto' (detects search vs submit), 'search', or 'submit'.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("urlscan", args, timeout=60.0)
    if not query_or_url:
        raise ValueError("Parameter 'query_or_url' is required.")
    if action in {"search", "submit"}:
        return execute_tool("urlscan", [action, str(query_or_url).strip()], timeout=60.0)
    return execute_tool("urlscan", [str(query_or_url).strip()], timeout=60.0)


@mcp.tool()
def censys_view(
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Passive host service discovery via Censys Platform API v3 (Host View endpoint).

    Costs 1 credit.
    Strict constraint: Accepts only a single IPv4 address or domain.
    """
    target_val = target or (args[0] if args else None)
    if not target_val:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("censys_view", [str(target_val).strip()], timeout=45.0)


@mcp.tool()
def censys_search(
    query: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Search internet-wide hosts via Censys Platform API v3 (Search endpoint).

    Costs 1 credit.
    Allows query-based pivoting across HTML bodies, TLS certs, favicons and
    banners.
    """
    query_val = query or (args[0] if args else None)
    if not query_val:
        raise ValueError("Parameter 'query' is required.")
    return execute_tool("censys_search", [str(query_val).strip()], timeout=45.0)


@mcp.tool()
def theharvester(
    domain: str | None = None,
    source: str = "duckduckgo,hackertarget",
    limit: int = 50,
    args: list[str] | None = None,
) -> str:
    """Gather emails, names, subdomains, IPs and URLs using theHarvester OSINT tool.

    Args:
        domain: Target domain name (e.g. 'example.com').
        source: Comma-separated search sources (default:
          'duckduckgo,hackertarget').
        limit: Maximum results limit (default: 50).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("theharvester", args, timeout=120.0)
    if not domain:
        raise ValueError("Parameter 'domain' is required.")
    return execute_tool(
        "theharvester",
        [str(domain).strip(), str(source).strip(), str(limit)],
        timeout=120.0,
    )


@mcp.tool()
def email_harvest(
    url: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Extract exposed business emails from an organization's website.

    Args:
        url: Target website URL (e.g. 'https://example.com').
        args: Legacy argument list fallback.
    """
    target_url = url or (args[0] if args else None)
    if not target_url:
        raise ValueError("Parameter 'url' is required.")
    return execute_tool("email_harvest", [str(target_url).strip()])


@mcp.tool()
def email_breach_check(
    email: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check if a corporate email has appeared in known public security breaches.

    Args:
        email: Corporate email address to verify.
        args: Legacy argument list fallback.
    """
    target_email = email or (args[0] if args else None)
    if not target_email:
        raise ValueError("Parameter 'email' is required.")
    return execute_tool("email_breach_check", [str(target_email).strip()])


@mcp.tool()
def service_fingerprint(
    host: str | None = None,
    ports: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Extract clean service versions, banners, and OS metadata for discovered ports.

    Args:
        host: Target hostname or IP.
        ports: Comma-separated list of ports (e.g. '22,80,443').
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("service_fingerprint", args, timeout=60.0)
    if not host or not ports:
        raise ValueError("Both 'host' and 'ports' parameters are required.")
    return execute_tool("service_fingerprint", [str(host).strip(), str(ports).strip()], timeout=60.0)


@mcp.tool()
def api_limits(args: list[str] | None = None) -> str:
    """Check remaining daily and monthly API quotas for external threat intelligence providers."""
    return execute_tool("api_limits", args or [])


@mcp.tool()
def usql(
    args: list[str] | None = None,
    driver: str | None = None,
    host: str | None = None,
    port: int | str | None = None,
    user: str | None = None,
    password: str | None = None,
    database: str | None = None,
    query: str | None = None,
) -> str:
    """Execute a query against a remote database using usql.

    Supports positional list in 'args' or named connection parameters.
    """
    final_args: list[str] = []

    if args:
        if len(args) == 1 and " " in args[0]:
            final_args = [part.strip() for part in args[0].split() if part.strip()]
        else:
            final_args = [str(a) for a in args]
    elif driver and host and port is not None and user is not None:
        final_args = [
            str(driver).strip(),
            str(host).strip(),
            str(port).strip(),
            str(user).strip(),
            str(password or ""),
            str(database or "").strip(),
        ]
        if query:
            final_args.append(str(query).strip())

    return execute_tool("usql", final_args)


@mcp.tool()
def wafw00f(
    url: str | None = None,
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Detect Web Application Firewall (WAF) protecting a website.

    Args:
        url: Complete web URL (e.g. 'https://example.com').
        target: Alias for url — skills/runbooks call wafw00f(target=...).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("wafw00f", args, timeout=45.0)
    # MS-02: без алиаса target= вызов падал с «Parameter 'url' is required».
    chosen = url or target
    if not chosen:
        raise ValueError("Parameter 'url' (or 'target') is required.")
    return execute_tool("wafw00f", [str(chosen).strip()], timeout=45.0)


@mcp.tool()
def exiftool(
    file_path: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Extract metadata (EXIF, author, software, GPS) from files and downloaded artifacts.

    Args:
        file_path: Absolute path inside allowed roots (/opt/data/uploads, /opt/data/scanner, /opt/tools); symlinks and /tmp are rejected.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("exiftool", args)
    if not file_path:
        raise ValueError("Parameter 'file_path' is required.")
    return execute_tool("exiftool", [str(file_path).strip()])


@mcp.tool()
def gitleaks(
    target_path: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Scan directories, code checkouts, or git histories for exposed secrets and tokens.

    Args:
        target_path: Absolute directory path inside allowed roots (/opt/data/uploads, /opt/data/scanner/repos, /opt/scanner); symlinks and /tmp are rejected.
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("gitleaks", args, timeout=90.0)
    if not target_path:
        raise ValueError("Parameter 'target_path' is required.")
    return execute_tool("gitleaks", [str(target_path).strip()], timeout=90.0)


@mcp.tool()
def wayback_osint(
    domain: str | None = None,
    limit: int = 50,
    fetch_snapshots: int = 0,
    match_prefix: bool = True,
    args: list[str] | None = None,
) -> str:
    """Historical OSINT over web.archive.org: archived snapshots, entity extraction (emails, phones, analytics IDs), and selective snapshot harvesting.

    Args:
        domain: Target domain or hostname (e.g. example.com); must pass SSRF hostname validation.
        limit: Max CDX rows to request (hard cap 1..200, default 50); sent as &limit= to the CDX API.
        fetch_snapshots: Download up to N most recent unique HTML/JS/text snapshots (hard cap 0..5, default 0); 15s per snapshot, same-host redirects only.
        match_prefix: True -> matchType=prefix (subdomains+paths), False -> matchType=domain.
        args: Legacy argument list fallback: [domain, limit, fetch_snapshots, match_prefix].

    Upstream errors are returned in structured form, never as a raw status
    string: {"status": "error", "code": "upstream_http_503" | "upstream_transport_error"
    | "empty_cdx_response" | "malformed_cdx_response" | "snapshot_fetch_failed",
    "degraded": bool, "error": ...}. `degraded` is true when the no-collapse
    fallback channel was used (or would apply: 429/503/timeouts/transport);
    a rejected request (400/404) has degraded=false. A successful degraded
    fetch (no-collapse fallback) carries "degraded": true in metadata.
    """
    if args:
        # Batch 13A.5: 120s = худший бюджет CDX-цепочки (12+4+22+5+22 = 65s)
        # + снимки (5 x (1.5 + 15 + 15)) в пределах policy timeout.
        return execute_tool("wayback_osint", args, timeout=120.0)
    if not domain:
        raise ValueError("Parameter 'domain' is required.")
    return execute_tool(
        "wayback_osint",
        [
            str(domain).strip(),
            str(int(limit)),
            str(int(fetch_snapshots)),
            "true" if match_prefix else "false",
        ],
        timeout=120.0,
    )


@mcp.tool()
def exploit_search(
    query: str | None = None,
    cve: str | None = None,
    platform: str | None = None,
    exploit_type: str | None = None,
    limit: int | None = None,
    args: list[str] | None = None,
) -> str:
    """Instant offline search over the local Exploit-DB CSV index (no network, no slot).

    Args:
        query: Free-text search across description, codes, file, platform, and type.
        cve: Optional exact CVE identifier filter (CVE-YYYY-NNNN).
        platform: Optional platform substring filter (case-insensitive).
        exploit_type: Optional type filter: remote | webapps | local | dos.
        limit: Max results to return (1-50, default 20).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("exploit_search", args, timeout=10.0)
    if not query:
        raise ValueError("Parameter 'query' is required.")
    legacy: list[str] = [str(query).strip()]
    legacy.append(str(cve).strip() if cve else "")
    legacy.append(str(platform).strip() if platform else "")
    legacy.append(str(exploit_type).strip() if exploit_type else "")
    legacy.append(str(limit) if limit is not None else "")
    return execute_tool("exploit_search", legacy, timeout=10.0)


@mcp.tool()
def pcap_triage(
    capture_path: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Offline triage of .pcap/.pcapng/.cap captures via tshark: protocols, conversations, DNS, HTTP, TLS SNI, and cleartext indicators (redacted).

    Args:
        capture_path: Absolute path to the capture file; must be inside /opt/data/uploads (symlinks rejected, 50 MB cap).
        args: Legacy argument list fallback.
    """
    if args:
        return execute_tool("pcap_triage", args, timeout=60.0)
    if not capture_path:
        raise ValueError("Parameter 'capture_path' is required.")
    return execute_tool("pcap_triage", [str(capture_path).strip()], timeout=60.0)


# ============================================================
# Synchronous Aggregators & Batch Operations
# ============================================================


@mcp.tool()
def enrich_ip(
    ip: str | None = None,
    args: list[str] | None = None,
    save_snapshot: bool = False,
) -> str:
    """Comprehensive multi-source IP intelligence aggregator.

    Runs Shodan InternetDB, AbuseIPDB, RDAP, abuse.ch, and VirusTotal
    concurrently to produce a unified threat profile (<2 KB).

    Args:
        ip: IPv4 address to analyze (e.g. '198.51.100.10').
        args: Legacy argument list fallback.
        save_snapshot: If True, records a compact normalized snapshot of the
          result into assets.db (source_tool='enrich_ip', preserve_existing).
          Best-effort: SQLite failures never fail the enrichment response;
          full errors (status=error) are never recorded.
    """
    target_ip = ip or (args[0] if args else None)
    if not target_ip:
        raise ValueError("Parameter 'ip' is required.")
    cmd_args = [str(target_ip).strip()]
    if save_snapshot:
        cmd_args.append("--save-snapshot")
    return execute_tool("enrich_ip", cmd_args)


@mcp.tool()
def enrich_domain(
    domain: str | None = None,
    args: list[str] | None = None,
    save_snapshot: bool = False,
) -> str:
    """Comprehensive multi-source domain intelligence aggregator.

    Concurrently queries RDAP, crt.sh, RapidDNS, and theHarvester to collect
    metadata, abuse contacts, and deduplicated attack surface (<2 KB).

    Args:
        domain: Domain name to analyze (e.g. 'aoumz.ru').
        args: Legacy argument list fallback.
        save_snapshot: If True, records a compact normalized snapshot of the
          result into assets.db (source_tool='enrich_domain', preserve_existing).
          Best-effort: SQLite failures never fail the enrichment response;
          full errors (status=error) are never recorded.
    """
    target_dom = domain or (args[0] if args else None)
    if not target_dom:
        raise ValueError("Parameter 'domain' is required.")
    cmd_args = [str(target_dom).strip()]
    if save_snapshot:
        cmd_args.append("--save-snapshot")
    return execute_tool("enrich_domain", cmd_args, timeout=45.0)


@mcp.tool()
def enrich_cve(
    cve_id: str | None = None,
    cve_ids: list[str] | None = None,
    args: list[str] | None = None,
) -> str:
    """CVE risk enrichment and prioritization tool.

    Fetches CVSS base scores and EPSS exploitation probabilities from FIRST.org.

    Args:
        cve_id: Single CVE identifier (e.g. 'CVE-2021-44228').
        cve_ids: Optional list of CVE identifiers.
        args: Legacy argument list fallback.
    """
    targets = []
    if cve_id:
        targets.append(str(cve_id).strip())
    if cve_ids:
        targets.extend([str(c).strip() for c in cve_ids])
    if args:
        targets.extend([str(a).strip() for a in args])
    if not targets:
        raise ValueError("At least one CVE identifier must be provided.")
    return execute_tool("enrich_cve", targets)


@mcp.tool()
def bulk_dns(
    domains: list[str],
) -> str:
    """Resolve a list of domains concurrently (up to 100 hosts).

    Fast concurrent DNS check to separate active IPs from dead/NXDOMAIN hosts.

    Args:
        domains: List of domain names to resolve (e.g. ['example.com',
          'sub.example.com']).

    Returns (contract, v1.2.7): counters ``status``/``total``/``resolved``/
    ``nxdomain``/``timed_out`` plus the per-domain results in ``records`` — a
    dict keyed by domain, each entry ``{domain, status,
    ips}`` with status resolved|nxdomain|blocked_nonpublic|error|timeout.
    ``records`` is the ONLY result container; there is no separate ``results``
    key (an empty ``results: []`` seen in old runs was a stale artifact and
    must never be read).
    """
    return execute_tool("bulk_dns", list(domains), timeout=200.0)


@mcp.tool()
def bulk_ip(
    ips: list[str],
) -> str:
    """High-speed parallel batch IP triage tool.

    Concurrently scans up to 50 IP addresses across BGPView (ASN/Country),
    AbuseIPDB, and abuse.ch (ThreatFox C2).

    Args:
        ips: List of public IP addresses to triage (e.g. ["1.1.1.1", "198.51.100.10"]).
    """
    return execute_tool("bulk_ip", list(ips), timeout=200.0)


# ============================================================
# Asynchronous Background Tools (Job Queue)
# ============================================================


def _status_args(job_id: str | None, args: list[str] | None) -> list[str]:
    """Batch 21.5: единый контракт для ВСЕХ 7 *_status MCP-тулов.

    Раньше сигнатуры разъезжались: nmap_status — только job_id, naabu_status —
    (job_id, args), остальные — только args; вызов testssl_status(job_id=...)
    падал на валидации схемы инструмента. Теперь: если передан args —
    используем его; иначе требруем непустой job_id.
    """
    if args:
        return args
    if not job_id or not str(job_id).strip():
        raise ValueError("Parameter 'job_id' is required.")
    return [str(job_id).strip()]


@mcp.tool()
def testssl(
    target: str | None = None,
    port: int = 443,
    args: list[str] | None = None,
) -> str:
    """Asynchronous deep TLS/SSL configuration audit (ciphers, protocols, vulnerabilities).

    IMPORTANT: Pass a domain/hostname (not a bare IP) for HTTPS/SNI hosts — the wrapper
    automatically resolves the domain and pins the IP via --ip while preserving SNI.
    Passing a raw IP to SNI-enforced servers (e.g., Selectel/Cloudflare/nginx vhosts)
    will fail with cert_numbers_zero / SSL alert.

    Returns a job_id immediately. Check results using: testssl_status <job_id> or job_status <job_id>.
    """
    if args:
        return execute_tool("testssl", args, timeout=60.0)
    if not target:
        raise ValueError("Parameter 'target' is required.")
    return execute_tool("testssl", [str(target).strip(), str(port)], timeout=60.0)


@mcp.tool()
def testssl_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check status and retrieve findings for a background testssl TLS audit.

    Args:
        job_id: UUID returned by the testssl tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("testssl_status", _status_args(job_id, args))


@mcp.tool()
def ffuf(
    url: str | None = None,
    wordlist: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Asynchronous web directory/parameter fuzzer using ffuf.

    Requires the 'FUZZ' keyword in the URL.
    Returns a job_id immediately. Check results using: ffuf_status <job_id> or job_status <job_id>.
    """
    if args:
        return execute_tool("ffuf", args, timeout=60.0)
    if not url:
        raise ValueError("Parameter 'url' is required (must include 'FUZZ').")
    cmd_args = [str(url).strip()]
    if wordlist:
        cmd_args.append(str(wordlist).strip())
    return execute_tool("ffuf", cmd_args, timeout=60.0)


@mcp.tool()
def ffuf_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check status and retrieve results for a background ffuf fuzzing job.

    Args:
        job_id: UUID returned by the ffuf tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("ffuf_status", _status_args(job_id, args))


@mcp.tool()
def subfinder(
    domain: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Asynchronous passive subdomain enumeration (Subfinder + Findomain).

    Returns a job_id immediately without blocking the scanner process.
    Poll results using: subfinder_status <job_id> or job_status <job_id>.

    Args:
        domain: Target domain (e.g. 'example.com'). The domain is validated;
          no protocol scheme, path, or port is accepted.
        args: Legacy positional list with exactly one element — the target
          domain (e.g. ['example.com']). Kept for backward compatibility;
          takes precedence only when 'domain' is not set.
    """
    if domain:
        return execute_tool("subfinder", [str(domain).strip()], timeout=60.0)
    if not args:
        raise ValueError("Parameter 'domain' is required (e.g. 'example.com').")
    return execute_tool("subfinder", args, timeout=60.0)


@mcp.tool()
def subfinder_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check the status and retrieve results of a background subdomain enumeration job.

    Args:
        job_id: UUID returned by the subfinder tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("subfinder_status", _status_args(job_id, args))


@mcp.tool()
def nmap(
    profile: str,
    target: str,
    ports: str | None = None,
    mode: str | None = None,
    confirm_token: str | None = None,
) -> str:
    """Start an asynchronous Nmap scan using predefined security profiles.

    Aggressive profiles (os, aggressive, vuln, vulners, full-ports,
    ids-audit) require an operator confirmation token via confirm_token.
    Returns a job_id immediately — poll progress with nmap_status.
    """
    cmd_args = [profile.strip(), target.strip()]
    if ports:
        cmd_args.append(ports.strip())
    if mode:
        cmd_args.append(mode.strip())
    if confirm_token:
        cmd_args.extend(["--confirm-token", confirm_token.strip()])
    return execute_tool("nmap", cmd_args, timeout=60.0)


@mcp.tool()
def nmap_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check progress and retrieve results for an asynchronous Nmap job.

    Args:
        job_id: UUID returned by the nmap tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("nmap_status", _status_args(job_id, args))


@mcp.tool()
def nuclei_audit(args: list[str] | None = None) -> str:
    """Start background passive technology and HTTP header/SSL configuration discovery."""
    return execute_tool("nuclei_audit", args, timeout=100.0)


@mcp.tool()
def nuclei_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check status and retrieve findings for an informational audit job.

    Args:
        job_id: UUID returned by the nuclei_audit tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("nuclei_status", _status_args(job_id, args), timeout=100.0)


@mcp.tool()
def naabu(args: list[str] | None = None) -> str:
    """Asynchronous port discovery scan using built-in security profiles OR custom port ranges.

    Returns a job_id immediately. Check results using: job_status <job_id> or
    naabu_status <job_id>.

    Args:
        args: Positional list [target] or [target, ports]. `target` is an
          IPv4 address or hostname (scheme/path/port are stripped). The
          optional second element is either a built-in profile name
          ('quick' (default), 'standard', 'extended', 'web', 'databases',
          'network_mgmt', 'full') or a custom port specification such as
          '80', '80,443', '8000-8080', or 'u:53,u:123'.
    """
    return execute_tool("naabu", args or [], timeout=60.0)


@mcp.tool()
def naabu_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check status and retrieve results for a background Naabu port scan.

    Args:
        job_id: UUID returned by the naabu tool (same convention as nmap_status).
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    # MS-01: skills и runbooks зовут naabu_status(job_id=...). Раньше параметр
    # был только `args`, и такой вызов падал на валидации схемы инструмента.
    # Batch 21.5: та же логика вынесена в _status_args() для ВСЕХ *_status.
    return execute_tool("naabu_status", _status_args(job_id, args))


@mcp.tool()
def gobuster(args: list[str] | None = None) -> str:
    """Asynchronous directory / DNS / vhost brute-forcing with Gobuster (hardened wrapper).

    Returns a job_id immediately. Poll results using: gobuster_status <job_id> or
    job_status <job_id>.
    """
    return execute_tool("gobuster", args, timeout=60.0)


@mcp.tool()
def gobuster_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Check status and retrieve structured findings of a background gobuster job.

    Args:
        job_id: UUID returned by the gobuster tool.
        args: Legacy positional fallback, e.g. ['<job_id>'].
    """
    return execute_tool("gobuster_status", _status_args(job_id, args))


# ============================================================
# EASM Persistence, Asset Lifecycle & Delta Diffing
# ============================================================


@mcp.tool()
def asset_manage(
    action: str,
    target: str | None = None,
    asset_type: str | None = None,
    ownership: str | None = None,
    lifecycle: str | None = None,
    notes: str | None = None,
    event_ids: list[int] | None = None,
    limit: int | None = None,
    format: str | None = None,
    events_limit: int | None = None,
    include_acknowledged: bool | None = None,
    keep_snapshots: int | None = None,
    ack_retention_days: int | None = None,
    keep_runs: int | None = None,
    observation_retention_days: int | None = None,
    include_graph: bool | None = None,
    options: dict | str | None = None,
) -> str:
    """Manage EASM asset inventory, ownership tags, lifecycle states, and event acknowledgements.

    Args:
        action: 'upsert', 'get', 'list', 'set_ownership', 'set_lifecycle',
          'ack', 'maintain' (forced assets.db maintenance: snapshot
          rotation, acknowledged-event purge, SQLite compaction), or
          'export' (Batch 15 / PR-4: compact per-asset report built from
          the latest snapshot of each source_tool plus the events journal;
          options: format='markdown'|'json' (default 'markdown'),
          events_limit=1..200 (default 50), include_acknowledged=bool), or
          'health' (Batch 19 / PR-8: read-only compact storage/quota health
          snapshot — assets.db & fact_graph.db sizes and row counts, api_cache
          occupancy, remaining daily quotas, jobs directory stats, screenshot
          directory size, last maintenance timestamps; no options, runs no
          rotation/VACUUM; 'maintain' also returns the same compact 'health'
          block in its response).
        target: Domain, subdomain, IP, or URL (for 'export': exact target or numeric asset_id).
        asset_type: 'domain', 'subdomain', 'ip', 'url', or 'dns_record'.
        ownership: 'verified', 'observed', or 'ignored'.
        lifecycle: 'active', 'superseded', or 'archived'.
        notes: Optional free-text notes.
        event_ids: Optional list of event IDs to acknowledge (for action='ack').
        limit: Max records for action='list' (default 100).
        format: export only — report format 'markdown'|'json' (default 'markdown').
        events_limit: export only — max journal events in the report (1..200, default 50).
        include_acknowledged: export only — include already-acknowledged events (default True).
        keep_snapshots: maintain only — snapshots kept per (asset_id, source_tool) (default 30).
        ack_retention_days: maintain only — purge acknowledged events older than N days (default 90).
        keep_runs: maintain only (Batch 18) — latest fact_graph.db scan_runs kept (default 100).
        observation_retention_days: maintain only (Batch 18) — purge fact_graph.db
          observations tied to runs older than N days (default 90).
        include_graph: maintain only (Batch 18) — also maintain fact_graph.db
          (default True); graph maintenance counters arrive in the nested 'graph' block.
        options: Optional extra options object OR its JSON string; merged with the
          flat parameters above (flat parameters win on conflict). Invalid JSON
          or a non-object value is an explicit error, never silently ignored.
    """
    # Batch 16: 'export'/'maintain' параметры раньше молча отсекались схемой
    # FastMCP (клиентские options/keep_snapshots/... не доходили до
    # tools/asset_manage.py). Теперь: явные плоские параметры + опциональный
    # options (dict или JSON-строка), слияние с приоритетом плоских аргументов.
    # 'limit' уходит в opts только когда задан явно: безусловный дефолт 100
    # ломал строгие whitelist'ы validate() для export/maintain (unknown key).
    # Дефолт 100 для action='list' применяется в tools/asset_manage.execute().
    opts: dict = {}
    if limit is not None:
        opts["limit"] = limit
    if asset_type:
        opts["asset_type"] = asset_type
    if ownership:
        opts["ownership"] = ownership
    if lifecycle:
        opts["lifecycle"] = lifecycle
    if notes is not None:
        opts["notes"] = notes
    if event_ids is not None:
        opts["event_ids"] = event_ids
    flat = {
        key: value
        for key, value in (
            ("format", format),
            ("events_limit", events_limit),
            ("include_acknowledged", include_acknowledged),
            ("keep_snapshots", keep_snapshots),
            ("ack_retention_days", ack_retention_days),
            ("keep_runs", keep_runs),
            ("observation_retention_days", observation_retention_days),
            ("include_graph", include_graph),
        )
        if value is not None
    }
    if options is not None:
        if isinstance(options, str):
            try:
                parsed = json.loads(options)
            except json.JSONDecodeError as exc:
                # Batch 19.1: единый конверт с API-ветками валидации
                # (code + http_status), чтобы у клиента не было двух форм ошибок.
                return json.dumps(
                    {
                        "status": "error",
                        "error": f"Invalid 'options' JSON: {exc}",
                        "code": "validation_error",
                        "http_status": 400,
                    },
                    ensure_ascii=False,
                )
        else:
            parsed = options
        if not isinstance(parsed, dict):
            return json.dumps(
                {
                    "status": "error",
                    "error": "'options' must be a JSON object (mapping)",
                    "code": "validation_error",
                    "http_status": 400,
                },
                ensure_ascii=False,
            )
        # Приоритет у явных плоских аргументов, если заданы оба.
        opts.update(parsed)
        opts.update(flat)
    elif flat:
        opts.update(flat)

    cmd_args = [
        str(action).strip().lower(),
        str(target or "").strip(),
        json.dumps(opts, ensure_ascii=False),
    ]
    return execute_tool("asset_manage", cmd_args)


@mcp.tool()
def asset_snapshot(
    target: str,
    source_tool: str,
    payload: dict | str,
    asset_type: str | None = None,
    ownership: str | None = None,
) -> str:
    """Save a normalized tool output snapshot into SQLite and compute delta events against the previous state.

    Args:
        target: Target domain, subdomain, IP, or URL.
        source_tool: Tool name that produced the data (e.g. 'subfinder', 'naabu',
          'dnsx', 'doh_dns', 'httpx').
        payload: Raw tool output JSON object/string OR a 36-char job_id UUID from
          a finished background job.
        asset_type: Optional initial type ('domain', 'subdomain', 'ip', 'url', 'dns_record'); preserved if asset already exists (use asset_manage to change).
        ownership: Optional initial ownership ('verified', 'observed', 'ignored'); preserved if asset already exists (use asset_manage to change).
    """
    serialized_payload = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
    cmd_args = [
        str(target).strip(),
        str(source_tool).strip().lower(),
        serialized_payload,
        str(asset_type or ""),
        str(ownership or ""),
    ]
    return execute_tool("asset_snapshot", cmd_args)


@mcp.tool()
def asset_diff(
    target: str | None = None,
    include_acknowledged: bool = False,
    limit: int = 50,
) -> str:
    """Retrieve compact delta events (new subdomains, opened/closed ports, DNS/TLS/policy changes).

    Args:
        target: Optional target filter (omit for all active non-ignored assets).
        include_acknowledged: If True, includes previously acknowledged events.
        limit: Maximum number of events to return (default 50).
    """
    cmd_args = [
        str(target or "").strip(),
        "true" if include_acknowledged else "false",
        str(int(limit)),
    ]
    return execute_tool("asset_diff", cmd_args)


# ============================================================
# Fact Graph: lightweight SQLite facts & delta diffs (Batch 9)
# ============================================================


@mcp.tool()
def graph_upsert(
    entities: list[dict] | None = None,
    relations: list[dict] | None = None,
    run_id: str | None = None,
    target: str | None = None,
    runbook: str | None = None,
) -> str:
    """Idempotently upsert facts (entities) and links (relations) into the SQLite fact graph.

    Existing entities/relations are updated in place (last_seen, seen_count++, merged
    meta); secrets in meta are redacted before storage. Pass run_id to register a
    scan run and record observed relations for later graph_diff.

    Args:
        entities: List of {kind, value, meta?}; kind ∈ domain|subdomain|ip|asn|port|
          service|cert|org|url. Max 500 per call.
        relations: List of {src_kind, src_value, rel_type, dst_kind, dst_value,
          source_tool, confidence?, meta?}; rel_type ∈ resolves_to|belongs_to_asn|
          exposes_port|runs_service|serves_cert|redirects_to|hosts_url|owned_by|
          subdomain_of; confidence ∈ confirmed|inferred (default inferred). Max 500.
        run_id: Optional scan run identifier (requires target or runbook).
        target: Optional target associated with run_id.
        runbook: Optional runbook name associated with run_id.
    """
    opts: dict = {}
    if entities:
        # Batch 9.2: meta может содержать не-строковые значения — сериализуем
        # как есть (json.dumps справится), но сами entities обязаны быть dicts.
        opts["entities"] = entities
    if relations:
        opts["relations"] = relations
    if run_id:
        opts["run_id"] = str(run_id).strip()
    if target:
        opts["target"] = str(target).strip()
    if runbook:
        opts["runbook"] = str(runbook).strip()
    if not opts.get("entities") and not opts.get("relations"):
        raise ValueError("At least one of 'entities' or 'relations' is required.")
    return execute_tool("graph_upsert", [json.dumps(opts, ensure_ascii=False)])


def _graph_int(value, field: str) -> int:
    """Безопасная конвертация числовых параметров graph_* в int ( Friendly ошибка )."""
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ValueError(f"Parameter '{field}' must be an integer") from None


@mcp.tool()
def graph_query(
    kind: str,
    value: str,
    depth: int = 1,
    rel_types: list[str] | None = None,
    since: str | None = None,
    limit: int = 50,
) -> str:
    """Traverse the fact graph from a root (kind, value) within depth 1-2 hops.

    Args:
        kind: Root entity kind ('domain', 'subdomain', 'ip', 'asn', 'port',
          'service', 'cert', 'org', 'url').
        value: Root entity value (normalized: strip + lowercase).
        depth: Hop depth, 1 or 2 (values > 2 are rejected).
        rel_types: Optional list of relation types to follow.
        since: Optional ISO-8601 filter (only relations last seen at/after).
        limit: Max edges returned (default 50, maximum 200).
    """
    opts: dict = {
        # Batch 9.2: нормализация здесь дублирует graph_upsert (strip+lower) —
        # запрос по "AS202051" находит узел "as202051" независимо от регистра
        # клиента (query_graph нормализует повторно, это cheap idempotent).
        "kind": str(kind).strip().lower(),
        "value": str(value).strip().lower(),
        "depth": _graph_int(depth, "depth"),
        "limit": _graph_int(limit, "limit"),
    }
    if rel_types:
        opts["rel_types"] = [str(item) for item in rel_types]
    if since:
        opts["since"] = str(since).strip()
    return execute_tool("graph_query", [json.dumps(opts, ensure_ascii=False)])


@mcp.tool()
def graph_diff(
    target: str | None = None,
    base_run_id: str | None = None,
    head_run_id: str | None = None,
    since: str | None = None,
) -> str:
    """Deterministic delta-diff between two graph scan runs (or everything after `since`).

    Without explicit run ids, the two latest scan_runs for `target` are used.
    Returns added/removed/changed relations plus summary counts.

    Args:
        target: Target associated with the scan runs (mutually exclusive with since).
        base_run_id: Older run id (must be paired with head_run_id).
        head_run_id: Newer run id (must be paired with base_run_id).
        since: ISO-8601 timestamp — list all relations updated at/after it.
    """
    opts: dict = {}
    if target:
        opts["target"] = str(target).strip()
    if base_run_id:
        opts["base_run_id"] = str(base_run_id).strip()
    if head_run_id:
        opts["head_run_id"] = str(head_run_id).strip()
    if since:
        opts["since"] = str(since).strip()
    if not opts.get("since") and not opts.get("target"):
        raise ValueError("Either 'target' or 'since' is required.")
    return execute_tool("graph_diff", [json.dumps(opts, ensure_ascii=False)])


# Batch 10: описание MCP-инструмента и его list-ответ формируются динамически
# из реестра ранбуков (tools/runbook.py: list_runbooks) — никакого захардкоженного
# списка. Фолбэк на статический перечень — только если реестр не читается.
def _runbook_names_for_description() -> str:
    try:
        from tools.runbook import list_runbooks

        names = ", ".join(repr(item["name"]) for item in list_runbooks())
        if names:
            return names
    except Exception:
        pass
    return "'domain-baseline', 'delta-watch', 'ip-triage', 'quick-triage', 'perimeter', 'deep-dfir'"


@mcp.tool(
    description=(
        "Retrieve a declarative YAML audit runbook contract "
        "(or list all available runbooks if name is omitted). "
        "Available runbooks (built dynamically from the runbook registry): "
        f"{_runbook_names_for_description()}."
    )
)
def get_runbook(
    name: str | None = None,
) -> str:
    """Retrieve a declarative YAML audit runbook contract (or list all available runbooks if name is omitted).

    Available runbooks are listed dynamically from the runbook registry
    (configs/runbooks/*.yaml — see tools/runbook.py); omit `name` to enumerate all.

    Args:
        name: Runbook identifier. Omit to list all registered runbooks.
    """
    cmd_args = [str(name).strip()] if name else []
    return execute_tool("get_runbook", cmd_args)


# ============================================================
# Declarative Workflow Pipelines (configs/workflows/*.yaml)
# ============================================================


@mcp.tool()
def workflow_list(
    name: str | None = None,
) -> str:
    """List available declarative workflow pipelines (or show one pipeline's steps).

    Unlike get_runbook (text-only contract for the agent), workflows are
    EXECUTABLE pipelines orchestrated step-by-step via workflow_run.

    Args:
        name: Workflow identifier (e.g. 'domain_triage'). Omit to list all.
    """
    cmd_args = [str(name).strip()] if name else []
    return execute_tool("workflow_list", cmd_args)


@mcp.tool()
def workflow_run(
    workflow: str | None = None,
    target: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Launch a declarative workflow pipeline in the background (async job).

    The runner executes every step through the standard tool pipeline
    (policy + VPN gate + audit), supports parallel stages and conditional
    steps, polls async sub-tasks (testssl/nuclei) until completion, and
    reports honest degraded/partial status. Returns a job_id immediately;
    poll progress via workflow_status(job_id) or job_status(job_id).

    Args:
        workflow: Workflow name, e.g. 'domain_triage' | 'cluster_recheck' |
          'deep_web_audit' (see workflow_list).
        target: Single domain (domain workflows) or comma/space-separated
          domain/IP list, up to 50 targets (target_list workflows).
        args: Legacy argument list fallback ([workflow_name, target]).
    """
    if args:
        return execute_tool("workflow_run", args, timeout=30.0)
    if not workflow or not workflow.strip():
        raise ValueError("'workflow' is required (see workflow_list)")
    if not target or not str(target).strip():
        raise ValueError("'target' is required")
    return execute_tool(
        "workflow_run",
        [str(workflow).strip(), str(target).strip()],
        timeout=30.0,
    )


@mcp.tool()
def workflow_status(
    job_id: str | None = None,
    args: list[str] | None = None,
) -> str:
    """Workflow job progress: per-step results, degraded state and summary.

    Args:
        job_id: UUID returned by workflow_run.
        args: Legacy argument list fallback ([job_id]).
    """
    return execute_tool("workflow_status", _status_args(job_id, args))


# ============================================================
# Main Entry Point
# ============================================================


def main() -> None:
    print(
        f"[scanner-mcp] listening on {MCP_HOST}:{MCP_PORT}",
        flush=True,
    )
    mcp.run(
        transport="streamable-http",
    )


if __name__ == "__main__":
    main()
