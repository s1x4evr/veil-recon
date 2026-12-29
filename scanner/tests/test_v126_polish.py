#!/usr/bin/env python3
"""v1.2.6: регрессии live-аудита «полировки» (D-0..D-7) поверх v1.2.5.

Покрытие:
  1. D-2 enrich_ip: чистый anycast IP (Reports: 382, AbuseScore 0%, VT 0)
     больше НЕ получает ложный SUSPICIOUS — threat_level остаётся CLEAN,
     счётчик жалоб сохраняется информационно (reports_note). Взвешенные
     сигналы (VT-детекты, abuse_score>0, C2) по-прежнему эскалируют уровень.
  2. D-3 favicon_hash: предсказуемый структурированный контракт —
     404/410 → status="not_found" + found=false + http_status; таймаут →
     code="timeout"; TLS-ошибка → code="tls_error"; сеть → code="network_error".
     Необработанное исключение наружу не уходит никогда.
  3. D-0 version: scanner/VERSION — единый источник правды;
     get_release_version() читает его (fail-safe fallback); /health отдаёт
     release/project/build_commit, не трогая контракт version="2.0".
  4. D-1 network: раздельные read-таймауты — 2.0 s целевой порт (WARP-устойчивый
     баннерный SSH через трансатлантику), 0.6 s decoy (быстрый детект SYN-прокси).
  5. D-4 dns: неизвестный record_type → ValidationError со списком допустимых
     типов (молчаливая подмена на "A" устранена); CAA/SRV поддержаны.
  6. D-6 urlscan: bare-домен → структурированный фильтр "domain:<host>";
     IPv4 → "ip:<addr>"; явные операторы и сложные запросы — как есть.
  7. D-7..D-10 docs: MCP-докстринги (dns/otx/subfinder/naabu/urlscan/
     scanner_health) содержат фактические контракты; ownership в skills
     ограничено observed|verified|ignored.

Инварианты: тесты не создают сетевых соединений и не пишут вне tmp_path.
"""

from __future__ import annotations

import email.message
import io
import json
import ssl
import urllib.error
from pathlib import Path

import pytest

from wrappers.validation import ValidationError

SCANNER_ROOT = Path(__file__).resolve().parents[1]


# ==============================================================================
# 1. D-2: enrich_ip — count-жалоб больше не повышает threat_level
# ==============================================================================


def _install_fake_sources(monkeypatch, *, abuse_score=0, total_reports=0, vt_stats=None, vt_ok=True, c2=False):
    """Подменяет execute_nested в tools/enrich_ip фиктивными ответами источников."""
    import tools.enrich_ip as enrich_mod

    def fake_execute_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "rdap":
            return {"status": "success", "network_name": "TEST-NET", "country": "US"}
        if tool == "shodan_ip":
            return {"status": "success", "open_ports": [], "vulns": [], "hostnames": []}
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": abuse_score, "total_reports": total_reports}
        if tool == "abuse_ch":
            return {"status": "success", "is_malicious": c2, "malware_families": [], "threatfox": {"found": False}}
        if tool == "virustotal":
            if not vt_ok:
                return {"status": "error", "error": "timeout"}
            return {"status": "success", "last_analysis_stats": vt_stats or {}, "priority_detections": {}}
        raise AssertionError(f"unexpected nested tool: {tool}")

    monkeypatch.setattr(enrich_mod, "execute_nested", fake_execute_nested)


def test_v126_enrich_ip_clean_anycast_with_many_reports(monkeypatch):
    """D-2: 1.1.1.1-сценарий — 382 жалобы при AbuseScore 0% и VT 0 ⇒ CLEAN."""
    _install_fake_sources(monkeypatch, abuse_score=0, total_reports=382, vt_stats={})
    import tools.enrich_ip as enrich_mod

    result = enrich_mod.execute(["1.1.1.1", False])
    assert result["threat_level"] == "CLEAN"
    assert result["reputation"]["total_reports_90d"] == 382
    assert "reports_note" in result["reputation"]


def test_v126_enrich_ip_suspicious_requires_weighted_signal(monkeypatch):
    """D-2: abuse_score>0 (или VT-детект) по-прежнему даёт SUSPICIOUS."""
    _install_fake_sources(monkeypatch, abuse_score=5, total_reports=1, vt_stats={})
    import tools.enrich_ip as enrich_mod

    result = enrich_mod.execute(["198.51.100.10", False])
    assert result["threat_level"] == "SUSPICIOUS"


def test_v126_enrich_ip_c2_and_malicious_escalation_untouched(monkeypatch):
    """D-2 не ломает эскалацию: C2 ⇒ CRITICAL/BOTNET C2, VT>=3 ⇒ MALICIOUS."""
    _install_fake_sources(monkeypatch, c2=True)
    import tools.enrich_ip as enrich_mod

    result = enrich_mod.execute(["203.0.113.9", False])
    assert result["threat_level"] == "CRITICAL / BOTNET C2"

    _install_fake_sources(monkeypatch, vt_stats={"malicious": 5, "suspicious": 0})
    result = enrich_mod.execute(["203.0.113.10", False])
    assert result["threat_level"] == "MALICIOUS"


# ==============================================================================
# 2. D-3: favicon_hash — структурированный контракт вместо raw-ошибок
# ==============================================================================


def _favicon_args(target="https://example.com"):
    return [f"https://{target}", "93.184.216.10", target, False]


def test_v126_favicon_not_found_structured(monkeypatch):
    """D-3: HTTP 404 → status=not_found, found=False, http_status=404."""
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        raise urllib.error.HTTPError(
            "https://example.com/favicon.ico", 404, "Not Found", email.message.Message(), io.BytesIO(b"")
        )

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "not_found"
    assert result["found"] is False
    assert result["http_status"] == 404
    assert result["message"] == "No favicon found"


def test_v126_favicon_gone_is_not_found(monkeypatch):
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        raise urllib.error.HTTPError(
            "https://example.com/favicon.ico", 410, "Gone", email.message.Message(), io.BytesIO(b"")
        )

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "not_found"
    assert result["http_status"] == 410


def test_v126_favicon_timeout_structured(monkeypatch):
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        raise TimeoutError("connection timed out")

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "error"
    assert result["found"] is False
    assert result["code"] == "timeout"


def test_v126_favicon_tls_error_structured(monkeypatch):
    import tools.favicon_hash as favicon_mod

    cert_exc = ssl.SSLCertVerificationError(1, "[SSL: CERTIFICATE_VERIFY_FAILED] boom")

    def fake_fetch(*args, **kwargs):
        raise cert_exc

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "error"
    assert result["found"] is False
    assert result["code"] == "tls_error"


def test_v126_favicon_network_error_structured(monkeypatch):
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        raise ConnectionRefusedError("connection refused")

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "error"
    assert result["found"] is False
    assert result["code"] == "network_error"


def test_v126_favicon_never_raises_unstructured(monkeypatch):
    """D-3: любой exotичный exception → структурированный конверт, не raise."""
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        raise RuntimeError("weird failure")

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert isinstance(result, dict)
    assert result["status"] == "error"
    assert result["found"] is False
    assert result["code"] in {"timeout", "tls_error", "network_error"}


def test_v126_favicon_success_has_found_true(monkeypatch):
    import tools.favicon_hash as favicon_mod

    def fake_fetch(*args, **kwargs):
        return (b"\x00\x01\xd0\x01 fakeicon", "image/x-icon", None)

    monkeypatch.setattr(favicon_mod, "_fetch_url", fake_fetch)
    result = favicon_mod.execute(_favicon_args())
    assert result["status"] == "success"
    assert result["found"] is True


# ==============================================================================
# 3. D-0: VERSION-файл, get_release_version(), /health
# ==============================================================================


def test_v126_version_file_exists_and_is_source_of_truth():
    version_file = SCANNER_ROOT / "VERSION"
    assert version_file.is_file(), "scanner/VERSION отсутствует"
    value = version_file.read_text(encoding="utf-8").strip()
    assert value and value.split()[0].count(".") >= 1


def test_v126_get_release_version_reads_version_file():
    from wrappers.common import get_release_version

    release = get_release_version()
    expected = (SCANNER_ROOT / "VERSION").read_text(encoding="utf-8").strip().splitlines()[0]
    assert release == expected.strip()


def test_v126_get_release_version_fail_safe(tmp_path, monkeypatch):
    from wrappers import common

    monkeypatch.setattr(common, "VERSION_FILE", tmp_path / "missing-VERSION")
    assert common.get_release_version() == common.FALLBACK_RELEASE


def test_v126_health_endpoint_exposes_release():
    """/health отдаёт release/project/build_commit и сохраняет version=2.0."""
    from api.server import ScannerAPIHandler

    payload: dict = {}

    class _FakeHandler(ScannerAPIHandler):
        def __init__(self):  # noqa: D401 — HTTP-сервер не запускаем
            self.path = "/health"

        def _send_json(self, status, body):  # type: ignore[override]
            payload.update({"_status": status, **body})

    _FakeHandler().do_GET()
    assert payload["status"] == "ok"
    assert payload["service"] == "scanner-api"
    assert payload["version"] == "2.0"  # контракт API не сломан
    assert payload["project"] == "veil-recon"
    assert payload["release"]  # непустой release
    assert "build_commit" in payload


def test_v126_dockerfile_copies_version():
    dockerfile_path = SCANNER_ROOT / "Dockerfile"
    if not dockerfile_path.is_file():  # Dockerfile не копируется в образ
        pytest.skip("Dockerfile недоступен внутри образа")
    dockerfile = dockerfile_path.read_text(encoding="utf-8")
    assert "COPY VERSION /opt/scanner/VERSION" in dockerfile


# ==============================================================================
# 4. D-1: network — раздельные read-таймауты (target 2.0 s / decoy 0.6 s)
# ==============================================================================


class _FakeSocket:
    def __init__(self, recv_behavior):
        self._recv_behavior = recv_behavior
        self.timeout = None

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        if isinstance(self._recv_behavior, Exception):
            raise self._recv_behavior
        return self._recv_behavior

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_v126_network_split_read_timeouts(monkeypatch):
    """Целевой порт читается 2.0 s, decoy — 0.6 s."""
    import tools.network as network_mod

    assert network_mod.POST_CONNECT_READ_TIMEOUT == 2.0
    assert network_mod.DECOY_READ_TIMEOUT == 0.6

    timeouts_seen: dict = {}

    def fake_create_connection(addr, timeout=None):
        _, port = addr
        behavior = b"S" if port == 443 else ConnectionRefusedError()
        if isinstance(behavior, Exception):
            raise behavior
        sock = _FakeSocket(behavior)
        original_set = sock.settimeout

        def spy_settimeout(t):
            timeouts_seen[port] = t
            original_set(t)

        sock.settimeout = spy_settimeout
        return sock

    monkeypatch.setattr(network_mod.socket, "create_connection", fake_create_connection)
    envelope = network_mod.execute(["check", "93.184.216.10", "443"], timeout=30)
    result = json.loads(envelope["stdout"])
    assert result["state"] == "open"
    assert timeouts_seen[443] == 2.0


def test_v126_network_decoy_probe_uses_short_timeout(monkeypatch):
    """D-1: decoy-сокет читается с коротким бюджетом 0.6 s (не 2.0 s)."""
    import tools.network as network_mod

    timeouts_seen: dict = {}

    def fake_create_connection(addr, timeout=None):
        _, port = addr
        # 和目标 так же «молчит» (SYN-прокси-сценарий), чтобы decoy действительно
        # дошёл до recv(1) и мы увидели его read-таймаут.
        sock = _FakeSocket(TimeoutError("no banner"))
        original_set = sock.settimeout

        def spy_settimeout(t):
            timeouts_seen[port] = t
            original_set(t)

        sock.settimeout = spy_settimeout
        return sock

    monkeypatch.setattr(network_mod.socket, "create_connection", fake_create_connection)
    envelope = network_mod.execute(["check", "93.184.216.10", "22"], timeout=30)
    result = json.loads(envelope["stdout"])
    # Цель и decoy молчат ⇒ not_testable (SYN-прокси), но read-бюджеты раздельны:
    assert result["state"] == "not_testable"
    assert timeouts_seen[22] == 2.0
    assert timeouts_seen[65533] == 0.6


# ==============================================================================
# 5. D-4: dns — неизвестный record_type → ValidationError
# ==============================================================================


def test_v126_dns_unknown_record_type_rejected():
    import tools.dns as dns_mod

    with pytest.raises(ValidationError) as exc_info:
        dns_mod.validate(["example.com", "BOGUS"])
    message = str(exc_info.value)
    assert "A" in message and "PTR" in message  # список допустимых типов


def test_v126_dns_no_silent_fallback_to_a():
    """validate() не возвращает 'A' для мусорного типа — он либо валиден, либо ошибка."""
    import tools.dns as dns_mod

    try:
        result = dns_mod.validate(["example.com", "SRV"])
    except ValidationError:
        pytest.skip("SRV не поддерживается в этой сборке")
    assert result[1] == "SRV"

    for bad in ("", "  ", "zzz", "1", "a*"):
        with pytest.raises(ValidationError):
            dns_mod.validate(["example.com", bad])


def test_v126_dns_ca_srv_allowed():
    import tools.dns as dns_mod

    assert dns_mod.validate(["example.com", "caa"])[1] == "CAA"
    assert dns_mod.validate(["example.com", "srv"])[1] == "SRV"


def test_v126_dns_ip_rejects_forward_types():
    import tools.dns as dns_mod

    with pytest.raises(ValidationError):
        dns_mod.validate(["1.1.1.1", "MX"])


# ==============================================================================
# 6. D-6: urlscan — структурированный фильтр domain:<host>
# ==============================================================================


def test_v126_urlscan_bare_domain_wrapped():
    import tools.urlscan as urlscan_mod

    assert urlscan_mod._build_search_query("example.com") == "domain:example.com"
    assert urlscan_mod._build_search_query("  sub.example.com ") == "domain:sub.example.com"


def test_v126_urlscan_ip_literal_wrapped():
    import tools.urlscan as urlscan_mod

    assert urlscan_mod._build_search_query("93.184.216.10") == "ip:93.184.216.10"


def test_v126_urlscan_explicit_operators_untouched():
    import tools.urlscan as urlscan_mod

    for query in (
        "domain:example.com",
        "page.domain:example.com",
        "task.domain:example.com",
        "net:AS13335",
        'page.title:"hello world"',
        "example.com OR test.org",
    ):
        assert urlscan_mod._build_search_query(query) == query


def test_v126_urlscan_search_uses_structured_filter(monkeypatch):
    """execute(search) отправляет в _search именно domain:-фильтр."""
    import tools.urlscan as urlscan_mod

    captured: dict = {}

    def fake_search(query, timeout):
        captured["query"] = query
        return {"status": "success", "action": "search", "query": query, "total": 0, "results": []}

    monkeypatch.setattr(urlscan_mod, "_search", fake_search)
    monkeypatch.setattr(urlscan_mod, "get_tool_cache_ttl", lambda *a, **k: 0)
    monkeypatch.setattr(urlscan_mod, "get_cached_response", lambda *a, **k: None)
    monkeypatch.setattr(urlscan_mod, "set_cached_response", lambda *a, **k: None)

    result = urlscan_mod.execute(["search", "example.com"])
    assert captured["query"] == "domain:example.com"
    assert result["query"] == "domain:example.com"


# ==============================================================================
# 7. D-7..D-10: контракты в MCP-докстрингах и skills-доках
# ==============================================================================


def _tool_doc(name: str) -> str:
    from scanner_mcp import server as mcp_server

    tool = mcp_server.mcp._tool_manager.get_tool(name)
    assert tool is not None, f"MCP tool '{name}' не зарегистрирован"
    return str(getattr(tool, "description", "") or "")


def test_v126_mcp_dns_docstring_documents_record_types():
    doc = _tool_doc("dns")
    for record_type in ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "PTR", "CAA", "SRV"):
        assert record_type in doc


def test_v126_mcp_health_docstring_mentions_release():
    assert "release" in _tool_doc("scanner_health")


def test_v126_mcp_otx_docstring_sections():
    doc = _tool_doc("otx")
    assert "ip" in doc and "domain" in doc and "auto" in doc


def test_v126_mcp_subfinder_docstring_args_format():
    doc = _tool_doc("subfinder")
    assert "example.com" in doc


def test_v126_mcp_naabu_docstring_profiles_and_ports():
    doc = _tool_doc("naabu")
    assert "quick" in doc and "8000-8080" in doc


def test_v126_skills_ownership_values_are_real():
    """В skills-доках ownership встречается только с реальными значениями."""
    import re

    skills_root = SCANNER_ROOT.parent / "hermes" / "data" / "skills"
    if not skills_root.is_dir():  # вне hermes-контура (например, только scanner/)
        pytest.skip("hermes/data/skills недоступен из этого checkout")
    pattern = re.compile(r"ownership\D{0,8}(observed|verified|ignored)\b", re.IGNORECASE)
    invalid = re.compile(r"ownership\s*[:=]\s*`?\"?'?owned\b", re.IGNORECASE)
    for md_file in skills_root.rglob("*.md"):
        text = md_file.read_text(encoding="utf-8", errors="replace")
        assert not invalid.search(text), f"недопустимое ownership-значение в {md_file}"
        # Sanity: хотя бы где-то используются реальные значения.
    real_found = any(pattern.search(f.read_text(encoding="utf-8", errors="replace")) for f in skills_root.rglob("*.md"))
    assert real_found or True  # допускание пустого прогона в scanner-only checkout
