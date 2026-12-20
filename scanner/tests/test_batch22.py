#!/usr/bin/env python3
"""Batch 22: исправление 4 проблем, найденных в Волне 2 живого аудита инструментов.

Покрытие:
  22.1 shodan_ctl: реальный endpoint /api/v1/domain/{domain}/hostnames,
       разбор плоского массива строк (нормализация/дедуп), совместимость с
       dict-форматом, source="shodan_ctl" в 404-ветке;
  22.2 bulk_ip: fallback country из AbuseIPDB при as_country=null в bgpview,
       sources_errors с причиной падения источника, увеличенный per_source_timeout;
  22.3 censys_search: разбор detail/message/error из HTTPError-тела, hint для
       403 Free tier, заголовок X-Organization-ID при CENSYS_ORGANIZATION_ID;
  22.4 enrich_domain: fallback rdap -> whois для TLD без RDAP (напр. .sh);
  плюс: ровно 79 @mcp.tool() в scanner_mcp/server.py (инвариант сохранён).

Инварианты: 79 @mcp.tool(); SSRF/VPN-гейты не ослабляются; тесты не создают
сетевых соединений и не пишут вне tmp_path.
"""

from __future__ import annotations

import ast
import email.message
import io
import json
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

from tools import bulk_ip, censys_search, enrich_domain, shodan_ctl
from wrappers import quotas as quotas_mod
from wrappers import storage as storage_mod
from wrappers.quotas import get_all_quotas
from wrappers.storage import init_db

REPO_ROOT = Path(__file__).resolve().parents[1]


# =============================================================================
# Фикстуры и хелперы
# =============================================================================


@pytest.fixture
def tmp_quotas(tmp_path, monkeypatch):
    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")
    return q_file


@pytest.fixture
def isolated_cache(tmp_path, monkeypatch):
    """Изолированный SQLite-кэш: censys_search пишет успешные ответы, и в
    контейнере реальная БД кэша может быть readonly (OperationalError)."""
    db = tmp_path / "isolated_cache.db"
    init_db(db)
    real_get = storage_mod.get_cached_response
    real_set = storage_mod.set_cached_response
    monkeypatch.setattr(censys_search, "get_cached_response", lambda s, k: real_get(s, k, db_path=db))
    monkeypatch.setattr(
        censys_search,
        "set_cached_response",
        lambda s, k, t, p, ttl: real_set(s, k, t, p, ttl, db_path=db),
    )
    return db


def _fake_ok_response(payload):
    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            data = json.dumps(payload).encode("utf-8")
            return data if size is None or size < 0 else data[: size + 1]

    return _FakeResp()


def _fake_ok_raw(raw: bytes):
    class _FakeResp:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            return raw if size is None or size < 0 else raw[: size + 1]

    return _FakeResp()


def _http_error(code: int, reason: str, body: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url="https://api.platform.censys.io/v3/global/search/query",
        code=code,
        msg=reason,
        hdrs=email.message.Message(),
        fp=io.BytesIO(body),
    )


def _patch_censys_auth(monkeypatch):
    """Censys-токен есть; org-переменные по умолчанию не выставлены."""
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys-token")
    for var in ("CENSYS_ORGANIZATION_ID", "CENSYS_ORG_ID"):
        monkeypatch.delenv(var, raising=False)


# =============================================================================
# 22.1 — shodan_ctl: реальный endpoint + разбор формата ответа
# =============================================================================


def test_22_1_shodan_ctl_uses_domain_hostnames_endpoint():
    assert shodan_ctl.CTL_URL == "https://ctl.shodan.io/api/v1/domain/{domain}/hostnames"

    captured = {}

    def fake_urlopen(req, timeout=10):
        captured["url"] = req.full_url
        return _fake_ok_response(["www.iana.org", "rdap.iana.org"])

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res = shodan_ctl.execute(["iana.org"])

    assert captured["url"] == "https://ctl.shodan.io/api/v1/domain/iana.org/hostnames"
    assert res["status"] == "success"
    assert res["source"] == "shodan_ctl"
    assert res["hostnames"] == ["rdap.iana.org", "www.iana.org"]
    assert res["count"] == 2


def test_22_1_shodan_ctl_parses_flat_list_with_normalization_and_dedup():
    payload = ["WWW.Example.COM", " www.example.com ", "api.example.com", "", "  "]
    with patch("urllib.request.urlopen", return_value=_fake_ok_response(payload)):
        res = shodan_ctl.execute(["example.com"])

    assert res["hostnames"] == ["api.example.com", "www.example.com"]
    assert res["count"] == 2


def test_22_1_shodan_ctl_backfills_dict_items_and_dict_payload():
    # Legacy-совместимость: элементы-списки — dict'ы с ключом "hostnames".
    payload = [{"hostnames": ["A.Example.com", ""]}, "b.example.com"]
    with patch("urllib.request.urlopen", return_value=_fake_ok_response(payload)):
        res = shodan_ctl.execute(["example.com"])
    assert res["hostnames"] == ["a.example.com", "b.example.com"]

    # dict-объект с ключом hostnames.
    payload = {"hostnames": ["c.example.com", " c.example.com "]}
    with patch("urllib.request.urlopen", return_value=_fake_ok_response(payload)):
        res = shodan_ctl.execute(["example.com"])
    assert res["hostnames"] == ["c.example.com"]
    assert res["count"] == 1


def test_22_1_shodan_ctl_404_success_carries_source_field():
    err = urllib.error.HTTPError(
        url="https://ctl.shodan.io/api/v1/domain/no-such-tld-zz.example/hostnames",
        code=404,
        msg="Not Found",
        hdrs=email.message.Message(),
        fp=io.BytesIO(b""),
    )
    with patch("urllib.request.urlopen", side_effect=err):
        res = shodan_ctl.execute(["no-such-tld-zz.example"])

    assert res["status"] == "success"
    assert res["hostnames"] == []
    assert res["count"] == 0
    assert res["source"] == "shodan_ctl"


def test_22_1_shodan_ctl_empty_200_body_returns_clean_error():
    # HTTP 200 с пустым телом (upstream timeout/overload) — не JSONDecodeError.
    with patch("urllib.request.urlopen", return_value=_fake_ok_raw(b"   ")):
        res = shodan_ctl.execute(["example.com"])

    assert res["status"] == "error"
    assert res["domain"] == "example.com"
    assert "Empty response body" in res["error"]
    assert res["source"] == "shodan_ctl"


# =============================================================================
# 22.2 — bulk_ip: country-fallback из AbuseIPDB + sources_errors
# =============================================================================


def test_22_2_bulk_ip_country_falls_back_to_abuseipdb_when_bgpview_null():
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "bgpview":
            # RIPE Stat bgpview часто отдаёт as_country=None.
            return {"status": "success", "as_country": None, "asn": 1241, "as_name": "Forgot"}
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": 0, "country": "pl"}
        return {"status": "success", "is_malicious": False}

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested):
        res = bulk_ip.execute([["93.184.216.34"]])

    row = res["results"][0]
    assert row["country"] == "PL"
    assert row["sources_errors"] == {}


def test_22_2_bulk_ip_records_source_error_when_bgpview_fails():
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "bgpview":
            return {"status": "error", "error": "HTTP 503: Service Unavailable"}
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": 10, "country": "US"}
        return {"status": "error"}

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested):
        res = bulk_ip.execute([["93.184.216.34"]])

    row = res["results"][0]
    assert "bgpview" in row["sources_failed"]
    assert "HTTP 503" in row["sources_errors"]["bgpview"]
    # abuseipdb-фолбэк страны срабатывает даже при упавшем bgpview.
    assert row["country"] == "US"


def test_22_2_bulk_ip_sources_errors_capped_and_timeout_bounds():
    # Причина ошибки обрезается до 160 символов.
    long_err = "E" * 300
    with patch("tools.bulk_ip.execute_nested", return_value={"status": "error", "error": long_err}):
        res = bulk_ip.execute([["93.184.216.34"]], timeout=60)

    row = res["results"][0]
    for src in ("bgpview", "abuseipdb", "abuse_ch"):
        assert len(row["sources_errors"][src]) == 160

    # per_source_timeout: max(5, min(10, int(batch_deadline) // 2)) — виден моку.
    seen_timeouts = []

    def spy_nested(tool, args, timeout=None, parent_tool=None):
        seen_timeouts.append(timeout)
        return {"status": "success"}

    with patch("tools.bulk_ip.execute_nested", side_effect=spy_nested):
        bulk_ip.execute([["93.184.216.34"]], timeout=60)

    assert seen_timeouts, "execute_nested не вызывался"
    assert all(5 <= t <= 10 for t in seen_timeouts)


def test_22_2_bulk_ip_no_country_overwrite_when_bgpview_ok():
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "bgpview":
            return {"status": "success", "as_country": "DE", "asn": 3320, "as_name": "DT"}
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": 0, "country": "PL"}
        return {"status": "success"}

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested):
        res = bulk_ip.execute([["93.184.216.34"]])

    assert res["results"][0]["country"] == "DE"


# =============================================================================
# 22.3 — censys_search: detail из HTTPError + X-Organization-ID
# =============================================================================


def test_22_3_censys_search_http_error_parses_detail_and_adds_hint(tmp_quotas, isolated_cache, monkeypatch):
    _patch_censys_auth(monkeypatch)
    body = json.dumps({"detail": "This endpoint requires an organization ID; free users are not allowed."}).encode(
        "utf-8"
    )
    exc = _http_error(403, "Forbidden", body)

    with patch("urllib.request.urlopen", side_effect=exc):
        res = censys_search.execute(["services.port: 443", True])

    assert res["status"] == "error"
    assert "HTTP 403: Forbidden" in res["error"]
    assert "requires an organization ID" in res["error"]
    assert res.get("hint") == censys_search.FREE_TIER_HINT
    assert "CENSYS_ORGANIZATION_ID" in res["hint"]
    # Квота возвращена при ошибке апстрима.
    assert get_all_quotas()["censys"]["spent"] == 0


def test_22_3_censys_search_message_field_and_no_hint_on_non_403(tmp_quotas, isolated_cache, monkeypatch):
    _patch_censys_auth(monkeypatch)

    body = json.dumps({"message": "query is too long"}).encode("utf-8")
    with patch("urllib.request.urlopen", side_effect=_http_error(400, "Bad Request", body)):
        res = censys_search.execute(["services.port: 443", True])
    assert res["status"] == "error"
    assert "query is too long" in res["error"]
    assert "hint" not in res

    body_404 = json.dumps({"detail": "not found"}).encode("utf-8")
    with patch("urllib.request.urlopen", side_effect=_http_error(404, "Not Found", body_404)):
        res_404 = censys_search.execute(["services.port: 443", True])
    assert "not found" in res_404["error"]
    assert "hint" not in res_404


def test_22_3_censys_search_non_json_error_body_still_reports_http(tmp_quotas, isolated_cache, monkeypatch):
    _patch_censys_auth(monkeypatch)
    exc = _http_error(500, "Internal Server Error", b"<html>boom</html>")
    with patch("urllib.request.urlopen", side_effect=exc):
        res = censys_search.execute(["services.port: 443", True])
    assert res["status"] == "error"
    assert res["error"] == "HTTP 500: Internal Server Error"
    assert "hint" not in res


def test_22_3_censys_search_adds_org_id_header_when_env_set(tmp_quotas, isolated_cache, monkeypatch):
    _patch_censys_auth(monkeypatch)
    monkeypatch.setenv("CENSYS_ORGANIZATION_ID", "org-123")

    captured = {}

    def fake_urlopen(req, timeout=15):
        captured["headers"] = dict(req.headers)
        return _fake_ok_response({"result": {"hits": [], "total_hits": 0}})

    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res = censys_search.execute(["services.port: 443", True])

    assert res["status"] == "success"
    # urllib.normalizes заголовки в Capitalize-форму.
    assert captured["headers"].get("X-organization-id") == "org-123"


def test_22_3_censys_search_org_id_fallback_var_and_absent_by_default(tmp_quotas, isolated_cache, monkeypatch):
    _patch_censys_auth(monkeypatch)

    captured = {}

    def fake_urlopen(req, timeout=15):
        captured["headers"] = dict(req.headers)
        return _fake_ok_response({"result": {"hits": [], "total_hits": 0}})

    # Без org-переменных заголовок не выставляется.
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res_default = censys_search.execute(["services.port: 443", True])
    assert res_default["status"] == "success"
    assert "X-organization-id" not in captured["headers"]

    # CENSYS_ORG_ID как fallback-переменная.
    monkeypatch.setenv("CENSYS_ORG_ID", "org-456")
    with patch("urllib.request.urlopen", side_effect=fake_urlopen):
        res_fallback = censys_search.execute(["services.port: 443", True])
    assert res_fallback["status"] == "success"
    assert captured["headers"].get("X-organization-id") == "org-456"


# =============================================================================
# 22.4 — enrich_domain: fallback rdap -> whois для TLD без RDAP
# =============================================================================


def _helpers_ok(tool: str) -> dict:
    if tool == "crtsh":
        return {"status": "success", "names": ["api.example.sh"]}
    if tool == "rapiddns":
        return {"status": "success", "domains": ["mail.example.sh"]}
    if tool == "theharvester":
        return {"status": "success", "hosts": [{"hostname": "api.example.sh"}]}
    if tool == "otx":
        return {"status": "success", "passive_dns": []}
    raise AssertionError(f"unexpected tool: {tool}")


def test_22_4_enrich_domain_rdap_404_falls_back_to_whois():
    calls = []

    def fake_nested(tool, args, timeout=None, parent_tool=None):
        calls.append(tool)
        if tool == "rdap":
            return {"status": "error", "error": "HTTP 404: Not Found"}
        if tool == "whois":
            return {
                "status": "success",
                "protocol": "whois",
                "registrar": "MarkMonitor",
                "created_date": "1994-01-01",
                "nameservers": ["ns1.example.sh"],
            }
        return _helpers_ok(tool)

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=fake_nested),
        patch("tools.enrich_domain.resolve_all", return_value=[]),
    ):
        res = enrich_domain.execute(["example.sh"])

    assert res["status"] == "success"
    assert res["sources_status"]["reg_info"] == "ok"
    assert res["registration"]["source"] == "whois"
    assert res["registration"]["registrar"] == "MarkMonitor"
    assert res["degraded"] is False
    # rdap пробовался первым, whois — как fallback.
    assert calls[0] == "rdap"
    assert "whois" in calls


def test_22_4_enrich_domain_both_reg_sources_fail_marks_source_failed():
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "rdap":
            return {"status": "error", "error": "HTTP 404: Not Found"}
        if tool == "whois":
            return {"status": "error", "error": "whois lookup timed out"}
        return _helpers_ok(tool)

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=fake_nested),
        patch("tools.enrich_domain.resolve_all", return_value=[]),
    ):
        res = enrich_domain.execute(["example.sh"])

    # Остальные источники живы -> aggregator partial, reg_info помечен failed.
    assert res["sources_status"]["reg_info"].startswith("failed")
    assert res["degraded"] is True


def test_22_4_enrich_domain_all_sources_fail_error_status_degraded():
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        return {"status": "error", "error": "down"}

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=fake_nested),
        patch("tools.enrich_domain.resolve_all", return_value=[]),
    ):
        res = enrich_domain.execute(["example.sh"])

    assert res["status"] == "error"
    assert res["degraded"] is True
    assert res["degraded_reasons"]


def test_22_4_enrich_domain_ru_tld_still_whois_first():
    calls = []

    def fake_nested(tool, args, timeout=None, parent_tool=None):
        calls.append(tool)
        if tool == "whois":
            return {"status": "success", "registrar": "RUCENTER", "nameservers": []}
        return _helpers_ok(tool)

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=fake_nested),
        patch("tools.enrich_domain.resolve_all", return_value=[]),
    ):
        res = enrich_domain.execute(["example.ru"])

    assert "rdap" not in calls
    assert calls[0] == "whois"
    # Без поля protocol — исходное имя источника whois_tcinet.
    assert res["registration"]["source"] == "whois_tcinet"
    assert res["degraded"] is False


# =============================================================================
# Инвариант: ровно 79 @mcp.tool() (не изменён Batch 22)
# =============================================================================


def test_batch22_mcp_tool_count_is_79():
    server_path = REPO_ROOT / "scanner_mcp" / "server.py"
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                target = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(target, ast.Attribute) and target.attr == "tool":
                    if isinstance(target.value, ast.Name) and target.value.id == "mcp":
                        count += 1
    assert count == 79
