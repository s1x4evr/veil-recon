#!/usr/bin/env python3
"""Batch 13A tests: httpx normalizer hardening + wayback_osint / exploit_search / pcap_triage."""

from __future__ import annotations

import email.message
import json
import shutil
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from tools import exploit_search, pcap_triage, wayback_osint
from wrappers.executor import NO_SLOT_TOOLS
from wrappers.redaction import redact_text
from wrappers.storage import normalize_payload
from wrappers.validation import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]


# ==============================================================================
# 1. httpx normalizer (wrappers/storage.py)
# ==============================================================================

_PROBE_FULL = {
    "url": "https://example.com/login",
    "input": "example.com",
    "host": "example.com",
    "port": "443",
    "scheme": "https",
    "status_code": 200,
    "title": "Login",
    "webserver": "nginx",
    "tech": ["nginx", "vue"],
    "tls": {
        "subject_cn": "example.com",
        "issuer_org": "Let's Encrypt",
        "not_after": "2026-12-01T00:00:00Z",
        "fingerprint_hash": {"sha256": "abc123def456"},
    },
}


def test_httpx_normalizer_accepts_raw_tool_wrapper():
    """Сырая обёртка инструмента {"status": "success", "data": {"probes": [...]}} нормализуется."""
    raw = {"status": "success", "data": {"probes": [_PROBE_FULL]}}
    res = normalize_payload("httpx", raw)
    assert len(res["endpoints"]) == 1
    ep = res["endpoints"][0]
    assert ep["url"] == "https://example.com/login"
    assert ep["status_code"] == 200
    assert ep["tech"] == ["nginx", "vue"]
    assert ep["tls_fingerprint_sha256"] == "abc123def456"
    assert ep["tls_subject_cn"] == "example.com"


def test_httpx_normalizer_accepts_bare_probes_object():
    """Формат {"probes": [...]} без обёртки тоже принимается."""
    res = normalize_payload("httpx", {"probes": [_PROBE_FULL]})
    assert res["endpoints"][0]["url"] == "https://example.com/login"
    assert res["endpoints"][0]["tls_fingerprint_sha256"] == "abc123def456"


def test_httpx_normalizer_accepts_plain_array_wrapper():
    """{"status": "success", "probes": [...]} (data отсутствует) — probes из raw_payload."""
    raw = {"status": "success", "probes": [_PROBE_FULL]}
    res = normalize_payload("httpx", raw)
    assert res["endpoints"][0]["url"] == "https://example.com/login"


def test_httpx_normalizer_skips_probes_without_url():
    """Пробы с пустым/отсутствующим URL отбрасываются, остальные переживают."""
    bad_probes = [
        {"url": "", "status_code": 200},
        {"status_code": 500},
        {"url": "   ", "title": "spaces only"},
        _PROBE_FULL,
    ]
    res = normalize_payload("httpx", {"probes": bad_probes})
    assert len(res["endpoints"]) == 1
    assert res["endpoints"][0]["url"] == "https://example.com/login"


def test_httpx_normalizer_rejects_all_urlless_probes():
    """Непустой вход без единого валидного URL — явный ValueError, а не молчаливый new_asset."""
    with pytest.raises(ValueError, match="non-empty 'url'"):
        normalize_payload("httpx", {"probes": [{"url": ""}, {"status_code": 200}]})


def test_httpx_normalizer_empty_probes_stays_empty():
    """Пустой массив probes — легальная ситуация (0 endpoints), ошибки нет."""
    res = normalize_payload("httpx", {"probes": []})
    assert res["endpoints"] == []


def test_httpx_normalizer_fingerprint_fallback():
    """Ручной fallback fingerprint_sha256 нормализуется в тот же ключ."""
    probe = {
        "url": "https://alt.example.com",
        "tls": {"fingerprint_sha256": "manual999"},
    }
    res = normalize_payload("httpx", {"probes": [probe]})
    assert res["endpoints"][0]["tls_fingerprint_sha256"] == "manual999"


def test_httpx_normalizer_output_sorted_by_url():
    probes = [
        {"url": "https://z.example.com"},
        {"url": "https://a.example.com"},
        {"url": "https://m.example.com"},
    ]
    res = normalize_payload("httpx", {"probes": probes})
    assert [ep["url"] for ep in res["endpoints"]] == [
        "https://a.example.com",
        "https://m.example.com",
        "https://z.example.com",
    ]


# ==============================================================================
# 2. wayback_osint
# ==============================================================================


@pytest.fixture(autouse=True)
def _fast_sleep(monkeypatch):
    """Batch 13A.5: time.sleep замокан — бэкофф CDX-цепочки (4s/5s) и пауза
    перед снимками (1.5s) не замедляют прогон тестов."""
    monkeypatch.setattr(time, "sleep", lambda *_args, **_kwargs: None)


_CDX_RESPONSE = [
    ["com,example)", "20240101", "https://example.com/", "200", "text/html", "ABC"],
    ["com,example)", "20240615", "https://example.com/login", "200", "text/html", "DEF"],
    ["com,example)", "20240301", "https://example.com/", "404", "text/html", "GHI"],  # дубль original
    ["timestamp", "original", "statuscode", "mimetype", "digest"],  # заголовок — отсекается
]

# Реальный 5-колоночный ответ CDX для fl=timestamp,original,statuscode,mimetype,digest
# (без urlkey) — именно этот формат возвращает апстрим при таком fl=.
_CDX_5COL_RESPONSE = [
    ["timestamp", "original", "statuscode", "mimetype", "digest"],
    ["20240101000000", "http://example.com/", "200", "text/html", "ABC"],
    ["20240615000000", "http://example.com/login", "200", "text/html", "DEF"],
]


class _FakeCdxResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_wayback_validate_requires_domain():
    with pytest.raises(ValidationError):
        wayback_osint.validate([])


def test_wayback_validate_rejects_ssrf_target():
    with pytest.raises(ValidationError):
        wayback_osint.validate(["127.0.0.1"])
    with pytest.raises(ValidationError):
        wayback_osint.validate(["10.0.0.1"])
    with pytest.raises(ValidationError):
        wayback_osint.validate(["localhost"])


def test_wayback_parse_cdx_rows_filters_header_keeps_rows():
    """Заголовок полей отсекается; дедупликация original — уровень execute()."""
    rows = wayback_osint._parse_cdx_rows(json.dumps(_CDX_RESPONSE).encode())
    originals = [row["original"] for row in rows]
    assert originals == ["https://example.com/", "https://example.com/login", "https://example.com/"]
    assert all(row["timestamp"].isdigit() for row in rows)


def test_wayback_parse_cdx_rows_malformed_raises_value_error():
    with pytest.raises(ValueError):
        wayback_osint._parse_cdx_rows(b"not json{{{")


def test_wayback_parse_cdx_rows_real_5col_fl_format():
    """Batch 13A.5: РЕАЛЬНЫЙ 5-колоночный CDX-ответ (fl без urlkey) парсится.
    Старый парсер со сдвигом +1 отбрасывал все строки по not timestamp.isdigit()."""
    rows = wayback_osint._parse_cdx_rows(json.dumps(_CDX_5COL_RESPONSE).encode())
    assert rows == [
        {
            "timestamp": "20240101000000",
            "original": "http://example.com/",
            "statuscode": "200",
            "mimetype": "text/html",
            "digest": "ABC",
        },
        {
            "timestamp": "20240615000000",
            "original": "http://example.com/login",
            "statuscode": "200",
            "mimetype": "text/html",
            "digest": "DEF",
        },
    ]


def test_wayback_parse_cdx_rows_6col_urlkey_backward_compat():
    """Обратная совместимость: 6 колонок с urlkey/query и заголовком в любом месте."""
    rows = wayback_osint._parse_cdx_rows(json.dumps(_CDX_RESPONSE).encode())
    originals = [row["original"] for row in rows]
    assert originals == ["https://example.com/", "https://example.com/login", "https://example.com/"]
    assert rows[0]["timestamp"] == "20240101"
    assert rows[0]["digest"] == "ABC"

    # 6 колонок с заголовком ПЕРЕД строками — карта индексов по именам.
    six_col_header = ["urlkey", "timestamp", "original", "statuscode", "mimetype", "digest"]
    rows_head_first = wayback_osint._parse_cdx_rows(
        json.dumps([six_col_header, *_CDX_RESPONSE[:3]]).encode()
    )
    assert [row["original"] for row in rows_head_first] == [
        "https://example.com/",
        "https://example.com/login",
        "https://example.com/",
    ]


def test_wayback_user_agent_is_neutral():
    """Batch 13A.5: UA без слов Scanner/Audit — иначе archive.org отвечает 503."""
    ua = wayback_osint.USER_AGENT.lower()
    assert "scanner" not in ua
    assert "audit" not in ua
    assert ua.startswith("mozilla/5.0")


def test_wayback_build_opener_registers_ipv4_http_and_https_handlers():
    """Batch 13A.5: IPv4-хендлеры зарегистрированы и для http, и для https."""
    opener = wayback_osint._build_opener()
    # handle_open — динамически навешанный dict parent->handlers (не виден
    # статическому анализатору как атрибут OpenerDirector).
    untyped: Any = opener
    registry = untyped.handle_open
    assert isinstance(registry["http"][0], wayback_osint._IPv4OnlyHTTPHandler)
    assert isinstance(registry["https"][0], wayback_osint._IPv4OnlyHTTPSHandler)


def test_wayback_execute_reports_honest_error_on_upstream_failure(monkeypatch):
    """Сбой CDX — честная ошибка, а не ложный 'clean'."""

    def _boom(*a, **kw):
        raise OSError("network down")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", _boom)
    # execute должен пробросить или вернуть error — не success.
    try:
        res = wayback_osint.execute(["example.com"])
    except Exception:
        return  # ValidationError/OSError — тоже честно
    assert res.get("status") != "success"


def test_wayback_extract_entities_finds_emails_phones_analytics():
    text = (
        "contact: admin@example.com, tel +7 (495) 123-45-67, "
        "ym(987654, 'init'), gtag('config', 'G-ABC123XY9'), GTM-WXYZ123"
    )
    ents = wayback_osint.extract_entities(text)
    assert "admin@example.com" in ents["emails"]
    assert ents["phones"], "phone must be detected"
    assert "987654" in ents["analytics_ids"]
    assert "G-ABC123XY9" in ents["analytics_ids"]
    assert "GTM-WXYZ123" in ents["analytics_ids"]


# ==============================================================================
# 2b. Batch 13A — регрессии дефектов wayback_osint (CDX contract, snapshots,
#     редиректы, честный внешний status: error)
# ==============================================================================


def test_wayback_cdx_url_contains_limit_and_matchtype():
    """Дефект 2: &limit= и &collapse=urlkey обязательны в CDX URL, иначе
    web.archive.org сканирует весь архив и рвёт соединение на крупных доменах."""
    url = wayback_osint._build_cdx_url("example.com", 75, True)
    assert "limit=75" in url
    assert "collapse=urlkey" in url
    assert "matchType=prefix" in url
    assert "matchType=domain" not in url
    # Batch 13A.5: запятые в fl= не кодируются в %2C (safe=",").
    assert "fl=timestamp,original,statuscode,mimetype,digest" in url
    assert "%2C" not in url

    url_domain = wayback_osint._build_cdx_url("example.com", 200, False)
    assert "matchType=domain" in url_domain
    assert "limit=200" in url_domain


def test_wayback_cdx_url_hard_caps_limit_at_200():
    url = wayback_osint._build_cdx_url("example.com", 5000, True)
    assert "limit=200" in url


def test_wayback_validate_caps_are_hard():
    with pytest.raises(ValidationError):
        wayback_osint.validate(["example.com", "0"])
    with pytest.raises(ValidationError):
        wayback_osint.validate(["example.com", "201"])
    with pytest.raises(ValidationError):
        wayback_osint.validate(["example.com", "1", "6"])


def test_wayback_mcp_wrapper_forwards_limit_fetch_match(monkeypatch):
    """Дефект 1: scanner_mcp/server.py пробрасывает limit/fetch_snapshots/match_prefix."""
    from scanner_mcp import server as mcp_server

    captured = {}

    def fake_execute_tool(tool, args, timeout=None):
        captured.update(tool=tool, args=args, timeout=timeout)
        return "{}"

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)

    mcp_server.wayback_osint(domain="example.com", limit=120, fetch_snapshots=3, match_prefix=False)
    assert captured["tool"] == "wayback_osint"
    assert captured["args"] == ["example.com", "120", "3", "false"]
    # Batch 13A.5: обёртка wayback_osint поднята до 120s (policy timeout).
    assert captured["timeout"] == 120.0

    # Дефолты контракта: limit=50, fetch_snapshots=0, match_prefix=True.
    mcp_server.wayback_osint(domain="example.com")
    assert captured["args"] == ["example.com", "50", "0", "true"]

    # Legacy args-path проходит без изменений.
    mcp_server.wayback_osint(args=["example.com", "10"])
    assert captured["args"] == ["example.com", "10"]
    assert captured["timeout"] == 120.0


def _fake_redirect_fp():
    """Миниатюрный in-memory ответ для unit-теста redirect_request."""
    import io

    return io.BytesIO(b"")


def _fake_redirect_headers():
    import http.client

    return http.client.HTTPMessage()


def test_wayback_snapshot_redirect_same_host_allowed_foreign_blocked():
    """Дефект 2: снимки web.archive.org — максимум 2 редиректа и только на
    тот же хост; внешний/приватный Location — немедленный отказ."""
    handler = wayback_osint._ArchiveOnlyRedirectHandler()
    req = urllib.request.Request("https://web.archive.org/web/20240101id_/https://example.com/")

    # Тот же хост web.archive.org — разрешён.
    new = handler.redirect_request(
        req,
        _fake_redirect_fp(),
        302,
        "Found",
        _fake_redirect_headers(),
        "https://web.archive.org/web/20240601id_/https://example.com/x",
    )
    assert new is not None
    assert new.full_url.startswith("https://web.archive.org/")

    # Посторонний хост — отказ.
    with pytest.raises(urllib.error.HTTPError, match="non-archive"):
        handler.redirect_request(
            req,
            _fake_redirect_fp(),
            302,
            "Found",
            _fake_redirect_headers(),
            "https://evil.example.net/steal",
        )

    # Приватные/loopback/link-local хосты — отказ.
    for bad in ("https://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/"):
        with pytest.raises(urllib.error.HTTPError):
            handler.redirect_request(
                req,
                _fake_redirect_fp(),
                302,
                "Found",
                _fake_redirect_headers(),
                bad,
            )

    # Превышение лимита редиректов (даже внутри web.archive.org) — отказ.
    # redirect_dict создаёт сам urllib на первом редиректе цепочки — эмулируем.
    redirected_req: Any = req
    redirected_req.redirect_dict = {
        "https://web.archive.org/web/1": 1,
        "https://web.archive.org/web/2": 1,
    }
    with pytest.raises(urllib.error.HTTPError, match="redirect limit"):
        handler.redirect_request(
            req,
            _fake_redirect_fp(),
            302,
            "Found",
            _fake_redirect_headers(),
            "https://web.archive.org/web/20240701id_/https://example.com/",
        )


def test_wayback_cdx_redirects_blocked():
    """CDX-запрос: любой редирект блокируется (redirect_request -> None -> HTTPError)."""
    assert (
        wayback_osint._NoRedirectHandler().redirect_request(
            urllib.request.Request(wayback_osint.CDX_API),
            _fake_redirect_fp(),
            302,
            "Found",
            _fake_redirect_headers(),
            "https://evil.example.net/",
        )
        is None
    )


def test_wayback_execute_snapshot_counters_timeouts_and_entities(monkeypatch):
    """CDX: &limit=/matchType/collapse в URL и timeout 45s; снимки: 15s каждый,
    редиректы внутри web.archive.org разрешены, счётчики — int, сущности извлечены."""
    cdx_body = json.dumps(_CDX_RESPONSE).encode()
    calls = []

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append((url, timeout, allow_archive_redirects))
        if "cdx/search" in url:
            return 200, cdx_body
        return 200, b"contact admin@example.com, ym(123456, 'init'), tel +7 495 123-45-67"

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "10", "2"])

    assert res["status"] == "success"
    assert res["snapshots_requested"] == 2
    assert res["snapshots_fetched"] == 2
    assert res["snapshots_failed"] == 0
    assert res["snapshot_errors"] == []
    assert "admin@example.com" in res["emails"]
    assert "+7 495 123-45-67" in res["phones"]
    assert "123456" in res["analytics_ids"]

    cdx_url, cdx_timeout, cdx_redirects = calls[0]
    assert "limit=10" in cdx_url
    assert "matchType=prefix" in cdx_url
    assert "collapse=urlkey" in cdx_url
    # Batch 13A.5: бюджет первой CDX-попытки 12s (вся цепочка с бэкоффом 65s < policy 120s).
    assert cdx_timeout == wayback_osint.CDX_PRIMARY_TIMEOUT == 12
    assert cdx_redirects is False

    for url, t, redirects in calls[1:]:
        assert t == wayback_osint.SNAPSHOT_TIMEOUT == 15
        assert redirects is True
        assert url.startswith("https://web.archive.org/web/")


def test_wayback_execute_partial_snapshot_failure_reported(monkeypatch):
    """Полный сбой снимков — честный error со счётчиками, без ложного clean."""
    cdx_body = json.dumps(_CDX_RESPONSE).encode()

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        if "cdx/search" in url:
            return 200, cdx_body
        raise OSError("snapshot boom")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "10", "2"])

    assert res["status"] == "error"
    assert res["snapshots_requested"] == 2
    assert res["snapshots_fetched"] == 0
    assert res["snapshots_failed"] == 2
    assert len(res["snapshot_errors"]) == 2


def test_executor_promotes_inner_error_envelope():
    """Дефект 3: {"status": "error"} инструмента не оборачивается в success-конверт."""
    from wrappers.executor import _promote_tool_error

    inner = {"status": "error", "error": "upstream down", "historical_urls": []}
    res = _promote_tool_error(inner)
    assert res["status"] == "error"
    assert "upstream down" in res["error"]
    assert res["data"] == inner

    ok = {"status": "success", "historical_urls": []}
    assert _promote_tool_error(ok) is ok


def test_wayback_upstream_failure_reaches_outer_status_error(tmp_path, monkeypatch):
    """Дефект 3 end-to-end: сбой CDX -> executor.execute отдаёт верхнеуровневый
    status: error, а не {"status": "success", "data": {"status": "error"}}."""
    from contextlib import nullcontext
    from unittest.mock import patch

    from wrappers import common as common_mod
    from wrappers import executor as executor_mod

    monkeypatch.setenv("SKIP_VPN_ROUTE_CHECK", "1")
    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")

    def _boom(*a, **kw):
        raise OSError("network down")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", _boom)

    with patch("wrappers.executor.execution_slot", lambda ttl=None: nullcontext()):
        res = executor_mod.execute("wayback_osint", ["example.com"], timeout=30)

    assert res["status"] == "error"
    assert "network down" in str(res.get("error"))
    # Ядрои дефекта: внешний конверт НЕ должен быть success с внутренним error.
    assert not (
        res["status"] == "success" and isinstance(res.get("data"), dict) and res["data"].get("status") == "error"
    )


# ==============================================================================
# 3. exploit_search (offline CSV)
# ==============================================================================

_CSV_HEADER = "id,file,description,author,date_published,date_added,platform,type,port,application,codes,tags,average_rating,date_verified"
_CSV_ROWS = [
    "45161,txt,WordPress Plugin File Manager 6.0 - 'admin/file.php' Arbitrary File Upload,RCE,2018-11-24,2018-11-24,php,webapps,,WordPress,CVE-2018-29174,",
    "50926,txt,Apache HTTP Server 2.4.49 - Path Traversal & RCE,orange,2021-10-21,2021-10-22,linux,remote,,Apache HTTP Server,CVE-2021-41773|CVE-2021-42013,",
    "11111,txt,Synology DiskStation DoS,peter,2020-01-01,2020-01-02,multiple,dos,,Synology,,",
]


@pytest.fixture
def exploitdb_csv(tmp_path: Path, monkeypatch):
    csv_path = tmp_path / "files_exploits.csv"
    csv_path.write_text("\n".join([_CSV_HEADER, *_CSV_ROWS]) + "\n", encoding="utf-8")
    monkeypatch.setenv("EXPLOITDB_CSV_PATH", str(csv_path))
    return csv_path


def test_exploit_search_validate_rejects_bad_input():
    with pytest.raises(ValidationError):
        exploit_search.validate([])
    with pytest.raises(ValidationError):
        exploit_search.validate([""])
    with pytest.raises(ValidationError):
        exploit_search.validate(["q", "not-a-cve"])
    with pytest.raises(ValidationError):
        exploit_search.validate(["q", "", "", "bogus_type"])
    with pytest.raises(ValidationError):
        exploit_search.validate(["q", "", "", "", "999"])


def test_exploit_search_query_matches_description_case_insensitive(exploitdb_csv):
    res = exploit_search.execute(["apache path traversal"])
    assert res["status"] == "success"
    assert res["total_matches"] == 1
    assert res["results"][0]["id"] == "50926"


def test_exploit_search_cve_filter_uses_codes_column(exploitdb_csv):
    res = exploit_search.execute(["anything", "cve-2021-41773"])
    assert res["total_matches"] == 1
    assert res["results"][0]["id"] == "50926"
    assert res["cve"] == "CVE-2021-41773"


def test_exploit_search_platform_and_type_filters(exploitdb_csv):
    # Комбинация: platform=linux + type=remote
    res = exploit_search.execute(["server", "", "linux", "remote"])
    assert res["total_matches"] == 1
    assert res["results"][0]["platform"] == "linux"

    res = exploit_search.execute(["synology", "", "", "dos"])
    assert res["total_matches"] == 1


def test_exploit_search_limit_and_ordering(exploitdb_csv):
    res = exploit_search.execute(["apache", "cve-2021-41773", "", "", "1"])
    assert res["returned"] == 1
    # Сортировка по дате публикации: новые первыми
    res_all = exploit_search.execute(["http", "", "", "", "50"])
    dates = [r["date_published"] for r in res_all["results"]]
    assert dates == sorted(dates, reverse=True)


def test_exploit_search_missing_index_reports_actionable_error(tmp_path, monkeypatch):
    monkeypatch.setenv("EXPLOITDB_CSV_PATH", str(tmp_path / "nope.csv"))
    with pytest.raises(ValidationError, match="not found"):
        exploit_search.execute(["wordpress"])


def test_exploit_search_is_no_slot_and_local():
    """Batch 13A: exploit_search — офлайн, не занимает слот исполнения."""
    assert "exploit_search" in NO_SLOT_TOOLS


# ==============================================================================
# 4. pcap_triage
# ==============================================================================


def test_pcap_triage_validate_rejects_non_list_and_empty():
    with pytest.raises(ValidationError):
        pcap_triage.validate([])
    with pytest.raises(ValidationError):
        pcap_triage.validate([""])
    with pytest.raises(ValidationError):
        pcap_triage.validate(["a.pcap", "extra"])


def test_pcap_triage_rejects_paths_outside_uploads(tmp_path):
    with pytest.raises(ValidationError):
        pcap_triage.validate(["/etc/passwd"])
    with pytest.raises(ValidationError):
        pcap_triage.validate(["/tmp/capture.pcap"])


def test_pcap_triage_rejects_bad_extension(tmp_path, monkeypatch):
    """Строгий список расширений: .pcapng/.pcap/.cap, ничего больше."""
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(uploads))
    bad = uploads / "capture.txt"
    bad.write_bytes(b"x")
    with pytest.raises(ValidationError, match="extension"):
        pcap_triage.validate([str(bad)])


def test_pcap_triage_rejects_oversized_capture(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(uploads))
    big = uploads / "capture.pcap"
    monkeypatch.setattr(pcap_triage, "MAX_CAPTURE_BYTES", 10)
    big.write_bytes(b"0" * 11)
    with pytest.raises(ValidationError, match="limit"):
        pcap_triage.validate([str(big)])


def test_pcap_triage_rejects_symlink(tmp_path, monkeypatch):
    uploads = tmp_path / "uploads"
    uploads.mkdir()
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    target = elsewhere / "capture.pcap"
    target.write_bytes(b"x")
    link = uploads / "link.pcap"
    link.symlink_to(target)
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(uploads))
    with pytest.raises(ValidationError):
        pcap_triage.validate([str(link)])


def test_pcap_triage_public_ip_filter():
    assert pcap_triage._public_ip("8.8.8.8") is True
    assert pcap_triage._public_ip("1.1.1.1") is True
    assert pcap_triage._public_ip("192.168.1.1") is False
    assert pcap_triage._public_ip("10.0.0.1") is False
    assert pcap_triage._public_ip("127.0.0.1") is False
    assert pcap_triage._public_ip("169.254.169.254") is False
    assert pcap_triage._public_ip("100.64.1.1") is False  # CGNAT
    assert pcap_triage._public_ip("not-an-ip") is False


def test_pcap_triage_parse_packet_count():
    out = "1234 packets captured on wire (567890 bytes on wire)\n"
    assert pcap_triage.parse_packet_count(out) == 1234


def test_pcap_triage_dns_and_sni_parsers_dedupe():
    assert pcap_triage.parse_dns_queries("a.example.com\nA.EXAMPLE.COM\nb.example.com\n") == [
        "a.example.com",
        "b.example.com",
    ]
    assert pcap_triage.parse_tls_sni("cdn.example.com\ncdn.example.com\napi.example.net") == [
        "cdn.example.com",
        "api.example.net",
    ]


def test_pcap_triage_collect_ips_public_only_dedup():
    out = "8.8.8.8\t192.168.1.5\n1.1.1.1 8.8.8.8\n"
    ips = pcap_triage.collect_ips(out)
    assert ips == ["8.8.8.8", "1.1.1.1"]


# ==============================================================================
# 4b. Batch 13A — регрессии pcap_triage (TShark 4.2.2: без -E occurrence,
#     stage/rc/stderr в ошибках, маскировка учётных данных по всему результату)
# ==============================================================================


def _build_single_http_pcap(path: Path) -> None:
    """Минимальный 1-пакетный .pcap: 10.0.0.2:54321 -> 93.184.216.34:80,
    GET /admin HTTP/1.1 с Host/Authorization: Basic/User-Agent. Без TCP handshake."""
    import struct

    payload = (
        b"GET /admin HTTP/1.1\r\n"
        b"Host: example.com\r\n"
        b"Authorization: Basic YWRtaW46c2VjcmV0\r\n"
        b"User-Agent: SmokeTest/1.0\r\n"
        b"\r\n"
    )

    def checksum16(data: bytes) -> int:
        if len(data) % 2:
            data += b"\x00"
        total = sum(struct.unpack(f"!{len(data) // 2}H", data))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return ~total & 0xFFFF

    src_ip = bytes([10, 0, 0, 2])
    dst_ip = bytes([93, 184, 216, 34])

    tcp_len = 20 + len(payload)
    ip_total_len = 20 + tcp_len
    tcp_header = struct.pack("!HHIIBBHHH", 54321, 80, 0, 0, 5 << 4, 0x18, 8192, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(payload))
    tcp_csum = checksum16(pseudo + tcp_header + payload)
    tcp_header = struct.pack("!HHIIBBHHH", 54321, 80, 0, 0, 5 << 4, 0x18, 8192, tcp_csum, 0)

    ip_header = struct.pack("!BBHHHBBH", 0x45, 0, ip_total_len, 1, 0, 64, 6, 0) + src_ip + dst_ip
    ip_csum = checksum16(ip_header)
    ip_header = struct.pack("!BBHHHBBH", 0x45, 0, ip_total_len, 1, 0, 64, 6, ip_csum) + src_ip + dst_ip

    eth = bytes([0x00, 0x0C, 0x29, 0x00, 0x00, 0x01]) + bytes([0x00, 0x0C, 0x29, 0x00, 0x00, 0x02]) + b"\x08\x00"
    frame = eth + ip_header + tcp_header + payload

    path.write_bytes(
        struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1)  # global header, Ethernet
        + struct.pack("!IIII", 1700000000, 0, len(frame), len(frame))
        + frame
    )


def test_pcap_triage_no_occurrence_flag_in_tshark_calls():
    """TShark 4.2.2 не принимает -E occurrence: во всех вызовах его быть не должно."""
    import inspect

    source = inspect.getsource(pcap_triage.execute)
    # Буквального использования флага в аргументах быть не должно (упоминание
    # в комментарии допустимо).
    assert '"occurrence' not in source
    assert '"header=n"' in source
    # TShark 4.2.2: выдуманных полей быть не должно.
    assert "ftp.request.argument" not in source
    assert "http.authproxy" not in source
    assert '"ftp.request.arg"' in source
    assert "http.authorization" in source


def test_pcap_triage_tshark_rc_nonzero_reports_stage_and_stderr(monkeypatch):
    """rc != 0: сообщение содержит stage, rc и фрагмент stderr."""
    from unittest.mock import MagicMock

    proc = MagicMock(
        returncode=1,
        stdout="",
        stderr='tshark: "occurrence" is not a valid field output option=value pair.',
    )
    monkeypatch.setattr(pcap_triage, "run", lambda *a, **k: proc)

    with pytest.raises(ValidationError) as ei:
        pcap_triage._run_tshark("tshark", "capture.pcap", 5, ["-T", "fields"], stage="dns_queries")

    msg = str(ei.value)
    assert "stage 'dns_queries'" in msg
    assert "rc=1" in msg
    assert "occurrence" in msg


def test_pcap_triage_tshark_failure_promoted_to_outer_status_error(tmp_path, monkeypatch):
    """Сбой tshark через executor.execute -> верхнеуровневый status: error
    со stage/rc/stderr (не success с внутренним error)."""
    from contextlib import nullcontext
    from unittest.mock import MagicMock, patch

    from wrappers import common as common_mod
    from wrappers import executor as executor_mod

    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(tmp_path))
    capture = tmp_path / "capture.pcap"
    capture.write_bytes(b"\x00" * 64)

    proc = MagicMock(returncode=2, stdout="", stderr="tshark: bad option --boom")
    monkeypatch.setattr(pcap_triage, "run", lambda *a, **k: proc)
    monkeypatch.setattr(pcap_triage.shutil, "which", lambda name: "/usr/bin/tshark")
    monkeypatch.setattr(pcap_triage.os.path, "exists", lambda p: True)

    with patch("wrappers.executor.execution_slot", lambda ttl=None: nullcontext()):
        res = executor_mod.execute("pcap_triage", [str(capture)], timeout=30)

    assert res["status"] == "error"
    err = str(res.get("error"))
    assert "stage 'packet_count'" in err
    assert "rc=2" in err
    assert "bad option" in err


def test_pcap_triage_conversations_single_packet_no_handshake():
    """Однопакетный дамп без TCP handshake: conversations/http не ломаются."""
    conv_out = "Filter:<capture.pcap>\n===================================================================\n10.0.0.2\t<->\t93.184.216.34\t1\t420\t27.6kB/s\t...\n"
    convs = pcap_triage.parse_conversations(conv_out)
    assert convs == [{"addr_a": "10.0.0.2", "addr_b": "93.184.216.34", "packets": 1, "bytes": 420}]

    # Пустой/битый вывод — пустой список, без исключений.
    assert pcap_triage.parse_conversations("") == []
    assert pcap_triage.parse_conversations("Filter:<x>\n====\n") == []

    # Парсер HTTP: колонки host|method|uri|ua (совпадают с -e флагами tshark).
    http_out = "example.com|GET|/admin|SmokeTest/1.0\n"
    reqs = pcap_triage.parse_http_requests(http_out)
    assert reqs == [{"host": "example.com", "method": "GET", "uri": "/admin", "user_agent": "SmokeTest/1.0"}]


def test_pcap_triage_cleartext_redaction_masks_basic_and_ftp(tmp_path):
    """redact_obj по всему результату: базовый base64 и FTP-пароль не утекают."""
    records = [
        {
            "ftp_command": "",
            "ftp_argument": "",
            "http_lines": ["Authorization: Basic YWRtaW46c2VjcmV0"],
            "method": "GET",
            "uri": "/admin",
        },
        {
            "ftp_command": "PASS",
            "ftp_argument": "supersecret123",
            "http_lines": [],
            "method": "",
            "uri": "",
        },
    ]
    indicators = pcap_triage.detect_cleartext_indicators(records)
    assert indicators["http_basic_auth"] is True
    assert indicators["ftp_credentials"] is True

    from wrappers.redaction import redact_obj

    blob = json.dumps({"ind": indicators, "samples": pcap_triage.build_cleartext_samples(records)})
    blob = json.dumps(redact_obj(json.loads(blob)))
    assert "YWRtaW46c2VjcmV0" not in blob
    assert "supersecret123" not in blob


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_pcap_triage_end_to_end_single_packet_and_redaction(tmp_path, monkeypatch):
    """Сквозной smoke под реальным tshark: 1-пакетный GET /admin с Basic-auth."""
    capture = tmp_path / "smoke.pcap"
    _build_single_http_pcap(capture)
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(tmp_path))

    result = pcap_triage.execute([str(capture)])
    assert result["status"] == "success", result.get("error")

    # Жёсткие проверки статистики TShark 4.2.2.
    assert result["packet_count"] == 1
    proto_names = [p["protocol"] for p in result["protocols"]]
    assert "http" in proto_names
    assert "tcp" in proto_names
    for entry in result["protocols"]:
        assert isinstance(entry["frames"], int)
        assert isinstance(entry["bytes"], int)

    conv0 = result["top_conversations"][0]
    assert conv0["packets"] == 1
    assert conv0["bytes"] == 162

    hosts = [r["host"] for r in result["http_requests"]]
    uris = [r["uri"] for r in result["http_requests"]]
    assert "example.com" in hosts
    assert "/admin" in uris

    assert "93.184.216.34" in result["external_ips"]
    assert "10.0.0.2" not in result["external_ips"]

    assert result["cleartext_indicators"]["http_basic_auth"] is True

    # Никакого сырого base64-секрета ни в одном поле ответа.
    assert "YWRtaW46c2VjcmV0" not in json.dumps(result)


# ==============================================================================
# 5. Регистрация инструментов (contract)
# ==============================================================================


def test_batch13a_tools_registered_in_registry():
    from tools.registry import TOOL_MODULES

    for name in ("wayback_osint", "exploit_search", "pcap_triage"):
        assert name in TOOL_MODULES, f"{name} missing from TOOL_MODULES"


def test_batch13a_policy_entries():
    import yaml

    policy = yaml.safe_load((REPO_ROOT / "configs" / "policy.yaml").read_text(encoding="utf-8"))
    tools = policy["tools"]
    assert tools["wayback_osint"]["vpn_required"] is True
    assert tools["exploit_search"]["vpn_required"] is False
    assert tools["pcap_triage"]["vpn_required"] is False


def test_batch13a_mcp_server_exposes_three_wrappers():
    from scanner_mcp import server as mcp_server

    for name in ("wayback_osint", "exploit_search", "pcap_triage"):
        assert hasattr(mcp_server, name), f"scanner_mcp.server.{name} wrapper missing"


# ==============================================================================
# 6. Redaction (cleartext-примеры pcap_triage)
# ==============================================================================


def test_redact_text_masks_basic_auth_and_password_values():
    line = "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ="
    redacted = redact_text(line)
    assert "YWRtaW46c3VwZXJzZWNyZXQ=" not in redacted

    line2 = "password=SuperSecret123&user=admin"
    redacted2 = redact_text(line2)
    assert "SuperSecret123" not in redacted2


# ==============================================================================
# 7. Batch 13A.2: TShark 4.2.2 stats + wayback TLS/CDX fallback
# ==============================================================================


_PHS_OUT_422 = """===========================================================================
Protocol Hierarchy Statistics
Filter:

frame                            frames:1 bytes:162
  eth                              frames:1 bytes:162
    ip                             frames:1 bytes:140
      tcp                          frames:1 bytes:120
        http                       frames:1 bytes:100
          data-text-line           frames:1 bytes:44
"""

_CONV_IP_422 = (
    "Filter:<smoke.pcap>\n"
    "===================================================================\n"
    "10.0.0.2 <-> 93.184.216.34  0 0 bytes  1 162 bytes  1 162 bytes  0.000000000  0.0000\n"
)


def test_pcap_triage_parse_phs_tshark_422_format():
    """io,phs TShark 4.2.2: packet_count = сумма frames верхнего уровня,
    protocols — все уровни с frames/bytes."""
    count, protocols = pcap_triage.parse_phs(_PHS_OUT_422)
    assert count == 1
    by_name = {p["protocol"]: p for p in protocols}
    assert by_name["frame"]["frames"] == 1 and by_name["frame"]["bytes"] == 162
    assert by_name["tcp"]["frames"] == 1 and by_name["tcp"]["bytes"] == 120
    assert by_name["http"]["frames"] == 1
    # Заголовки/summary-строки не попадают в protocols.
    assert all(p["protocol"] not in {"Filter:", "Protocol", "Hierarchy"} for p in protocols)

    # Пустой вывод → 0 и пустой список (execute сделает фоллбэк на frame.number).
    assert pcap_triage.parse_phs("") == (0, [])
    assert pcap_triage.count_frames("1\n2\n3\n") == 3


def test_pcap_triage_parse_conversations_conv_ip_total_pair():
    """conv,ip TShark 4.2.2: берём ТРЕТЬЮ пару (Total), юниты bytes/kB/MB/GB."""
    convs = pcap_triage.parse_conversations(_CONV_IP_422)
    assert convs == [{"addr_a": "10.0.0.2", "addr_b": "93.184.216.34", "packets": 1, "bytes": 162}]

    # Однонаправленный трафик (0 0 bytes в A->B) — Total всё равно третья пара.
    line = "1.1.1.1 <-> 2.2.2.2  0 0 bytes  5 5000 bytes  5 5000 bytes  1.0  2.0"
    convs = pcap_triage.parse_conversations(line)
    assert convs[0]["packets"] == 5 and convs[0]["bytes"] == 5000

    # Юниты kB/MB/GB → байты (SI: 1 kB = 1000).
    assert pcap_triage._size_to_bytes(1.5, "kB") == 1500
    assert pcap_triage._size_to_bytes(2, "MB") == 2000000
    assert pcap_triage._size_to_bytes(3, "GB") == 3000000000
    assert pcap_triage._size_to_bytes(7, "bytes") == 7

    # Legacy-формат (две пары без Total) — сумма групп.
    legacy = "10.0.0.2 <-> 93.184.216.34  1 420 bytes  0 0 bytes  0.000000000  0.0000"
    convs = pcap_triage.parse_conversations(legacy)
    assert convs == [{"addr_a": "10.0.0.2", "addr_b": "93.184.216.34", "packets": 1, "bytes": 420}]


def test_wayback_ipv4_https_connection_wraps_tls(monkeypatch):
    """_IPv4OnlyHTTPSConnection.connect() обязан оборачивать сокет в TLS
    через wrap_socket(server_hostname=...) — иначе plaintext на 443 → 400."""
    import socket as socket_mod
    import ssl as ssl_mod

    conn = wayback_osint._IPv4OnlyHTTPSConnection("web.archive.org")
    assert conn.host == "web.archive.org"

    fake_sock = object()
    wrapped = object()
    calls: dict[str, Any] = {}

    def fake_create_connection(address, timeout=None, source_address=None):
        calls["connect_address"] = address
        return fake_sock

    def fake_wrap(sock, server_hostname=None):
        calls["wrap_sock"] = sock
        calls["server_hostname"] = server_hostname
        return wrapped

    def fake_getaddrinfo(*args, **kwargs):
        return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket_mod, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket_mod, "create_connection", fake_create_connection)

    context = ssl_mod.create_default_context()
    conn._context = context
    monkeypatch.setattr(context, "wrap_socket", fake_wrap)
    conn.connect()

    assert conn.sock is wrapped
    assert calls["wrap_sock"] is fake_sock
    assert calls["server_hostname"] == "web.archive.org"


def test_wayback_cdx_timeout_falls_back_without_collapse(monkeypatch):
    """Таймаут https+collapse: цепочка Batch 13A.5 — https+collapse -> пауза 4s
    -> http БЕЗ collapse (тот же limit); cdx_fallback_no_collapse: True и
    журнал cdx_attempts с длительностями."""
    calls: list[str] = []
    fallback_body = json.dumps([_CDX_RESPONSE[0], _CDX_RESPONSE[1], _CDX_RESPONSE[2]]).encode()

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if "collapse=urlkey" in url:
            raise TimeoutError("CDX collapse scan timed out")
        return 200, fallback_body

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "50"])

    assert res["status"] == "success", res.get("error")
    assert res.get("cdx_fallback_no_collapse") is True
    assert res.get("cdx_transport_scheme") == "http"
    assert len(calls) == 2
    assert calls[0].startswith("https://") and "collapse=urlkey" in calls[0]
    # Второй шаг — http:// УЖЕ БЕЗ collapse (лишний http+collapse убран в 13A.5)
    # и ТОТ ЖЕ limit=50 (не limit*4=200).
    assert calls[1].startswith("http://") and "collapse" not in calls[1]
    assert "limit=50" in calls[1] and "limit=200" not in calls[1]
    # cdx_attempts: схема, collapse, длительность, исход каждой попытки.
    attempts = res["cdx_attempts"]
    assert [a["outcome"] for a in attempts] == ["timeout", "success"]
    assert [a["scheme"] for a in attempts] == ["https", "http"]
    assert [a["collapse"] for a in attempts] == [True, False]
    assert all(isinstance(a["duration_s"], float) and a["duration_s"] >= 0 for a in attempts)
    # Локальная дедупликация до limit: дубль original=https://example.com/ отсечён.
    urls = [row["url"] for row in res["historical_urls"]]
    assert urls == ["https://example.com/", "https://example.com/login"]

    # Без таймаута фоллбэк не выполняется и флаг отсутствует.
    calls.clear()

    def fake_fetch_ok(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        return 200, json.dumps(_CDX_RESPONSE).encode()

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch_ok)
    res = wayback_osint.execute(["example.com", "50"])
    assert res["status"] == "success"
    assert "cdx_fallback_no_collapse" not in res
    assert len(calls) == 1
    assert [a["outcome"] for a in res["cdx_attempts"]] == ["success"]


def test_wayback_cdx_timeout_never_masks_as_success_total_zero(monkeypatch, tmp_path):
    """Таймаут CDX (все попытки) -> явная status: error с URL в сообщении,
    а НЕ success с total_historical_urls: 0."""

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        raise TimeoutError("CDX scan timed out")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "10"])

    assert res["status"] == "error"
    assert res["historical_urls"] == []
    assert "TimeoutError" in res["error"]
    assert "https://web.archive.org/cdx/search/cdx" in res["error"]

    # Пустое тело при 200 — тоже честная ошибка, а не тихий total: 0.
    def fake_fetch_empty(url, timeout, max_bytes, allow_archive_redirects=False):
        return 200, b"   \n"

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch_empty)
    res = wayback_osint.execute(["example.com", "10"])
    assert res["status"] == "error"
    assert "Empty CDX response" in res["error"]

    # Ошибка поднимается executor'ом на верхний уровень (не success с внутренним error).
    from contextlib import nullcontext
    from unittest.mock import patch

    # Логи executor'а — в tmp_path: в контейнере /opt/data/scanner/logs может
    # быть недоступен для записи (PermissionError на audit.jsonl).
    from wrappers import common as common_mod

    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    from wrappers import executor as executor_mod

    with patch("wrappers.executor.execution_slot", lambda ttl=None: nullcontext()):
        res = executor_mod.execute("wayback_osint", ["example.com", "10"], timeout=30)
    assert res["status"] == "error"


def test_wayback_cdx_http_scheme_fallback_on_https_timeout(monkeypatch):
    """Таймаут https://web.archive.org -> автоматический фоллбэк на
    http://web.archive.org без collapse: historical_urls распарсены,
    метаданные фоллбэка на месте (cdx_transport_scheme: http)."""
    calls: list[str] = []
    body = json.dumps(_CDX_RESPONSE).encode()

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if url.startswith("https://"):
            raise TimeoutError("https channel timed out")
        return 200, body

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "50"])

    assert res["status"] == "success", res.get("error")
    assert res["total_historical_urls"] == 2
    assert res["cdx_transport_scheme"] == "http"
    # После первого же сбоя https — http:// УЖЕ БЕЗ collapse (13A.5),
    # без второго круга по https и без раздувания limit.
    assert len(calls) == 2
    assert calls[0].startswith("https://") and "collapse=urlkey" in calls[0]
    assert calls[1].startswith("http://web.archive.org") and "collapse" not in calls[1]
    # Фоллбэк без collapse — успех по "деградированному" пути, флаг на месте.
    assert res["cdx_fallback_no_collapse"] is True
    attempts = res["cdx_attempts"]
    assert [a["outcome"] for a in attempts] == ["timeout", "success"]
    assert all(isinstance(a["duration_s"], float) and a["duration_s"] >= 0 for a in attempts)

    # Транспортный сбой НЕ-таймаут (connection refused) -> схема-фоллбэк
    # так же срабатывает: https+collapse -> http без collapse.
    calls.clear()

    def fake_fetch_refused(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if url.startswith("https://"):
            raise ConnectionRefusedError("https transport refused")
        return 200, body

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch_refused)
    res = wayback_osint.execute(["example.com", "50"])
    assert res["status"] == "success"
    assert res["cdx_transport_scheme"] == "http"
    assert len(calls) == 2
    assert calls[0].startswith("https://") and "collapse=urlkey" in calls[0]
    assert calls[1].startswith("http://web.archive.org") and "collapse" not in calls[1]
    assert [a["outcome"] for a in res["cdx_attempts"]] == ["transport", "success"]


def test_wayback_cdx_503_triggers_no_collapse_fallback(monkeypatch):
    """HTTP 503 на collapse=urlkey -> бэкофф 4s и http БЕЗ collapse (тот же
    limit); historical_urls возвращены, флаги на месте."""
    calls: list[str] = []
    body = json.dumps(_CDX_RESPONSE).encode()

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if "collapse=urlkey" in url:
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", email.message.Message(), None)
        return 200, body

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "50"])

    assert res["status"] == "success", res.get("error")
    assert res["total_historical_urls"] == 2
    assert res["cdx_fallback_no_collapse"] is True
    assert res["cdx_transport_scheme"] == "http"
    assert len(calls) == 2
    assert "collapse=urlkey" in calls[0] and calls[0].startswith("https://")
    assert "collapse" not in calls[1] and calls[1].startswith("http://")
    assert "limit=50" in calls[1]  # тот же effective_limit, не limit*4

    # 400 на collapse — НЕ деградация: немедленная честная ошибка.
    def fake_fetch_400(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        raise urllib.error.HTTPError(url, 400, "Bad Request", email.message.Message(), None)

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch_400)
    calls.clear()
    res = wayback_osint.execute(["example.com", "50"])
    assert res["status"] == "error"
    assert "HTTP 400" in res["error"]
    assert len(calls) == 1


def test_wayback_cdx_full_chain_three_steps_with_backoff(monkeypatch):
    """Batch 13A.5: полный провал цепочки — 3 шага с паузами:
    https+collapse(12s) -> sleep(4.0) -> http без collapse(22s) -> sleep(5.0)
    -> http без collapse(22s). Худший бюджет 12+4+22+5+22 = 65s < 120s."""
    sleeps: list[float] = []
    calls: list[tuple[str, int]] = []

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append((url, timeout))
        raise TimeoutError("CDX scan timed out")

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    res = wayback_osint.execute(["example.com", "50"])

    assert res["status"] == "error"
    assert sleeps == [wayback_osint.CDX_BACKOFF_AFTER_PRIMARY, wayback_osint.CDX_BACKOFF_AFTER_FALLBACK]
    assert sleeps == [4.0, 5.0]
    assert len(calls) == 3
    # Шаг 1: https + collapse, бюджет CDX_PRIMARY_TIMEOUT.
    assert calls[0][0].startswith("https://") and "collapse=urlkey" in calls[0][0]
    assert calls[0][1] == wayback_osint.CDX_PRIMARY_TIMEOUT == 12
    # Шаги 2-3: http БЕЗ collapse (тот же limit=50), бюджет CDX_FALLBACK_TIMEOUT.
    for url, t in calls[1:]:
        assert url.startswith("http://") and "collapse" not in url
        assert "limit=50" in url and "limit=200" not in url
        assert t == wayback_osint.CDX_FALLBACK_TIMEOUT == 22
    # Суммарный бюджет с паузами < policy timeout 120s.
    assert calls[0][1] + sleeps[0] + calls[1][1] + sleeps[1] + calls[2][1] < 120


def test_wayback_snapshot_http_primary_when_cdx_used_http(monkeypatch):
    """Batch 13A.5: если CDX прошёл по http, снимки грузятся с http://web.archive.org
    (фоллбэк на https при сбое); пауза SNAPSHOT_DELAY_SECONDS перед загрузкой."""
    sleeps: list[float] = []
    calls: list[str] = []
    cdx_body = json.dumps([_CDX_5COL_RESPONSE[0], _CDX_5COL_RESPONSE[1]]).encode()

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if "cdx/search" in url:
            if url.startswith("https://"):
                raise TimeoutError("https channel timed out")
            return 200, cdx_body  # http без collapse отвечает
        if url.startswith("http://"):
            raise TimeoutError("snapshot http timed out")  # фоллбэк на https
        return 200, b"<html>contact admin@example.com</html>"

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    monkeypatch.setattr(time, "sleep", sleeps.append)
    res = wayback_osint.execute(["example.com", "50", "1"])

    assert res["status"] == "success", res.get("error")
    assert res["snapshots_fetched"] == 1
    assert res["cdx_transport_scheme"] == "http"
    assert "admin@example.com" in res["emails"]
    # Пауза перед загрузкой снимка + бэкофф CDX (4s) на месте.
    assert wayback_osint.SNAPSHOT_DELAY_SECONDS in sleeps
    assert 4.0 in sleeps
    # Снимок: сначала http (CDX прошёл по http), затем фоллбэк на https.
    snapshot_calls = [u for u in calls if "cdx/search" not in u]
    assert snapshot_calls[0].startswith("http://web.archive.org/web/")
    assert snapshot_calls[1].startswith("https://web.archive.org/web/")


def test_wayback_snapshot_http_fallback_metadata(monkeypatch):
    """Таймаут снимка по https -> фоллбэк на http:// + метаданные канала."""
    calls: list[str] = []

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        calls.append(url)
        if url.startswith("https://"):
            if "/cdx/" in url:
                return 200, json.dumps(_CDX_RESPONSE).encode()
            raise TimeoutError("snapshot https timed out")
        return 200, b"<html>contact me@example.com</html>"

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "50", "1"])

    assert res["status"] == "success", res.get("error")
    assert res["snapshots_fetched"] == 1
    assert res["snapshot_transport_scheme"] == "http"
    assert "me@example.com" in res["emails"]
    assert any(u.startswith("http://web.archive.org") for u in calls)


def test_wayback_upstream_error_includes_url(monkeypatch):
    """Ошибка апстрима содержит URL запроса и статус — быстрая диагностика."""
    hdrs: Any = None

    def fake_fetch(url, timeout, max_bytes, allow_archive_redirects=False):
        raise urllib.error.HTTPError(url, 400, "Bad Request", hdrs, None)

    monkeypatch.setattr(wayback_osint, "_fetch_url_bytes", fake_fetch)
    res = wayback_osint.execute(["example.com", "10"])
    assert res["status"] == "error"
    assert "HTTP 400" in res["error"]
    assert "Bad Request" in res["error"]
    assert "web.archive.org/cdx/search/cdx" in res["error"]
