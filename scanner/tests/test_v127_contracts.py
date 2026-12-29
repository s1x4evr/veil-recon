#!/usr/bin/env python3
"""v1.2.7: регрессии контрактов данных из боевого аудита 40_tool_report.md (r3).

Покрытие:
  1. P1 bulk_dns: единственное поле с результатами — `records` (dict по домену);
     расхождения `records` vs пустой `results: []` больше быть не может —
     ключа `results` в ответе нет вообще (артефакт старых прогонов).
  2. P2 bulk_ip: `asn` извлекается из всех фактических форматов успешного
     ответа bgpview (числовой/строковый `asn` incl. "AS123", `as_number`,
     `asns[]`, `prefixes[].asn`); success без parseable ASN больше не тихий
     `asn: null`, а `sources_errors.bgpview = "asn_missing: ..."`.
  3. P2 rdap: `created_date: null` при живом ответе реестра → `degraded: true`
     + `degraded_reasons` (`registry_no_events` при пустых events,
     `missing_created_date` при иных событиях); полный ответ → `degraded: false`.
  4. VERSION == 1.2.7 и синхронный FALLBACK_RELEASE.
  5. MCP-докстринги фиксируют фактические ключи ответов (shodan_ip.open_ports,
     virustotal.stats, html_artifacts.primary_anchors, bulk_dns.records,
     rdap.degraded) — вместо раздувания JSON алиасами.

Инварианты: тесты не создают сетевых соединений (все апстримы мокаются) и
не пишут вне tmp_path.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

SCANNER_ROOT = Path(__file__).resolve().parents[1]


# ==============================================================================
# 1. P1 bulk_dns: records — единственное поле результатов, без results: []
# ==============================================================================


def _run_bulk_dns(domains: list[str]) -> dict:
    from tools import bulk_dns

    def fake_resolve(domain: str) -> dict:
        if domain.startswith("nx-"):
            return {"domain": domain, "status": "nxdomain", "ips": []}
        return {"domain": domain, "status": "resolved", "ips": ["93.184.216.1"]}

    with patch("tools.bulk_dns._resolve_one", side_effect=fake_resolve):
        return bulk_dns.execute([domains])


def test_v127_bulk_dns_records_populated_for_live_and_nxdomain():
    res = _run_bulk_dns(["live.example.com", "nx-dead.example.com"])

    assert res["status"] == "success"
    assert res["total"] == 2
    assert res["resolved"] == 1
    assert res["nxdomain"] == 1
    # records — dict, заполнен для КАЖДОГО домена (живые + NXDOMAIN).
    assert set(res["records"].keys()) == {"live.example.com", "nx-dead.example.com"}
    assert res["records"]["live.example.com"]["status"] == "resolved"
    assert res["records"]["nx-dead.example.com"]["status"] == "nxdomain"


def test_v127_bulk_dns_no_results_key_divergence():
    """Ключ `results` в ответе отсутствует — расхождение records/results
    (данные в records, results: []) структурно невозможно (аудит 40 §2.1)."""
    res = _run_bulk_dns(["live.example.com", "nx-dead.example.com"])

    assert "results" not in res, (
        "bulk_dns не должен возвращать ключ `results`: Единственный контракт "
        "— records (dict) + счётчики resolved/nxdomain"
    )
    # Если ключ когда-либо вернётся, он обязан быть согласован с records.
    if "results" in res:
        assert len(res["results"]) == res["total"]
        assert res["results"], "пустой results при resolved/nxdomain > 0 — дефект"


# ==============================================================================
# 2. P2 bulk_ip: asn из всех форматов успешного ответа bgpview
# ==============================================================================


def _run_bulk_ip_with_bgpview(bgp_response: dict) -> dict:
    from tools import bulk_ip

    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "bgpview":
            return bgp_response
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": 0, "country": "PL"}
        if tool == "abuse_ch":
            return {"status": "success", "is_malicious": False, "malware_families": []}
        raise AssertionError(f"unexpected nested tool: {tool}")

    with patch("tools.bulk_ip.execute_nested", side_effect=fake_nested):
        res = bulk_ip.execute([["45.130.151.147"]])
    return res["results"][0]


@pytest.mark.parametrize(
    ("bgp_response", "expected_asn"),
    [
        # Фактический формат bgpview.execute(): плоский числовой asn (RIPE Stat).
        ({"status": "success", "asn": 212913, "as_name": "TECH-PL", "as_country": "PL"}, 212913),
        # Строковый числовой asn.
        ({"status": "success", "asn": "50340", "as_name": "AS-SELECTEL"}, 50340),
        # Строковый asn с префиксом AS (встречается в выгрузках RIPE).
        ({"status": "success", "asn": "AS212913", "as_name": "TECH-PL"}, 212913),
        # Альтернативное имя поля as_number.
        ({"status": "success", "as_number": 219502}, 219502),
        # Вложенная форма RIPE Stat asns[] (defensive fallback).
        ({"status": "success", "asns": [{"asn": 212913, "holder": "TECH-PL"}]}, 212913),
        # Вложенная форма сырого BGPView API prefixes[].asn (defensive fallback).
        (
            {"status": "success", "prefixes": [{"asn": {"asn": 50340, "name": "SELECTEL"}}]},
            50340,
        ),
    ],
)
def test_v127_bulk_ip_extracts_asn_from_all_bgpview_formats(bgp_response, expected_asn):
    row = _run_bulk_ip_with_bgpview(bgp_response)

    assert row["asn"] == expected_asn
    assert row["asn"] is not None, "тихий asn: null при живом bgpview недопустим"
    assert "bgpview" not in row["sources_errors"]


def test_v127_bulk_ip_asn_missing_marked_when_bgpview_success_without_asn():
    """Ветка live-дефекта: bgpview success, но ASN не извлёкся — фиксируется
    явно (asn_missing в sources_errors), а не теряется молча."""
    row = _run_bulk_ip_with_bgpview({"status": "success", "asn": None, "as_name": None})

    assert row["asn"] is None
    assert "bgpview" in row["sources_failed"]
    assert "asn_missing" in row["sources_errors"].get("bgpview", "")


def test_v127_bulk_ip_as_name_falls_back_to_description():
    row = _run_bulk_ip_with_bgpview(
        {"status": "success", "asn": 212913, "as_name": None, "as_description": "TECH-PL Sp. z o.o."}
    )
    assert row["as_name"] == "TECH-PL Sp. z o.o."


# ==============================================================================
# 3. P2 rdap: degraded/degraded_reasons при created_date: null
# ==============================================================================


def _run_rdap_domain(payload: dict) -> dict:
    from tools import rdap

    with patch("tools.rdap._fetch_json", return_value=payload):
        return rdap.execute(["example.com", "domain"])


def test_v127_rdap_degraded_when_registry_returns_no_events():
    res = _run_rdap_domain(
        {
            "handle": "EXAMPLE-COM",
            "status": ["active"],
            "events": [],
            "nameservers": [{"ldhName": "ns1.example.com"}],
        }
    )

    assert res["status"] == "success", "статус не трогаем — существующие потребители читают success"
    assert res["created_date"] is None
    assert res["degraded"] is True
    assert res["degraded_reasons"] == ["registry_no_events"]


def test_v127_rdap_missing_created_date_when_other_events_present():
    res = _run_rdap_domain(
        {
            "events": [
                {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
            ],
            "nameservers": [],
        }
    )

    assert res["status"] == "success"
    assert res["created_date"] is None
    assert res["degraded"] is True
    assert res["degraded_reasons"] == ["missing_created_date"]


def test_v127_rdap_not_degraded_with_registration_event():
    res = _run_rdap_domain(
        {
            "events": [
                {"eventAction": "registration", "eventDate": "2020-05-14T09:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-05-14T09:00:00Z"},
            ],
            "nameservers": [{"ldhName": "ns1.example.com"}],
        }
    )

    assert res["status"] == "success"
    assert res["created_date"] == "2020-05-14T09:00:00Z"
    assert res["degraded"] is False
    assert res["degraded_reasons"] == []


# ==============================================================================
# 4. VERSION: 1.2.7 и синхронный FALLBACK_RELEASE
# ==============================================================================


def test_v127_version_file_is_127():
    value = (SCANNER_ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert value == "1.2.7"


def test_v127_fallback_release_matches_version():
    from wrappers.common import FALLBACK_RELEASE

    assert FALLBACK_RELEASE == "1.2.7"


# ==============================================================================
# 5. MCP-докстринги фиксируют фактические ключи ответов (без алиасов в JSON)
# ==============================================================================


def _tool_doc(name: str) -> str:
    from scanner_mcp import server as mcp_server

    tool = mcp_server.mcp._tool_manager.get_tool(name)
    assert tool is not None, f"MCP tool '{name}' не зарегистрирован"
    return str(getattr(tool, "description", "") or "")


def test_v127_mcp_bulk_dns_docstring_documents_records():
    doc = _tool_doc("bulk_dns")
    assert "records" in doc
    assert "results" in doc, "докстринг должен явно предупреждать об отсутствии ключа results"


def test_v127_mcp_shodan_ip_docstring_documents_open_ports():
    doc = _tool_doc("shodan_ip")
    for key in ("open_ports", "vulns", "hostnames"):
        assert key in doc


def test_v127_mcp_virustotal_docstring_documents_stats():
    doc = _tool_doc("virustotal")
    for key in ("stats", "priority_detections", "timeline", "network"):
        assert key in doc


def test_v127_mcp_html_artifacts_docstring_documents_schema():
    doc = _tool_doc("html_artifacts")
    for key in ("primary_anchors", "cms_attribution", "extracted_entities"):
        assert key in doc


def test_v127_mcp_rdap_docstring_documents_degraded():
    doc = _tool_doc("rdap")
    assert "degraded" in doc
    assert "degraded_reasons" in doc
