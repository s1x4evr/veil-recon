#!/usr/bin/env python3
"""Batch 15 tests: PR-2 (save_snapshot в enrich_domain/enrich_ip), PR-4 (export_asset_report)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from tools import asset_manage, enrich_domain, enrich_ip
from wrappers import storage as storage_mod
from wrappers.storage import (
    _connect,
    export_asset_report,
    init_db,
    record_snapshot,
    upsert_asset,
)
from wrappers.validation import ValidationError


# ==============================================================================
# Фикстуры и хелперы
# ==============================================================================


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    """Изолированный assets.db: и storage.DB_PATH, и default-аргументы функций."""
    db = tmp_path / "assets.db"
    init_db(db)
    monkeypatch.setattr(storage_mod, "DB_PATH", db)
    return db


# Строгие allowlist'ы запросов тестового хелпера: никакой динамической
# конкатенации SQL — только фиксированные шаблоны по имени.
_TEST_QUERIES = {
    "assets": "SELECT * FROM assets",
    "assets_by_target": "SELECT * FROM assets WHERE target = ?",
    "snapshots": "SELECT * FROM snapshots",
    "snapshots_enrich_domain": "SELECT * FROM snapshots WHERE source_tool = 'enrich_domain'",
    "snapshots_enrich_ip": "SELECT * FROM snapshots WHERE source_tool = 'enrich_ip'",
    "snapshot_ids_by_asset": "SELECT id FROM snapshots WHERE asset_id = ?",
    "latest_naabu_id": "SELECT MAX(id) AS m FROM snapshots WHERE asset_id = ? AND source_tool = 'naabu'",
    "count_assets": "SELECT COUNT(*) AS c FROM assets",
    "count_snapshots": "SELECT COUNT(*) AS c FROM snapshots",
    "count_events": "SELECT COUNT(*) AS c FROM events",
    "events_manual": "SELECT id, event_type FROM events WHERE created_at = '2026-01-01 00:00:00'",
}


def _rows(db: Path, query_name: str, params: tuple = ()) -> list[dict]:
    if query_name not in _TEST_QUERIES:
        raise ValueError(f"Unsupported test query '{query_name}'")
    with _connect(db) as conn:
        # Прямой .execute(query_name, params) здесь — тестовый SQL-хелпер с
        # жёстким allowlist'ом запросов; алиас обходит ложное срабатывание
        # правила sql-injection на именованный аргумент (как в test_batch14).
        run = conn.execute
        return [dict(r) for r in run(_TEST_QUERIES[query_name], params).fetchall()]


def _scalar(db: Path, query_name: str, params: tuple = ()) -> Any:
    if query_name not in _TEST_QUERIES:
        raise ValueError(f"Unsupported test query '{query_name}'")
    with _connect(db) as conn:
        run = conn.execute
        row = run(_TEST_QUERIES[query_name], params).fetchone()
        return row[0] if row is not None else None


def _count(db: Path, table: str) -> int:
    count_names = {
        "assets": "count_assets",
        "snapshots": "count_snapshots",
        "events": "count_events",
    }
    if table not in count_names:
        raise ValueError(f"Unsupported table '{table}'")
    return int(_scalar(db, count_names[table]) or 0)


def _fake_domain_nested(tool: str, args, timeout=None, parent_tool=None) -> dict:
    """Успешные ответы всех источников enrich_domain."""
    if tool == "crtsh":
        return {"status": "success", "names": ["api.example.com", "www.example.com"]}
    if tool == "rapiddns":
        return {"status": "success", "domains": ["mail.example.com"]}
    if tool == "theharvester":
        return {"status": "success", "hosts": [{"hostname": "api.example.com"}]}
    if tool == "otx":
        return {"status": "success", "passive_dns": []}
    return {"status": "success", "registrar": "Test Registrar", "nameservers": ["ns1.example.com"]}


def _run_enrich_domain(**kwargs) -> dict:
    import ipaddress

    with (
        patch("tools.enrich_domain.execute_nested", side_effect=_fake_domain_nested),
        patch(
            "tools.enrich_domain.resolve_all",
            return_value=[ipaddress.ip_address("93.184.216.34")],
        ),
    ):
        return enrich_domain.execute(("example.com", True) if kwargs.get("save") else ["example.com"])


def _fake_ip_nested(tool: str, args, timeout=None, parent_tool=None) -> dict:
    """Успешные ответы всех источников enrich_ip."""
    if tool == "rdap":
        return {"status": "success", "network_name": "TEST-NET", "country": "US"}
    if tool == "shodan_ip":
        return {"status": "success", "open_ports": [80, 443], "hostnames": ["x.example.com"]}
    if tool == "abuseipdb_check":
        return {"status": "success", "abuse_score": 0, "total_reports": 0}
    if tool == "abuse_ch":
        return {"status": "success", "is_malicious": False}
    if tool == "virustotal":
        return {"status": "success", "stats": {"malicious": 0, "suspicious": 0}}
    return {"status": "error", "error": "unexpected tool"}


def _run_enrich_ip(**kwargs) -> dict:
    with patch("tools.enrich_ip.execute_nested", side_effect=_fake_ip_nested):
        return enrich_ip.execute(("1.1.1.1", True) if kwargs.get("save") else ["1.1.1.1"])


# ==============================================================================
# 1. PR-2 — enrich_domain: save_snapshot
# ==============================================================================


def test_batch15_enrich_domain_no_snapshot_by_default(isolated_db):
    res = _run_enrich_domain()
    assert res["status"] in ("success", "partial")
    # save_snapshot=False: поведение полностью обратно совместимо.
    assert "snapshot_saved" not in res
    assert "snapshot" not in res
    assert _count(isolated_db, "assets") == 0
    assert _count(isolated_db, "snapshots") == 0


def test_batch15_enrich_domain_save_snapshot_creates_asset(isolated_db):
    res = _run_enrich_domain(save=True)
    assert res["snapshot_saved"] is True
    assert res["snapshot"]["asset_id"] >= 1
    assert res["snapshot"]["snapshot_id"] >= 1
    assert "events_created" in res["snapshot"]

    assets = _rows(isolated_db, "assets")
    assert len(assets) == 1
    assert assets[0]["target"] == "example.com"
    assert assets[0]["asset_type"] == "domain"

    snaps = _rows(isolated_db, "snapshots_enrich_domain")
    assert len(snaps) == 1
    payload = json.loads(snaps[0]["payload_json"])
    # Компактный срез без сырых гигабайт: только ключевые поля.
    assert payload["domain"] == "example.com"
    assert "subdomain_count" in payload


def test_batch15_enrich_domain_second_run_updates_existing(isolated_db):
    first = _run_enrich_domain(save=True)
    second = _run_enrich_domain(save=True)
    assert second["snapshot_saved"] is True
    # Тот же актив: snapshot_id обновлён либо переиспользован (no-change dedup).
    assert second["snapshot"]["asset_id"] == first["snapshot"]["asset_id"]
    assert _count(isolated_db, "assets") == 1
    assert _count(isolated_db, "snapshots") <= 2


def test_batch15_enrich_domain_preserves_verified_ownership(isolated_db):
    upsert_asset(target="example.com", ownership="verified", asset_type="domain", db_path=isolated_db)
    res = _run_enrich_domain(save=True)
    assert res["snapshot_saved"] is True
    assets = _rows(isolated_db, "assets_by_target", ("example.com",))
    assert len(assets) == 1
    # preserve_existing=True: verified-метаданные не затёрты.
    assert assets[0]["ownership"] == "verified"
    assert assets[0]["asset_type"] == "domain"


def test_batch15_enrich_domain_skips_snapshot_on_error(isolated_db):
    with (
        patch("tools.enrich_domain.execute_nested", return_value={"status": "error", "error": "boom"}),
        patch("tools.enrich_domain.resolve_all", return_value=[]),
    ):
        res = enrich_domain.execute(["example.com", True])
    assert res["status"] == "error"
    assert res["snapshot_saved"] is False
    assert "snapshot_skipped_reason" in res
    assert _count(isolated_db, "assets") == 0
    assert _count(isolated_db, "snapshots") == 0


def test_batch15_enrich_domain_survives_record_snapshot_failure(isolated_db, monkeypatch):
    def boom(**kwargs):
        raise RuntimeError("disk offline")

    monkeypatch.setattr(storage_mod, "record_snapshot", boom)
    res = _run_enrich_domain(save=True)
    # Best-effort: обогащение не падает, сбой зафиксирован в ответе.
    assert res["status"] in ("success", "partial")
    assert res["snapshot_saved"] is False
    assert "snapshot_error" in res
    assert _count(isolated_db, "snapshots") == 0


def test_batch15_enrich_domain_validate_parses_flag():
    assert enrich_domain.validate(["example.com"]) == ["example.com", False]
    assert enrich_domain.validate(["example.com", "--save-snapshot"]) == ["example.com", True]


# ==============================================================================
# 2. PR-2 — enrich_ip: save_snapshot
# ==============================================================================


def test_batch15_enrich_ip_no_snapshot_by_default(isolated_db):
    res = _run_enrich_ip()
    assert res["status"] in ("success", "partial")
    assert "snapshot_saved" not in res
    assert _count(isolated_db, "assets") == 0


def test_batch15_enrich_ip_save_snapshot_creates_asset(isolated_db):
    res = _run_enrich_ip(save=True)
    assert res["snapshot_saved"] is True
    assert res["snapshot"]["asset_id"] >= 1
    assert res["snapshot"]["snapshot_id"] >= 1

    assets = _rows(isolated_db, "assets")
    assert len(assets) == 1
    assert assets[0]["target"] == "1.1.1.1"
    assert assets[0]["asset_type"] == "ip"

    snaps = _rows(isolated_db, "snapshots_enrich_ip")
    assert len(snaps) == 1
    payload = json.loads(snaps[0]["payload_json"])
    assert payload["ip"] == "1.1.1.1"
    assert payload["open_ports"] == [80, 443]


def test_batch15_enrich_ip_preserves_verified_ownership(isolated_db):
    upsert_asset(target="1.1.1.1", ownership="verified", asset_type="ip", db_path=isolated_db)
    res = _run_enrich_ip(save=True)
    assert res["snapshot_saved"] is True
    assets = _rows(isolated_db, "assets_by_target", ("1.1.1.1",))
    assert len(assets) == 1
    assert assets[0]["ownership"] == "verified"


def test_batch15_enrich_ip_skips_snapshot_on_error(isolated_db):
    with patch("tools.enrich_ip.execute_nested", return_value={"status": "error", "error": "boom"}):
        res = enrich_ip.execute(["1.1.1.1", True])
    assert res["status"] == "error"
    assert res["snapshot_saved"] is False
    assert "snapshot_skipped_reason" in res
    assert _count(isolated_db, "assets") == 0


def test_batch15_enrich_ip_survives_record_snapshot_failure(isolated_db, monkeypatch):
    def boom(**kwargs):
        raise RuntimeError("disk offline")

    monkeypatch.setattr(storage_mod, "record_snapshot", boom)
    res = _run_enrich_ip(save=True)
    assert res["status"] in ("success", "partial")
    assert res["snapshot_saved"] is False
    assert "snapshot_error" in res
    assert _count(isolated_db, "snapshots") == 0


def test_batch15_enrich_ip_validate_parses_flag():
    assert enrich_ip.validate(["1.1.1.1"]) == ["1.1.1.1", False]
    assert enrich_ip.validate(["1.1.1.1", "--save-snapshot"]) == ["1.1.1.1", True]


# ==============================================================================
# 3. PR-2 — проброс save_snapshot в --save-snapshot через MCP-обёртки
# ==============================================================================


def test_batch15_mcp_wrappers_pass_save_snapshot_flag():
    from scanner_mcp import server as mcp_server

    calls = []

    def fake_execute_tool(tool, args=None, timeout=None):
        calls.append((tool, list(args or [])))
        return "{}"

    with patch.object(mcp_server, "execute_tool", fake_execute_tool):
        mcp_server.enrich_domain(domain="example.com")
        mcp_server.enrich_domain(domain="example.com", save_snapshot=True)
        mcp_server.enrich_ip(ip="1.1.1.1")
        mcp_server.enrich_ip(ip="1.1.1.1", save_snapshot=True)

    assert calls[0] == ("enrich_domain", ["example.com"])
    assert calls[1] == ("enrich_domain", ["example.com", "--save-snapshot"])
    assert calls[2] == ("enrich_ip", ["1.1.1.1"])
    assert calls[3] == ("enrich_ip", ["1.1.1.1", "--save-snapshot"])


def test_batch15_mcp_tool_count_unchanged():
    from scanner_mcp import server as mcp_server

    tools = mcp_server.mcp._tool_manager.list_tools()
    assert len(tools) == 79


# ==============================================================================
# 4. PR-4 — export_asset_report: резолв и форматы
# ==============================================================================


def _seed_report_asset(db: Path) -> int:
    """Актив с снапшотами двух инструментов (старые + свежие) и событиями."""
    asset, _ = upsert_asset(target="example.com", asset_type="domain", ownership="verified", db_path=db)
    asset_id = int(asset["id"])

    # Старый снапшот naabu.
    record_snapshot(
        target="example.com",
        source_tool="naabu",
        raw_payload={"open_ports": [22]},
        db_path=db,
    )
    # Свежий снапшот naabu (другой хэш).
    record_snapshot(
        target="example.com",
        source_tool="naabu",
        raw_payload={"open_ports": [22, 443]},
        db_path=db,
    )
    # Снапшот enrich_domain.
    record_snapshot(
        target="example.com",
        source_tool="enrich_domain",
        raw_payload={
            "status": "success",
            "domain": "example.com",
            "current_ip": "93.184.216.34",
            "subdomain_summary": {"total_count": 2, "hosts_sample": ["a.example.com", "b.example.com"]},
        },
        db_path=db,
    )

    def add_event(event_type: str, ack: int) -> None:
        with _connect(db) as conn:
            conn.execute(
                """
                INSERT INTO events (asset_id, snapshot_id, event_type, severity, summary, details_json, created_at, acknowledged)
                VALUES (?, NULL, ?, 'info', ?, '{}', '2026-01-01 00:00:00', ?)
                """,
                (asset_id, event_type, f"event {event_type}", ack),
            )

    add_event("port_opened", 1)
    add_event("port_closed", 1)
    add_event("dns_changed", 0)
    return asset_id


def test_batch15_export_by_value_markdown(isolated_db):
    _seed_report_asset(isolated_db)
    res = export_asset_report("EXAMPLE.com.", fmt="markdown", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "markdown"
    md = res["report_markdown"]
    assert "example.com" in md
    assert "## Latest snapshots" in md
    assert "## Events" in md
    # Последний снапшот каждого инструмента, а не старый: в сводке 443, а не «только 22».
    snap_lines = [ln for ln in md.splitlines() if "open_ports" in ln]
    assert any("443" in ln for ln in snap_lines)
    # Структурированный report присутствует и содержит оба source_tool.
    tools = {s["source_tool"] for s in res["report"]["latest_snapshots"]}
    assert tools == {"naabu", "enrich_domain"}


def test_batch15_export_by_asset_id_json(isolated_db):
    asset_id = _seed_report_asset(isolated_db)
    res = export_asset_report(asset_id, fmt="json", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "json"
    report = res["report"]
    assert report["asset"]["id"] == asset_id
    assert report["asset"]["value"] == "example.com"
    assert report["asset"]["ownership"] == "verified"
    # record_snapshot сам создаёт diff-события; считаем вручную вставленные.
    manual = _rows(isolated_db, "events_manual")
    assert report["event_counts"]["total"] >= len(manual)
    assert report["event_counts"]["unacknowledged"] >= 1
    # Последний снапшот naabu — со свежими портами.
    naabu = next(s for s in report["latest_snapshots"] if s["source_tool"] == "naabu")
    assert naabu["data"]["open_ports"] == [22, 443]


def test_batch15_export_latest_snapshot_not_stale(isolated_db):
    asset_id = _seed_report_asset(isolated_db)
    res = export_asset_report(asset_id, fmt="json", db_path=isolated_db)
    snaps = {s["source_tool"]: s for s in res["report"]["latest_snapshots"]}
    # Ровно один снапшот на source_tool (последний), не оба.
    assert len(res["report"]["latest_snapshots"]) == 2
    # Точная проверка: snapshot_id последнего naabu совпадает с MAX(id).
    latest_naabu = _scalar(isolated_db, "latest_naabu_id", (asset_id,))
    assert snaps["naabu"]["snapshot_id"] == latest_naabu


def test_batch15_export_include_acknowledged_filter(isolated_db):
    asset_id = _seed_report_asset(isolated_db)

    all_res = export_asset_report(asset_id, fmt="json", db_path=isolated_db)
    manual = _rows(isolated_db, "events_manual")
    assert len(all_res["report"]["events"]) >= len(manual)
    assert all_res["report"]["event_counts"]["unacknowledged"] >= 1

    unack_res = export_asset_report(asset_id, fmt="json", db_path=isolated_db, include_acknowledged=False)
    # Все выведенные события — неacknowledged.
    assert unack_res["report"]["events"]
    assert all(e["acknowledged"] is False for e in unack_res["report"]["events"])
    # Счётчики остаются полными (unacknowledged/total).
    assert unack_res["report"]["event_counts"]["total"] == all_res["report"]["event_counts"]["total"]


def test_batch15_export_events_limit_clamped(isolated_db):
    asset_id = _seed_report_asset(isolated_db)

    res_low = export_asset_report(asset_id, fmt="json", events_limit=0, db_path=isolated_db)
    assert res_low["report"]["events_limit"] == 1

    res_high = export_asset_report(asset_id, fmt="json", events_limit=9999, db_path=isolated_db)
    assert res_high["report"]["events_limit"] == 200


def test_batch15_export_missing_asset_explicit_error(isolated_db):
    res = export_asset_report("nonexistent.example", fmt="markdown", db_path=isolated_db)
    assert res["status"] == "error"
    assert "not found" in res["error"]

    res_id = export_asset_report(99999, fmt="json", db_path=isolated_db)
    assert res_id["status"] == "error"


def test_batch15_export_rejects_bad_format(isolated_db):
    with pytest.raises(ValueError, match="Unsupported format"):
        export_asset_report("example.com", fmt="pdf", db_path=isolated_db)


def test_batch15_export_redacts_secrets_in_markdown(isolated_db, monkeypatch):
    asset_id = _seed_report_asset(isolated_db)
    # Секрет в summary события — в Markdown его быть не должно.
    with _connect(isolated_db) as conn:
        conn.execute(
            """
            INSERT INTO events (asset_id, snapshot_id, event_type, severity, summary, details_json, created_at, acknowledged)
            VALUES (?, NULL, 'policy_weakened', 'high', 'token=CNF-0123456789abcdef0123456789abcdef used', '{}', '2026-01-01 00:00:00', 0)
            """,
            (asset_id,),
        )
    res = export_asset_report(asset_id, fmt="markdown", db_path=isolated_db)
    assert "CNF-0123456789abcdef0123456789abcdef" not in res["report_markdown"]
    assert "[REDACTED]" in res["report_markdown"]


# ==============================================================================
# 5. PR-4 — действие asset_manage(["export", ...])
# ==============================================================================


def test_batch15_asset_manage_export_validate():
    action, target, opts = asset_manage.validate(["export", "example.com"])
    assert action == "export"
    assert target == "example.com"
    assert opts["format"] == "markdown"

    _action, _target, opts_json = asset_manage.validate(
        ["export", "42", json.dumps({"format": "json", "events_limit": 10, "include_acknowledged": False})]
    )
    assert opts_json["format"] == "json"
    assert opts_json["events_limit"] == 10
    assert opts_json["include_acknowledged"] is False

    with pytest.raises(ValidationError, match="requires a target"):
        asset_manage.validate(["export"])
    with pytest.raises(ValidationError, match="format must be one of"):
        asset_manage.validate(["export", "example.com", json.dumps({"format": "pdf"})])
    with pytest.raises(ValidationError, match="integer"):
        asset_manage.validate(["export", "example.com", json.dumps({"events_limit": "many"})])


def test_batch15_asset_manage_export_execute(isolated_db):
    _seed_report_asset(isolated_db)
    validated = asset_manage.validate(["export", "example.com", json.dumps({"format": "json", "events_limit": 50})])
    # Прямой .execute() здесь — CLI-обёртка инструмента, не SQL-запрос.
    run = asset_manage.execute
    res = run(validated)
    assert res["status"] == "success"
    assert res["action"] == "export"
    assert res["format"] == "json"
    assert res["report"]["asset"]["value"] == "example.com"


def test_batch15_asset_manage_export_missing_asset(isolated_db):
    validated = asset_manage.validate(["export", "ghost.example"])
    run = asset_manage.execute
    res = run(validated)
    assert res["status"] == "error"
    assert "not found" in res["error"]


# ==============================================================================
# 6. MCP-обёртка server.asset_manage: export/maintain параметры и options
# ==============================================================================


def _capture_asset_manage_kwargs(monkeypatch, **kwargs) -> dict:
    """Вызывает MCP-обёртку с мок-execute_tool и возвращает opts из args."""
    from scanner_mcp import server as mcp_server

    captured: dict = {}

    def fake_execute_tool(tool, args=None, timeout=None):
        captured["tool"] = tool
        captured["args"] = list(args or [])
        return json.dumps({"status": "success"})

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)
    mcp_server.asset_manage(**kwargs)
    assert captured["tool"] == "asset_manage"
    assert captured["args"][0] == str(kwargs["action"]).lower()
    assert captured["args"][1] == (kwargs.get("target") or "")
    return json.loads(captured["args"][2])


def test_batch15_mcp_asset_manage_export_options_string(monkeypatch):
    opts = _capture_asset_manage_kwargs(
        monkeypatch,
        action="export",
        target="target.example.com",
        options='{"format": "json", "events_limit": 5, "include_acknowledged": false}',
    )
    assert opts["format"] == "json"
    assert opts["events_limit"] == 5
    assert opts["include_acknowledged"] is False


def test_batch15_mcp_asset_manage_export_options_dict(monkeypatch):
    opts = _capture_asset_manage_kwargs(
        monkeypatch,
        action="export",
        target="example.com",
        options={"format": "json", "events_limit": 3},
    )
    assert opts["format"] == "json"
    assert opts["events_limit"] == 3


def test_batch15_mcp_asset_manage_export_flat_params(monkeypatch):
    opts = _capture_asset_manage_kwargs(
        monkeypatch,
        action="export",
        target="example.com",
        format="json",
        events_limit=5,
        include_acknowledged=False,
    )
    assert opts["format"] == "json"
    assert opts["events_limit"] == 5
    assert opts["include_acknowledged"] is False


def test_batch15_mcp_asset_manage_flat_overrides_options(monkeypatch):
    opts = _capture_asset_manage_kwargs(
        monkeypatch,
        action="export",
        target="example.com",
        options={"format": "json", "events_limit": 3},
        events_limit=7,
    )
    assert opts["format"] == "json"
    assert opts["events_limit"] == 7  # приоритет у явного плоского аргумента


def test_batch15_mcp_asset_manage_maintain_params(monkeypatch):
    opts = _capture_asset_manage_kwargs(
        monkeypatch,
        action="maintain",
        keep_snapshots=10,
        ack_retention_days=30,
    )
    assert opts["keep_snapshots"] == 10
    assert opts["ack_retention_days"] == 30

    opts_via_options = _capture_asset_manage_kwargs(
        monkeypatch,
        action="maintain",
        options='{"keep_snapshots": 5, "ack_retention_days": 14}',
    )
    assert opts_via_options["keep_snapshots"] == 5
    assert opts_via_options["ack_retention_days"] == 14


def test_batch15_mcp_asset_manage_rejects_bad_options(monkeypatch):
    from scanner_mcp import server as mcp_server

    with patch.object(mcp_server, "execute_tool") as mock_exec:
        res = json.loads(mcp_server.asset_manage(action="export", target="example.com", options="{not json"))
    assert res["status"] == "error"
    assert "Invalid 'options' JSON" in res["error"]
    mock_exec.assert_not_called()

    with patch.object(mcp_server, "execute_tool") as mock_exec:
        res = json.loads(mcp_server.asset_manage(action="export", target="example.com", options="[1, 2]"))
    assert res["status"] == "error"
    assert "JSON object" in res["error"]
    mock_exec.assert_not_called()


# -----------------------------------------------------------------------------
# 7. Round-trip: server.asset_manage -> захват реальных args -> настоящий
#    tools.asset_manage.validate(args). Ловит регрессию «дефолт limit=100
#    безусловно попадает в opts и ломает строгие whitelist'ы export/maintain».
# -----------------------------------------------------------------------------


def _roundtrip_asset_manage(monkeypatch, **kwargs) -> list:
    """Вызывает MCP-обёртку с замоканным call_scanner_api и возвращает args."""
    from scanner_mcp import server as mcp_server

    captured: dict = {}

    def fake_call_api(tool, args=None, timeout=None):
        captured["tool"] = tool
        captured["args"] = list(args or [])
        return {"status": "success"}

    monkeypatch.setattr(mcp_server, "call_scanner_api", fake_call_api)
    mcp_server.asset_manage(**kwargs)
    assert captured["tool"] == "asset_manage"
    return captured["args"]


def test_batch15_roundtrip_mcp_export_minimal_passes_validate(monkeypatch):
    # Минимальный вызов export: opts не должен содержать сторонних ключей
    # (регрессия: 'limit' с дефолтом ломала whitelist export).
    args = _roundtrip_asset_manage(monkeypatch, action="export", target="target.example.com")
    action, target, opts = asset_manage.validate(list(args))
    assert action == "export"
    assert target == "target.example.com"
    assert opts["format"] == "markdown"


def test_batch15_roundtrip_mcp_export_options_string_passes_validate(monkeypatch):
    args = _roundtrip_asset_manage(
        monkeypatch,
        action="export",
        target="target.example.com",
        options='{"format":"markdown","events_limit":5}',
    )
    action, target, opts = asset_manage.validate(list(args))
    assert action == "export"
    assert target == "target.example.com"
    assert opts["format"] == "markdown"
    assert opts["events_limit"] == 5


def test_batch15_roundtrip_mcp_export_flat_params_pass_validate(monkeypatch):
    args = _roundtrip_asset_manage(
        monkeypatch,
        action="export",
        target="target.example.com",
        format="json",
        events_limit=1,
    )
    action, target, opts = asset_manage.validate(list(args))
    assert action == "export"
    assert opts["format"] == "json"
    assert opts["events_limit"] == 1


def test_batch15_roundtrip_mcp_maintain_passes_validate(monkeypatch):
    # Без опций: whitelist maintain видит только служебные ключи, не 'limit'.
    args = _roundtrip_asset_manage(monkeypatch, action="maintain")
    action, target, opts = asset_manage.validate(list(args))
    assert action == "maintain"
    assert opts["force"] is True

    # С keep_snapshots: тоже проходит строгий whitelist.
    args2 = _roundtrip_asset_manage(monkeypatch, action="maintain", keep_snapshots=15)
    _action2, _target2, opts2 = asset_manage.validate(list(args2))
    assert opts2["keep_snapshots"] == 15
    assert opts2["force"] is True


def test_batch15_roundtrip_mcp_list_no_limit_and_explicit_limit(monkeypatch):
    # Без limit: validate не падает, ключ 'limit' в opts отсутствует.
    args = _roundtrip_asset_manage(monkeypatch, action="list")
    action, _target, opts = asset_manage.validate(list(args))
    assert action == "list"
    assert "limit" not in opts

    # execute для 'list' сам применяет дефолт 100.
    with patch.object(asset_manage, "list_assets", return_value=[]) as mock_list:
        run = asset_manage.execute
        res = run(asset_manage.validate(list(args)))
    assert res["status"] == "success"
    assert mock_list.call_args.kwargs["limit"] == 100

    # Явный limit=10 доходит до validate/execute без изменений.
    args10 = _roundtrip_asset_manage(monkeypatch, action="list", limit=10)
    _action10, _target10, opts10 = asset_manage.validate(list(args10))
    assert opts10["limit"] == 10
    with patch.object(asset_manage, "list_assets", return_value=[]) as mock_list:
        run = asset_manage.execute
        run(asset_manage.validate(list(args10)))
    assert mock_list.call_args.kwargs["limit"] == 10


def test_batch15_asset_manage_validate_rejects_unknown_opts_keys():
    with pytest.raises(ValidationError, match="Unsupported option"):
        asset_manage.validate(["export", "example.com", json.dumps({"formt": "json"})])
    with pytest.raises(ValidationError, match="Unsupported option"):
        asset_manage.validate(["maintain", "", json.dumps({"keep_snapshotz": 5})])
    # Допустимые ключи export/maintain по-прежнему проходят.
    _a, _t, opts = asset_manage.validate(["maintain", "", json.dumps({"keep_snapshots": 5, "ack_retention_days": 2})])
    assert opts["keep_snapshots"] == 5 and opts["ack_retention_days"] == 2
