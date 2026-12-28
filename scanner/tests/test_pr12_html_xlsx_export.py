#!/usr/bin/env python3
"""PR-12: Standalone HTML и zero-dependency XLSX экспорт отчётов по активам.

Покрывает: валидацию новых форматов asset_manage, автономность HTML (ноль
внешних URL), XSS-экранирование, секции отчёта, валидность OOXML/zip для xlsx,
защиту от Formula Injection и недопустимых XML 1.0 управляющих символов, а
также регрессию markdown/json-экспорта (поведание не должно измениться).
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

from storage import fact_graph
from tools import asset_manage
from wrappers import exporters
from wrappers import storage as storage_mod
from wrappers.storage import export_asset_report, init_db, record_snapshot, upsert_asset
from wrappers.validation import ValidationError


# ==============================================================================
# Фикстуры и хелперы
# ==============================================================================


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    """Изолированный assets.db + каталог отчётов + отсутствующий граф/логи."""
    db = tmp_path / "assets.db"
    init_db(db)
    monkeypatch.setattr(storage_mod, "DB_PATH", db)
    monkeypatch.setenv("SCANNER_REPORTS_DIR", str(tmp_path / "reports"))
    # Граф и аудит-логи — на заведомо несуществующие пути (best-effort → пусто).
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(tmp_path / "no_such_graph.db"))
    monkeypatch.setattr(exporters, "_audit_log_paths", lambda: [tmp_path / "no_audit.jsonl"])
    return db


def _seed_asset(db: Path, *, notes: str = "") -> int:
    asset, _ = upsert_asset(target="example.com", asset_type="domain", ownership="verified", notes=notes, db_path=db)
    record_snapshot(
        target="example.com",
        source_tool="naabu",
        raw_payload={"open_ports": [443]},
        db_path=db,
    )
    return int(asset["id"])


def _seed_graph(db_path: Path) -> None:
    fact_graph.upsert_graph(
        entities=[
            {"kind": "domain", "value": "example.com"},
            {"kind": "ip", "value": "93.184.216.1"},
        ],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "93.184.216.1",
                "confidence": "confirmed",
                "source_tool": "bulk_dns",
            }
        ],
        db_path=db_path,
    )


# ==============================================================================
# 1. Валидация форматов asset_manage
# ==============================================================================


def test_pr12_validate_accepts_html_and_xlsx():
    args_html = asset_manage.validate(["export", "example.com", '{"format": "html"}'])
    assert args_html[0] == "export"
    assert args_html[2]["format"] == "html"

    args_xlsx = asset_manage.validate(["export", "example.com", '{"format": "xlsx"}'])
    assert args_xlsx[2]["format"] == "xlsx"


def test_pr12_validate_still_rejects_unknown_format():
    with pytest.raises(ValidationError):
        asset_manage.validate(["export", "example.com", '{"format": "pdf"}'])

    # Старые форматы по-прежнему валидны.
    assert asset_manage.validate(["export", "example.com", '{"format": "markdown"}'])[2]["format"] == "markdown"
    assert asset_manage.validate(["export", "example.com", '{"format": "json"}'])[2]["format"] == "json"


# ==============================================================================
# 2. HTML-экспорт
# ==============================================================================


def test_pr12_html_export_writes_file_with_metadata(isolated_db):
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "html"
    assert res["target"] == "example.com"

    path = Path(res["file_path"])
    assert path.exists()
    assert path.suffix == ".html"
    # Файл лежит в каталоге отчётов, в подкаталоге YYYY-MM-DD.
    assert path.parent.parent == isolated_db.parent / "reports"
    assert re.match(r"^\d{4}-\d{2}-\d{2}$", path.parent.name)
    assert res["size_bytes"] == path.stat().st_size
    assert len(res["sha256"]) == 64
    assert int(res["sha256"], 16) >= 0  # валидный hex-digest


def test_pr12_html_is_fully_self_contained(isolated_db):
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    html_text = Path(res["file_path"]).read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    # Ноль внешних ссылок: ни script src, ни link href, ни url(http...) в CSS.
    assert "<script src=" not in html_text
    assert "<link" not in html_text
    assert "http://" not in html_text
    assert "https://" not in html_text
    assert "url(http" not in html_text
    # Inline-механика на месте.
    assert "<style>" in html_text
    assert "<script>" in html_text


def test_pr12_html_escapes_xss_in_notes(isolated_db):
    payload = "<script>alert(1)</script>"
    _seed_asset(isolated_db, notes=payload)
    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    html_text = Path(res["file_path"]).read_text(encoding="utf-8")
    assert payload not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text


def test_pr12_html_contains_required_sections(isolated_db, tmp_path, monkeypatch):
    _seed_asset(isolated_db)
    # Граф фактов — реальная тестовая БД.
    graph_db = tmp_path / "fact_graph.db"
    _seed_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    # Методология — запись аудита с секретом (должна быть отредактирована).
    audit_path = tmp_path / "mcp_audit.jsonl"
    audit_path.write_text(
        json.dumps(
            {
                "ts_utc": "2026-01-01T00:00:00+00:00",
                "tool": "dns",
                "args": "example.com",
                "status": "ok",
                "api_token": "supersecrettoken123",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(exporters, "_audit_log_paths", lambda: [audit_path])

    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    html_text = Path(res["file_path"]).read_text(encoding="utf-8")

    for section in ("Summary", "Events", "Fact Graph", "Methodology"):
        assert section in html_text
    assert res["graph_nodes"] >= 2
    assert res["graph_edges"] >= 1
    assert "<svg" in html_text
    # Секрет из аудит-записи не протекает в отчёт.
    assert "supersecrettoken123" not in html_text


def test_pr12_html_missing_asset_error(isolated_db):
    res = export_asset_report("nonexistent.example", fmt="html", db_path=isolated_db)
    assert res["status"] == "error"
    assert "not found" in res["error"]


# ==============================================================================
# 3. XLSX-экспорт
# ==============================================================================

_EXPECTED_SHEETS = ("TOC", "Summary", "Events", "FactGraph", "RawArtifacts")


def _read_sheet(xlsx_path: Path, sheet_index: int) -> bytes:
    with zipfile.ZipFile(xlsx_path) as zf:
        return zf.read(f"xl/worksheets/sheet{sheet_index}.xml")


def test_pr12_xlsx_export_valid_ooxml(isolated_db):
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "xlsx"
    assert res["sheets"] == list(_EXPECTED_SHEETS)

    path = Path(res["file_path"])
    assert path.exists()
    assert res["size_bytes"] == path.stat().st_size
    assert len(res["sha256"]) == 64

    assert zipfile.is_zipfile(path)
    with zipfile.ZipFile(path) as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        for part in (
            "[Content_Types].xml",
            "_rels/.rels",
            "xl/workbook.xml",
            "xl/_rels/workbook.xml.rels",
            "xl/styles.xml",
        ):
            assert part in names
        # Все 5 листов присутствуют и парсятся как корректный XML.
        for index in range(1, 6):
            root = ET.fromstring(zf.read(f"xl/worksheets/sheet{index}.xml"))
            assert root.tag.endswith("worksheet")
        workbook = ET.fromstring(zf.read("xl/workbook.xml"))
        sheet_names = [el.attrib["name"] for el in workbook.iter() if el.tag.endswith("sheet")]
        assert sheet_names == list(_EXPECTED_SHEETS)


def test_pr12_xlsx_protects_formula_injection(isolated_db):
    _seed_asset(isolated_db, notes="=CMD|' /C calc'!A0")
    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    sheet2 = _read_sheet(Path(res["file_path"]), 2).decode("utf-8")
    # Формула префиксуется апострофом, «чистого» =CMD в ячейке нет.
    assert "'=CMD|' /C calc'!A0" in sheet2
    assert "> =CMD" not in sheet2
    assert "<t>=CMD" not in sheet2
    # XML остаётся валидным.
    ET.fromstring(sheet2)


def test_pr12_xlsx_strips_illegal_control_chars(isolated_db):
    _seed_asset(isolated_db, notes="bad\x00\x07chars\x01here")
    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    path = Path(res["file_path"])
    # Парится без ошибок: недопустимые в XML 1.0 символы вырезаны.
    with zipfile.ZipFile(path) as zf:
        assert zf.testzip() is None
        for index in range(1, 6):
            ET.fromstring(zf.read(f"xl/worksheets/sheet{index}.xml"))
    sheet2 = _read_sheet(path, 2).decode("utf-8")
    assert "badchars" in sheet2


def test_pr12_xlsx_includes_graph_and_methodology(isolated_db, tmp_path, monkeypatch):
    _seed_asset(isolated_db)
    graph_db = tmp_path / "fact_graph.db"
    _seed_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    audit_path = tmp_path / "mcp_audit.jsonl"
    audit_path.write_text(
        json.dumps({"ts_utc": "2026-01-01T00:00:00+00:00", "tool": "bulk_dns", "status": "ok", "args": "example.com"})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(exporters, "_audit_log_paths", lambda: [audit_path])

    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    assert res["graph_nodes"] >= 2
    assert res["graph_edges"] >= 1

    path = Path(res["file_path"])
    with zipfile.ZipFile(path) as zf:
        sheet4 = zf.read("xl/worksheets/sheet4.xml").decode("utf-8")
        sheet5 = zf.read("xl/worksheets/sheet5.xml").decode("utf-8")
    assert "example.com" in sheet4
    assert "resolves_to" in sheet4
    assert "bulk_dns" in sheet5  # методология из аудит-лога


def test_pr12_resolve_reports_dir_and_sanitization(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_REPORTS_DIR", str(tmp_path / "custom"))
    assert exporters.resolve_reports_dir() == tmp_path / "custom"

    assert exporters.sanitize_filename("../../etc/passwd") == "etc_passwd"
    assert exporters.sanitize_filename("ex..ample.com") == "ex_ample.com"
    assert exporters.sanitize_filename("") == "report"

    path = exporters.report_file_path("../../evil/target", "html", reports_dir=tmp_path / "out")
    assert ".." not in path.name
    assert re.match(r"^\d{4}-\d{2}-\d{2}$", path.parent.name)
    assert path.parent.parent == tmp_path / "out"
    assert path.suffix == ".html"


def test_pr12_export_file_report_rejects_unknown_format(isolated_db):
    with pytest.raises(ValueError, match="Unsupported file format"):
        exporters.export_file_report({"asset": {"value": "example.com"}}, "pdf")


# ==============================================================================
# 4. Регрессия: markdown/json без изменений
# ==============================================================================


def test_pr12_regression_markdown_export(isolated_db):
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="markdown", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "markdown"
    assert "## Latest snapshots" in res["report_markdown"]
    assert "## Events" in res["report_markdown"]


def test_pr12_regression_json_export(isolated_db):
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="json", db_path=isolated_db)
    assert res["status"] == "success"
    assert res["format"] == "json"
    assert res["report"]["asset"]["value"] == "example.com"
    assert res["report"]["latest_snapshots"][0]["source_tool"] == "naabu"


def test_pr12_rejects_bad_format_at_storage_level(isolated_db):
    with pytest.raises(ValueError, match="Unsupported format"):
        export_asset_report("example.com", fmt="pdf", db_path=isolated_db)
