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
# 4. PR-12 polish: fixes из живого тестирования v1.2.0
# ==============================================================================


def test_pr12_xlsx_workbook_rels_links_styles(isolated_db):
    """Fix #1: workbook.xml.rels обязан содержать связь на styles.xml (иначе Excel «чинит» файл)."""
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    with zipfile.ZipFile(Path(res["file_path"])) as zf:
        rels_xml = zf.read("xl/_rels/workbook.xml.rels").decode("utf-8")
    assert 'Target="styles.xml"' in rels_xml
    assert "relationships/styles" in rels_xml
    root = ET.fromstring(rels_xml)
    ns = "{http://schemas.openxmlformats.org/package/2006/relationships}"
    rels = root.findall(f"{ns}Relationship")
    ids = [r.attrib["Id"] for r in rels]
    # 5 листов + styles; rId уникальны (styles не пересекается с sheet1..sheet5).
    assert len(ids) == len(set(ids)) == 6


def test_pr12_xlsx_sheets_have_autofit_cols(isolated_db):
    """Fix #2: каждый лист содержит <cols> с customWidth="1" (автоширина колонок)."""
    _seed_asset(isolated_db)
    res = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    with zipfile.ZipFile(Path(res["file_path"])) as zf:
        for index in range(1, 6):
            sheet_xml = zf.read(f"xl/worksheets/sheet{index}.xml").decode("utf-8")
            assert "<cols>" in sheet_xml, f"sheet{index}: no <cols> block"
            assert 'customWidth="1"' in sheet_xml, f"sheet{index}: no customWidth"
            # 1-based индексация колонок и валидный XML.
            root = ET.fromstring(sheet_xml)
            cols = [el for el in root.iter() if el.tag.endswith("col")]
            assert cols
            mins = [int(el.attrib["min"]) for el in cols]
            assert mins == sorted(mins) and mins[0] == 1


def _seed_two_hop_graph(db_path: Path) -> None:
    """domain → ip → port (2 хопа от домена)."""
    fact_graph.upsert_graph(
        entities=[
            {"kind": "domain", "value": "example.com"},
            {"kind": "ip", "value": "93.184.216.1"},
            {"kind": "port", "value": "3389"},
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
            },
            {
                "src_kind": "ip",
                "src_value": "93.184.216.1",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "3389",
                "confidence": "inferred",
                "source_tool": "naabu",
            },
        ],
        db_path=db_path,
    )


def test_pr12_graph_subgraph_two_hops(isolated_db, tmp_path, monkeypatch):
    """Fix #3: depth=2 — 3 узла и 2 ребра (domain → ip → port 3389) попадают в выборку."""
    graph_db = tmp_path / "fact_graph.db"
    _seed_two_hop_graph(graph_db)

    graph = exporters.collect_graph_subgraph("example.com", db_path=graph_db)
    assert graph["error"] is None
    assert len(graph["nodes"]) == 3
    assert len(graph["edges"]) == 2
    values = {n["value"] for n in graph["nodes"]}
    # r3-fix: порт хранится в каноническом формате "<host>:<port>".
    assert {"example.com", "93.184.216.1", "93.184.216.1:3389"} <= values
    rel_types = {e["rel_type"] for e in graph["edges"]}
    assert rel_types == {"resolves_to", "exposes_port"}

    # depth=1 — только первый хоп: узел port в выборку не попадает.
    shallow = exporters.collect_graph_subgraph("example.com", depth=1, db_path=graph_db)
    assert len(shallow["nodes"]) == 2
    assert len(shallow["edges"]) == 1


def test_pr12_two_hop_graph_in_html_and_xlsx(isolated_db, tmp_path, monkeypatch):
    """2-хоповый граф доезжает до HTML и до листа FactGraph в XLSX."""
    _seed_asset(isolated_db)
    graph_db = tmp_path / "fact_graph.db"
    _seed_two_hop_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    res_html = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    assert res_html["graph_nodes"] == 3
    assert res_html["graph_edges"] == 2
    html_text = Path(res_html["file_path"]).read_text(encoding="utf-8")
    assert "3389" in html_text
    assert "exposes_port" in html_text

    res_xlsx = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    assert res_xlsx["graph_nodes"] == 3
    assert res_xlsx["graph_edges"] == 2
    with zipfile.ZipFile(Path(res_xlsx["file_path"])) as zf:
        sheet4 = zf.read("xl/worksheets/sheet4.xml").decode("utf-8")
    assert "3389" in sheet4
    assert "exposes_port" in sheet4
    assert "resolves_to" in sheet4


def test_pr12_html_methodology_time_event_keys(isolated_db, tmp_path, monkeypatch):
    """Fix #4: запись audit.jsonl с ключами time/event отображается без пустых колонок."""
    _seed_asset(isolated_db)
    audit_path = tmp_path / "audit.jsonl"
    audit_path.write_text(
        json.dumps(
            {
                "time": "2026-02-03T04:05:06Z",
                "tool": "httpx",
                "event": "success",
                "args": "example.com",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(exporters, "_audit_log_paths", lambda: [audit_path])

    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    html_text = Path(res["file_path"]).read_text(encoding="utf-8")
    assert "2026-02-03T04:05:06Z" in html_text
    assert "success" in html_text
    # Строка Methodology: ts_utc и status заполнены (нет пары <td></td> подряд в строке).
    methodology_section = html_text.split("Methodology", 1)[1]
    assert "<td></td><td>" not in methodology_section
    assert "<td>2026-02-03T04:05:06Z</td>" in methodology_section
    assert "<td>success</td>" in methodology_section


def test_pr12_html_methodology_prefers_ts_utc_status():
    """Прямой вызов render_html_report: ts_utc/status приоритетнее time/event."""
    html_text = exporters.render_html_report(
        {"asset": {"value": "example.com"}},
        {},
        [{"ts_utc": "TS", "time": "TIME", "tool": "t", "status": "ST", "event": "EV", "args": "a"}],
    )
    assert "<td>TS</td>" in html_text
    assert "<td>ST</td>" in html_text
    assert "TIME" not in html_text
    assert "EV" not in html_text


def test_pr12_svg_graph_layout_not_collinear(isolated_db, tmp_path, monkeypatch):
    """Fix #5: 3 узла в SVG не лежат на одной горизонтали; подписи центрированы под узлом."""
    _seed_asset(isolated_db)
    graph_db = tmp_path / "fact_graph.db"
    _seed_two_hop_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    res_html = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    assert res_html["graph_nodes"] == 3
    html_text = Path(res_html["file_path"]).read_text(encoding="utf-8")

    svg_text = html_text.split("<svg", 1)[1].split("</svg>", 1)[0]
    # Подписи — под узлом по центру (text-anchor="middle").
    assert 'text-anchor="middle"' in svg_text

    # Координаты узлов из transform="translate(x,y)": y не все одинаковые.
    coords = re.findall(r'transform="translate\(([-\d.]+),([-\d.]+)\)"', svg_text)
    assert len(coords) == 3
    ys = {y for _, y in coords}
    assert len(ys) > 1, f"all node y-coordinates identical: {coords}"


def test_pr12_html_methodology_table_css(isolated_db, tmp_path, monkeypatch):
    """Fix #6: таблица Methodology имеет класс methodology-table и CSS nowrap для первых колонок."""
    _seed_asset(isolated_db)
    audit_path = tmp_path / "mcp_audit.jsonl"
    audit_path.write_text(
        json.dumps(
            {
                "ts_utc": "2026-01-01T00:00:00+00:00",
                "tool": "bulk_dns",
                "status": "ok",
                "args": "example.com " + "x" * 80,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(exporters, "_audit_log_paths", lambda: [audit_path])

    res = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    html_text = Path(res["file_path"]).read_text(encoding="utf-8")

    assert 'class="methodology-table"' in html_text
    style_text = html_text.split("<style>", 1)[1].split("</style>", 1)[0]
    assert "white-space: nowrap" in style_text
    assert ".methodology-table th" in style_text
    assert ".methodology-table td:nth-child(4)" in style_text
    assert "word-break: break-word" in style_text


# ==============================================================================
# 5. PR-13: находки движка правил в HTML/XLSX-отчётах
# ==============================================================================


def test_pr13_rule_findings_in_html_and_xlsx(isolated_db, tmp_path, monkeypatch):
    """2-хоповый граф даёт high-находку domain-to-sensitive-port в HTML и XLSX."""
    _seed_asset(isolated_db)
    graph_db = tmp_path / "fact_graph.db"
    _seed_two_hop_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    res_html = export_asset_report("example.com", fmt="html", db_path=isolated_db)
    assert res_html["status"] == "success"
    assert res_html["rule_findings_count"] >= 1
    html_text = Path(res_html["file_path"]).read_text(encoding="utf-8")
    assert "Rule Findings" in html_text
    assert "domain-to-sensitive-port" in html_text
    # Колонки severity/rule_id не рвутся по буквам: таблица с классом findings-table.
    assert 'class="findings-table"' in html_text

    res_xlsx = export_asset_report("example.com", fmt="xlsx", db_path=isolated_db)
    assert res_xlsx["rule_findings_count"] >= 1
    with zipfile.ZipFile(Path(res_xlsx["file_path"])) as zf:
        sheet2 = zf.read("xl/worksheets/sheet2.xml").decode("utf-8")  # Summary
        sheet4 = zf.read("xl/worksheets/sheet4.xml").decode("utf-8")  # FactGraph
    assert "rule_findings_count" in sheet2
    assert "domain-to-sensitive-port" in sheet4


def test_pr13_collect_rule_findings_best_effort(isolated_db, tmp_path, monkeypatch):
    """Best-effort: отсутствующая БД → [], пустой target → []; явный db_path работает."""
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(tmp_path / "no_such_graph.db"))
    assert exporters.collect_rule_findings("example.com") == []
    assert exporters.collect_rule_findings("") == []

    graph_db = tmp_path / "fact_graph.db"
    _seed_two_hop_graph(graph_db)
    findings = exporters.collect_rule_findings("example.com", db_path=graph_db)
    assert findings
    rule_ids = {f["rule_id"] for f in findings}
    assert "domain-to-sensitive-port" in rule_ids
    # Формат находки — поля для рендера без исключений.
    for finding in findings:
        assert {"rule_id", "severity", "title", "matched_entities", "description"} <= set(finding)


def test_pr13_render_html_report_backward_compatible():
    """Обратная совместимость: render_html_report с 3 аргументами работает."""
    html_text = exporters.render_html_report(
        {"asset": {"value": "example.com"}}, {}, [{"ts_utc": "TS", "tool": "t", "status": "ST"}]
    )
    assert "<!DOCTYPE html>" in html_text
    assert "Rule Findings" in html_text
    assert "No rule findings triggered." in html_text


# ==============================================================================
# 6. Регрессия: markdown/json без изменений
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
