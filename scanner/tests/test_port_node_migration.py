#!/usr/bin/env python3
"""Регрессии одноразовой миграции легаси-узлов port ( голые "443" -> "<host>:<port>" ).

Проверяют контракт релизного патча:

1. после миграции голый порт не связывает разные хосты (depth=2 от одного IP
   не достигает чужой подсети через общий узел "443");
2. голые port-узлы не попадают в экспорты (query_graph / collect_graph_subgraph);
3. дубли канонических рёбер мержатся (seen_count суммируется, наблюдения
   run_observations переезжают на выжившее ребро);
4. dry_run не изменяет БД; повторный запуск — no-op (идемпотентность);
5. meta.host/meta.ip — легаси-канал привязки хоста.

Легаси-данные сеются ПРЯМЫМ SQL (как в БД до Batch 20B/r3-fix): сам
``upsert_graph`` с r3-fix уже привязывает голые порты к хосту и не может
воспроизвести легаси-состояние.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from storage import fact_graph  # noqa: E402
from storage.fact_graph import (  # noqa: E402
    _looks_like_host_port,
    init_db,
    migrate_legacy_port_nodes,
    query_graph,
)
from wrappers import exporters  # noqa: E402

TS_OLD = "2025-11-01T00:00:00+00:00"


def _ent(conn: sqlite3.Connection, kind: str, value: str, meta: str = "{}") -> int:
    cur = conn.execute(
        "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, ?)",
        (kind, value, TS_OLD, TS_OLD, meta),
    )
    assert cur.lastrowid is not None
    return int(cur.lastrowid)


def _rel(
    conn: sqlite3.Connection,
    src_id: int,
    rel_type: str,
    dst_id: int,
    seen_count: int = 1,
    meta: str = "{}",
) -> int:
    cur = conn.execute(
        "INSERT INTO relations (src_id, rel_type, dst_id, source_tool, confidence, "
        " first_seen, last_seen, seen_count, meta_json) "
        "VALUES (?, ?, ?, 'naabu', 'confirmed', ?, ?, ?, ?)",
        (src_id, rel_type, dst_id, TS_OLD, TS_OLD, seen_count, meta),
    )
    assert cur.lastrowid is not None
    return int(cur.lastrowid)


def _seed_legacy_db(db_path: Path) -> dict:
    """Легаси-граф до r3-fix: общий голый "443" на два хоста + осиротевший "8443"."""
    init_db(db_path)
    conn = sqlite3.connect(str(db_path))
    try:
        ip_a = _ent(conn, "ip", "203.0.113.10")
        ip_b = _ent(conn, "ip", "203.0.113.11")
        svc = _ent(conn, "service", "nginx")
        cert = _ent(conn, "cert", "sha256:deadbeef")
        port_443 = _ent(conn, "port", "443")
        _ent(conn, "port", "8443")  # осиротевший голый узел
        canon_a = _ent(conn, "port", "203.0.113.10:443")  # уже канонический дубль

        legacy_rel_a = _rel(conn, ip_a, "exposes_port", port_443)
        _rel(conn, ip_b, "exposes_port", port_443)
        _rel(conn, ip_a, "exposes_port", canon_a, seen_count=5, meta='{"tool": "naabu"}')
        _rel(conn, port_443, "runs_service", svc)
        _rel(conn, port_443, "serves_cert", cert)

        conn.execute(
            "INSERT INTO scan_runs (run_id, target, runbook, started_at, meta_json) "
            "VALUES ('run-legacy', '203.0.113.10', '', ?, '{}')",
            (TS_OLD,),
        )
        # Наблюдение на легаси-ребре exposes_port(203.0.113.10 -> "443"):
        # после merge оно должно переехать на выжившее каноническое ребро.
        conn.execute(
            "INSERT INTO run_observations (run_id, relation_id, meta_json) VALUES ('run-legacy', ?, '{}')",
            (legacy_rel_a,),
        )
        conn.commit()
        return {"legacy_rel_a": legacy_rel_a, "canon_a": canon_a}
    finally:
        conn.close()


def _port_values(db_path: Path) -> set[str]:
    conn = sqlite3.connect(str(db_path))
    try:
        return {row[0] for row in conn.execute("SELECT value FROM entities WHERE kind = 'port'")}
    finally:
        conn.close()


def test_migration_rebinds_bare_port_and_cleans_orphans(tmp_path):
    db = tmp_path / "fact_graph.db"
    _seed_legacy_db(db)

    stats = migrate_legacy_port_nodes(db_path=db)

    assert stats["status"] == "success"
    assert stats["legacy_port_nodes"] == 2
    assert stats["nodes_deleted"] == 2  # "443" (осиротел после рёбер) и "8443" (сразу осиротевший)

    # Ни одного голого port-узла не осталось.
    ports = _port_values(db)
    assert ports == {"203.0.113.10:443", "203.0.113.11:443"}
    assert all(_looks_like_host_port(value) for value in ports)

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    try:
        edges = {
            (row["src_value"], row["rel_type"], row["dst_value"]): dict(row)
            for row in conn.execute(
                "SELECT r.*, s.value AS src_value, s.kind AS src_kind, d.value AS dst_value, d.kind AS dst_kind "
                "FROM relations r JOIN entities s ON s.id = r.src_id JOIN entities d ON d.id = r.dst_id"
            )
        }
    finally:
        conn.close()

    # Дедупликация: легаси exposes_port(203.0.113.10 -> "443") смержился в
    # уже существовавшее каноническое ребро — одно ребро, seen_count 5+1.
    merged = edges[("203.0.113.10", "exposes_port", "203.0.113.10:443")]
    assert merged["seen_count"] == 6
    assert stats["relations_merged"] == 1

    # Второй хост получил собственное каноническое ребро.
    assert ("203.0.113.11", "exposes_port", "203.0.113.11:443") in edges
    # runs_service/serves_cert продублированы на канонические порты каждого хоста.
    assert ("203.0.113.10:443", "runs_service", "nginx") in edges
    assert ("203.0.113.11:443", "runs_service", "nginx") in edges
    assert ("203.0.113.10:443", "serves_cert", "sha256:deadbeef") in edges
    assert ("203.0.113.11:443", "serves_cert", "sha256:deadbeef") in edges
    # Ни один port-конец ребра больше не голый (все в формате "<host>:<port>").
    assert all(_looks_like_host_port(row["src_value"]) if row["src_kind"] == "port" else True for row in edges.values())
    assert all(_looks_like_host_port(row["dst_value"]) if row["dst_kind"] == "port" else True for row in edges.values())


def test_migration_observations_survive_merge(tmp_path):
    db = tmp_path / "fact_graph.db"
    _seed_legacy_db(db)

    migrate_legacy_port_nodes(db_path=db)

    conn = sqlite3.connect(str(db))
    try:
        rows = conn.execute(
            "SELECT o.run_id, r.rel_type, s.value, d.value "
            "FROM run_observations o "
            "JOIN relations r ON r.id = o.relation_id "
            "JOIN entities s ON s.id = r.src_id "
            "JOIN entities d ON d.id = r.dst_id"
        ).fetchall()
    finally:
        conn.close()
    # Наблюдение легаси-прогона переехало на выжившее каноническое ребро
    # (легаси-ребро удалено при merge — observation не осиротел).
    assert rows == [("run-legacy", "exposes_port", "203.0.113.10", "203.0.113.10:443")]


def test_bare_port_no_longer_links_hosts_and_leaves_exports(tmp_path):
    db = tmp_path / "fact_graph.db"
    _seed_legacy_db(db)
    migrate_legacy_port_nodes(db_path=db)

    # query_graph с depth=2 от 203.0.113.10 больше НЕ достигает 203.0.113.11
    # через общий голый "443" и не содержит узел "443".
    res = query_graph("ip", "203.0.113.10", depth=2, db_path=db)
    node_values = {node["value"] for node in res["nodes"]}
    assert "443" not in node_values
    assert "203.0.113.11" not in node_values
    for edge in res["edges"]:
        assert edge["dst"]["value"] != "443"
        assert edge["src"]["value"] != "443"

    # Экспорт (collect_graph_subgraph — источник данных HTML/XLSX-отчётов)
    # также не содержит голых port-узлов.
    subgraph = exporters.collect_graph_subgraph("203.0.113.10", db_path=db)
    assert subgraph["error"] is None
    export_values = {node["value"] for node in subgraph["nodes"]}
    assert "443" not in export_values
    assert "8443" not in export_values

    # Запрос по удалённому голыму узлу честно пуст.
    missing = query_graph("port", "443", depth=1, db_path=db)
    assert missing["root"] is None
    assert missing["nodes"] == [] and missing["edges"] == []


def test_migration_uses_meta_host_binding(tmp_path):
    db = tmp_path / "fact_graph.db"
    init_db(db)
    conn = sqlite3.connect(str(db))
    try:
        host = _ent(conn, "domain", "example.org")
        port = _ent(conn, "port", "9999", meta='{"host": "example.org"}')
        _rel(conn, host, "exposes_port", port)
        conn.commit()
    finally:
        conn.close()

    stats = migrate_legacy_port_nodes(db_path=db)
    assert stats["nodes_deleted"] == 1
    assert _port_values(db) == {"example.org:9999"}


def test_migration_unresolved_bare_port_is_kept_and_reported(tmp_path):
    db = tmp_path / "fact_graph.db"
    init_db(db)
    conn = sqlite3.connect(str(db))
    try:
        svc = _ent(conn, "service", "nginx")
        port = _ent(conn, "port", "9999")
        _rel(conn, port, "runs_service", svc)
        conn.commit()
    finally:
        conn.close()

    stats = migrate_legacy_port_nodes(db_path=db)
    # Хост не определить (ни meta, ни exposes_port) — узел сохранён, узел
    # отчёта nodes_unresolved; угадывать хост миграция не вправе.
    assert stats["nodes_unresolved"] == 1
    assert stats["nodes_deleted"] == 0
    assert _port_values(db) == {"9999"}


def test_migration_dry_run_does_not_modify_db(tmp_path):
    db = tmp_path / "fact_graph.db"
    _seed_legacy_db(db)

    stats = migrate_legacy_port_nodes(db_path=db, dry_run=True)
    assert stats["dry_run"] is True
    assert stats["nodes_deleted"] == 2  # план тот же, но транзакция откачена

    # БД не изменена: голые узлы на месте, дедупликация не применялась.
    assert _port_values(db) == {"443", "8443", "203.0.113.10:443"}
    conn = sqlite3.connect(str(db))
    try:
        total = conn.execute("SELECT SUM(seen_count) FROM relations").fetchone()[0]
    finally:
        conn.close()
    assert total == 5 + 1 + 1 + 1 + 1  # каноническое ребро не absorb-ило легаси


def test_migration_is_idempotent(tmp_path):
    db = tmp_path / "fact_graph.db"
    _seed_legacy_db(db)

    first = migrate_legacy_port_nodes(db_path=db)
    second = migrate_legacy_port_nodes(db_path=db)

    assert first["status"] == "success"
    assert second["legacy_port_nodes"] == 0
    assert second["nodes_deleted"] == 0
    assert second["relations_rebound"] == 0
    assert second["relations_merged"] == 0
    assert _port_values(db) == {"203.0.113.10:443", "203.0.113.11:443"}


@pytest.mark.parametrize("entry", ["migrate_legacy_port_nodes", "MIGRATION_REL_TYPES"])
def test_migration_public_api_present(entry):
    assert hasattr(fact_graph, entry)
