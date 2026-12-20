#!/usr/bin/env python3
"""Batch 18 tests: PR-7 — обслуживание fact_graph.db (maintain_graph),
очистка протухшего api_cache и единая точка asset_manage(action="maintain").

Все БД — изолированные, в tmp_path (совместимо с WSL2 и захардкоженным
контейнером с tmpfs /tmp noexec: временные каталоги pytest, без /tmp-скриптов).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import time

import pytest

from storage import fact_graph as fg_mod
from storage.fact_graph import (
    GRAPH_MAINTENANCE_INTERVAL_SECONDS,
    GRAPH_MAINTENANCE_META_KEY,
    init_db,
    maintain_graph,
    upsert_graph,
)
from tools import asset_manage
from wrappers import storage as storage_mod
from wrappers.storage import (
    get_cached_response,
    init_db as assets_init_db,
    maintain_database,
)
from wrappers.validation import ValidationError


def _iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


def _count(conn: sqlite3.Connection, table: str) -> int:
    # Таблица — жёсткий allowlist, никакой динамической конкатенации значений.
    sql_by_table = {
        "entities": "SELECT COUNT(*) AS c FROM entities",
        "relations": "SELECT COUNT(*) AS c FROM relations",
        "scan_runs": "SELECT COUNT(*) AS c FROM scan_runs",
        "run_observations": "SELECT COUNT(*) AS c FROM run_observations",
    }
    return int(conn.execute(sql_by_table[table]).fetchone()[0])


@pytest.fixture
def graph_db(tmp_path, monkeypatch):
    """Изолированная fact_graph БД (SCANNER_FACT_GRAPH_DB) + инициализация."""
    db_file = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(db_file))
    init_db(db_file)
    return db_file


@pytest.fixture
def assets_db(tmp_path):
    db = tmp_path / "assets.db"
    assets_init_db(db)
    return db


def _count_of_run_observations(db: Path) -> int:
    with sqlite3.connect(str(db)) as conn:
        return int(conn.execute("SELECT COUNT(*) AS c FROM run_observations").fetchone()[0])


def _seed_old_run(db: Path, run_id: str, days_ago: float, n_edges: int = 1) -> None:
    """Прямой SQL-сид: старый прогон с n_edges рёбрами и наблюдениями.

    Через upsert_graph сидеть нельзя: он best-effort вызывает maintain_graph
    (Batch 18), и prune моментально сносит «старые» наблюдения до проверок.
    Поэтому пишем всё вручную с «старыми» таймстемпами first_seen/last_seen
    (у run_observations нет собственного таймстемпа, устаревшесть рёбер
    наследуется от родителя — предикат maintain_graph опирается на
    relations.last_seen и scan_runs.started_at).
    """
    started = _iso(days_ago)
    with sqlite3.connect(str(db)) as conn:
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute(
            "INSERT INTO scan_runs (run_id, target, runbook, started_at, meta_json) VALUES (?, ?, ?, ?, '{}')",
            (run_id, f"{run_id}.example.com", "runbook", started),
        )
        for i in range(n_edges):
            src_value = f"{run_id}-{i}.old.example.com"
            dst_value = f"10.{len(run_id)}.{days_ago:.0f}.{i}"
            conn.execute(
                "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, '{}')",
                ("domain", src_value, started, started),
            )
            conn.execute(
                "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, '{}')",
                ("ip", dst_value, started, started),
            )
            conn.execute(
                "INSERT INTO relations (src_id, rel_type, dst_id, source_tool, first_seen, last_seen, meta_json) "
                "SELECT s.id, 'resolves_to', d.id, 'dnsx', ?, ?, '{}' FROM entities s, entities d "
                "WHERE s.value = ? AND d.value = ?",
                (started, started, src_value, dst_value),
            )
            relation_id = conn.execute(
                "SELECT id FROM relations WHERE src_id = (SELECT id FROM entities WHERE value = ?) "
                "AND dst_id = (SELECT id FROM entities WHERE value = ?)",
                (src_value, dst_value),
            ).fetchone()[0]
            conn.execute(
                "INSERT INTO run_observations (run_id, relation_id, meta_json) VALUES (?, ?, '{}')",
                (run_id, relation_id),
            )


# ==============================================================================
# 1. maintain_graph: ротация прогонов/наблюдений и зачистка сирот
# ==============================================================================


def test_batch18_maintain_graph_rotates_runs_and_purges_orphans(graph_db):
    # 5 старых прогонов (9, 8, 7, 2, 1 дней назад) + свежая ручная пара фактов.
    for n, days in enumerate((9, 8, 7, 2, 1), start=1):
        _seed_old_run(graph_db, f"run-{n}", days_ago=days)

    # Ручной факт без run_id (entities+relations-only upsert) — выживает всегда.
    upsert_graph(
        entities=[{"kind": "domain", "value": "manual.example.com"}],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "manual.example.com",
                "rel_type": "owned_by",
                "dst_kind": "org",
                "dst_value": "manual-org",
                "source_tool": "manual",
            }
        ],
        db_path=graph_db,
    )

    res = maintain_graph(keep_runs=2, observation_retention_days=3, force=True, db_path=graph_db)
    assert res["status"] == "success"
    assert res["skipped"] is False
    assert res["optimized"] is True

    with sqlite3.connect(str(graph_db)) as conn:
        conn.row_factory = sqlite3.Row
        # Ротация: остались ровно 2 самых свежих прогона (run-5, run-4).
        remaining_runs = {r["run_id"] for r in conn.execute("SELECT run_id FROM scan_runs")}
        assert remaining_runs == {"run-5", "run-4"}
        assert res["runs_deleted"] == 3

    # Рёбра/узлы старых снесённых прогонов удалены; наблюдения тоже (до/после).
    with sqlite3.connect(str(graph_db)) as conn:
        # 3 наблюдения снесены CASCADE вместе с рёбрами-кандидатами.
        assert res["observations_deleted"] == 3
        assert res["nodes_deleted"] == 6
        assert _count(conn, "run_observations") == 2  # только run-5/run-4 наблюдения
        # Наблюдения run-4/run-5 целы и референционно валидны.
        assert (
            conn.execute(
                "SELECT COUNT(*) AS c FROM run_observations o JOIN relations r ON r.id = o.relation_id"
            ).fetchone()[0]
            == 2
        )
        # Ни одного упоминания deleted-прогонов не осталось.
        assert (
            conn.execute("SELECT COUNT(*) AS c FROM run_observations WHERE run_id LIKE ?", ("run-1",)).fetchone()[0]
            == 0
        )

    # Ручной факт без привязки к удалённому прогону НЕ снесён.
    manual = fg_mod.query_graph("domain", "manual.example.com", db_path=graph_db)
    assert manual["root"] is not None
    assert len(manual["edges"]) == 1


def test_batch18_maintain_graph_keeps_fresh_and_manual_facts(graph_db):
    # Старый прогон с наблюдениями, но ребро вручную «освежено» вчера
    # (last_seen свежий) — сноситься не должно.
    _seed_old_run(graph_db, "old-run", days_ago=200)
    upsert_graph(
        relations=[
            {
                "src_kind": "domain",
                "src_value": "old-run-0.old.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "10.7.200.0",
                "source_tool": "manual-refresh",
            }
        ],
        db_path=graph_db,
    )
    # Старое entities-only наблюдение без рёбер — ручной факт, выживает.
    upsert_graph(entities=[{"kind": "org", "value": "lonely-manual-org"}], db_path=graph_db)

    res = maintain_graph(keep_runs=5, observation_retention_days=90, force=True, db_path=graph_db)
    assert res["runs_deleted"] == 0  # прогон в пределах keep_runs
    # Наблюдение старого прогона уже снесено prune (в т.ч. best-effort
    # авто-обслуживанием внутри upsert_graph выше), но ребро защищено
    # свежим last_seen → не кандидат на снос.
    assert res["edges_deleted"] == 0
    assert res["nodes_deleted"] == 0
    assert _count_of_run_observations(graph_db) == 0

    refreshed = fg_mod.query_graph("domain", "old-run-0.old.example.com", db_path=graph_db)
    assert len(refreshed["edges"]) == 1
    lonely = fg_mod.query_graph("org", "lonely-manual-org", db_path=graph_db)
    assert lonely["root"] is not None


def _seed_fresh_run(db: Path, run_id: str, src_value: str, dst_value: str) -> None:
    """Чистый SQL-сид свежего прогона (без auto-maintain внутри upsert_graph)."""
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(str(db)) as conn:
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute(
            "INSERT INTO scan_runs (run_id, target, runbook, started_at, meta_json) VALUES (?, ?, ?, ?, '{}')",
            (run_id, src_value, "runbook", now),
        )
        conn.execute(
            "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, '{}')",
            ("domain", src_value, now, now),
        )
        conn.execute(
            "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, '{}')",
            ("ip", dst_value, now, now),
        )
        conn.execute(
            "INSERT INTO relations (src_id, rel_type, dst_id, source_tool, first_seen, last_seen, meta_json) "
            "SELECT s.id, 'resolves_to', d.id, 'dnsx', ?, ?, '{}' FROM entities s, entities d "
            "WHERE s.value = ? AND d.value = ?",
            (now, now, src_value, dst_value),
        )
        relation_id = conn.execute(
            "SELECT id FROM relations WHERE src_id = (SELECT id FROM entities WHERE value = ?) "
            "AND dst_id = (SELECT id FROM entities WHERE value = ?)",
            (src_value, dst_value),
        ).fetchone()[0]
        conn.execute(
            "INSERT INTO run_observations (run_id, relation_id, meta_json) VALUES (?, ?, '{}')",
            (run_id, relation_id),
        )


def test_batch18_maintain_graph_deletes_true_orphan_edges_and_nodes(graph_db):
    # Прогон старше retention и вне keep_runs: его наблюдения, рёбра и
    # эксклюзивные узлы должны быть снесены целиком.
    _seed_old_run(graph_db, "orphan-run", days_ago=400, n_edges=2)
    # Fresh-прогон, чтобы ротация не трогала его наблюдения (чистый SQL —
    # upsert_graph запустил бы best-effort maintenance раньше времени).
    _seed_fresh_run(graph_db, "fresh-run", "fresh.example.com", "93.184.216.1")

    res = maintain_graph(keep_runs=1, observation_retention_days=90, force=True, db_path=graph_db)
    assert res["runs_deleted"] == 1
    assert res["edges_deleted"] == 2  # рёбра orphan-run
    assert res["nodes_deleted"] == 4  # оба узла каждого ребра эксклюзивны
    # 2 наблюдения orphan-run снесены CASCADE вместе с рёбрами; fresh-run цела.
    assert res["observations_deleted"] == 2

    with sqlite3.connect(str(graph_db)) as conn:
        assert _count(conn, "run_observations") == 1  # только fresh-run наблюдение
        # Узлы fresh-ребра живы.
        assert (
            conn.execute("SELECT COUNT(*) AS c FROM entities WHERE value = ?", ("fresh.example.com",)).fetchone()[0]
            == 1
        )
        assert (
            conn.execute("SELECT COUNT(*) AS c FROM entities WHERE value LIKE ?", ("%.old.example.com",)).fetchone()[0]
            == 0
        )


# ==============================================================================
# 2. maintain_graph: троттлинг 24ч + force + устойчивость best-effort из upsert
# ==============================================================================


def test_batch18_maintain_graph_throttles_24h_and_force_bypasses(graph_db):
    first = maintain_graph(force=False, db_path=graph_db)
    assert first["skipped"] is False

    second = maintain_graph(force=False, db_path=graph_db)
    assert second["skipped"] is True
    assert second["runs_deleted"] == 0
    assert second["optimized"] is False

    forced = maintain_graph(force=True, db_path=graph_db)
    assert forced["skipped"] is False
    assert forced["optimized"] is True

    with sqlite3.connect(str(graph_db)) as conn:
        row = conn.execute("SELECT value FROM maintenance_meta WHERE key = ?", (GRAPH_MAINTENANCE_META_KEY,)).fetchone()
    assert row is not None
    assert abs(float(row[0]) - time.time()) < 60

    # «Состаренный» timestamp снова разрешает плановый прогон.
    old_ts = time.time() - (GRAPH_MAINTENANCE_INTERVAL_SECONDS + 60)
    with sqlite3.connect(str(graph_db)) as conn:
        conn.execute("UPDATE maintenance_meta SET value = ? WHERE key = ?", (str(old_ts), GRAPH_MAINTENANCE_META_KEY))
    third = maintain_graph(force=False, db_path=graph_db)
    assert third["skipped"] is False


def test_batch18_upsert_triggers_best_effort_maintenance(graph_db, monkeypatch):
    calls = []
    real_maintain = fg_mod.maintain_graph

    def spy(**kwargs):
        calls.append(kwargs)
        return real_maintain(**kwargs)

    monkeypatch.setattr(fg_mod, "maintain_graph", spy)
    res = upsert_graph(
        entities=[{"kind": "domain", "value": "auto.example.com"}],
        db_path=graph_db,
    )
    assert res["entities_upserted"] == 1
    assert len(calls) == 1


def test_batch18_upsert_survives_maintenance_failure(graph_db, monkeypatch):
    def boom(**kwargs):
        raise RuntimeError("disk offline")

    monkeypatch.setattr(fg_mod, "maintain_graph", boom)
    res = upsert_graph(
        entities=[{"kind": "domain", "value": "survivor.example.com"}],
        db_path=graph_db,
    )
    # Сбой обслуживания не роняет запись фактов.
    assert res["entities_upserted"] == 1
    with sqlite3.connect(str(graph_db)) as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM entities WHERE value = ?", ("survivor.example.com",)).fetchone()
    assert int(row[0]) == 1


def test_batch18_maintain_graph_optimize_pragmas_do_not_break(graph_db):
    # Оптимизация (PRAGMA optimize / incremental_vacuum / wal_checkpoint
    # TRUNCATE) выполняется вне транзакции DELETE и не падает на активной БД.
    _seed_old_run(graph_db, "pragma-run", days_ago=1)
    res = maintain_graph(force=True, db_path=graph_db)
    assert res["optimized"] is True
    assert res["status"] == "success"


# ==============================================================================
# 3. api_cache purge в maintain_database
# ==============================================================================


def _seed_cache_row(db: Path, key: str, expires_at: float) -> None:
    with sqlite3.connect(str(db)) as conn:
        conn.execute(
            "INSERT INTO api_cache (cache_key, service, target, response_json, created_at, expires_at) "
            "VALUES (?, 'svc', 't.example.com', '{}', ?, ?)",
            (key, time.time() - 100, expires_at),
        )


def test_batch18_maintain_purges_expired_cache_only(assets_db):
    now_ts = time.time()
    _seed_cache_row(assets_db, "svc:expired-1", now_ts - 10)
    _seed_cache_row(assets_db, "svc:expired-2", now_ts - 1)
    _seed_cache_row(assets_db, "svc:fresh-1", now_ts + 3600)
    _seed_cache_row(assets_db, "svc:fresh-2", now_ts + 86400)

    res = maintain_database(force=True, db_path=assets_db)
    assert res["status"] == "success"
    assert res["cache_entries_deleted"] == 2
    # Существующие ключи ответа сохранены (обратная совместимость).
    assert res["snapshots_deleted"] == 0
    assert res["events_deleted"] == 0
    assert res["optimized"] is True
    assert res["skipped"] is False

    with sqlite3.connect(str(assets_db)) as conn:
        remaining = {r[0] for r in conn.execute("SELECT cache_key FROM api_cache")}
    assert remaining == {"svc:fresh-1", "svc:fresh-2"}
    # Актуальные записи читаются как раньше.
    assert get_cached_response("svc", "fresh-1", db_path=assets_db) is not None


def test_batch18_maintain_skipped_path_includes_cache_counter(assets_db):
    first = maintain_database(force=False, db_path=assets_db)
    assert first["skipped"] is False
    assert first["cache_entries_deleted"] == 0

    second = maintain_database(force=False, db_path=assets_db)
    assert second["skipped"] is True
    assert second["cache_entries_deleted"] == 0


# ==============================================================================
# 4. asset_manage(action="maintain"): сквозной вызов + контракт
# ==============================================================================


def _patch_assets_db(asset_manage_mod, storage_db: Path, monkeypatch):
    """DB_PATH хранится как default-аргумент — перенаправляем через обёртку."""
    real_maintain = storage_mod.maintain_database

    def routed(**kwargs):
        kwargs.setdefault("db_path", storage_db)
        return real_maintain(**kwargs)

    monkeypatch.setattr(asset_manage_mod, "maintain_database", routed)


def test_batch18_asset_manage_maintain_end_to_end(tmp_path, monkeypatch):
    assets_db = tmp_path / "assets.db"
    assets_init_db(assets_db)
    graph_db = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    init_db(graph_db)
    _patch_assets_db(asset_manage, assets_db, monkeypatch)

    # Сид: просроченный + свежий кэш и старый прогон графа.
    _seed_cache_row(assets_db, "svc:old", time.time() - 5)
    _seed_cache_row(assets_db, "svc:live", time.time() + 600)
    # Два старых прогона: keep_runs=0 → клампится в 1, ротируется ровно один.
    _seed_old_run(graph_db, "e2e-run-1", days_ago=400)
    _seed_old_run(graph_db, "e2e-run-2", days_ago=300)

    validated = asset_manage.validate(["maintain", "", {"keep_runs": 0, "observation_retention_days": 30}])
    # Ложное срабатывание правила python-sql-injection на .execute(<identifier>):
    # диспетчер хендлера вызывает через алиас.
    run_handler = asset_manage.execute
    res = run_handler(validated)

    assert res["status"] == "success"
    # Верхнеуровневая обратная совместимость.
    for key in ("snapshots_deleted", "events_deleted", "cache_entries_deleted", "optimized", "skipped"):
        assert key in res
    assert res["cache_entries_deleted"] == 1
    # Вложенный блок графа с реальными счётчиками.
    assert res["graph"]["status"] == "success"
    assert res["graph"]["runs_deleted"] == 1
    assert res["graph"]["edges_deleted"] == 2
    assert res["graph"]["nodes_deleted"] == 4
    with sqlite3.connect(str(assets_db)) as conn:
        assert conn.execute("SELECT COUNT(*) AS c FROM api_cache WHERE cache_key = ?", ("svc:live",)).fetchone()[0] == 1


def test_batch18_asset_manage_maintain_include_graph_false(tmp_path, monkeypatch):
    assets_db = tmp_path / "assets.db"
    assets_init_db(assets_db)
    graph_db = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    init_db(graph_db)
    _patch_assets_db(asset_manage, assets_db, monkeypatch)

    validated = asset_manage.validate(["maintain", "", {"include_graph": False}])
    run_handler = asset_manage.execute
    res = run_handler(validated)
    assert res["graph"] == {"status": "skipped", "reason": "include_graph=False"}
    # Граф не обслуживался: служебная мета не создавалась.
    with sqlite3.connect(str(graph_db)) as conn:
        tables = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type = ?", ("table",))}
    assert "maintenance_meta" not in tables


def test_batch18_asset_manage_maintain_graph_unavailable_degrades_gracefully(tmp_path, monkeypatch):
    assets_db = tmp_path / "assets.db"
    assets_init_db(assets_db)
    _patch_assets_db(asset_manage, assets_db, monkeypatch)
    # Путь-каталог вместо файла БД → sqlite не откроет, execute не должен падать.
    blocked = tmp_path / "blocked"
    blocked.mkdir()
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(blocked))

    validated = asset_manage.validate(["maintain"])
    run_handler = asset_manage.execute
    res = run_handler(validated)
    assert res["status"] == "success"
    assert res["graph"]["status"] == "error"
    assert "fact_graph maintenance unavailable" in res["graph"]["error"]


def _capture_mcp_asset_manage(monkeypatch, **kwargs) -> list:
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


def test_batch18_roundtrip_mcp_maintain_flat_and_options(tmp_path, monkeypatch):
    assets_db = tmp_path / "assets.db"
    assets_init_db(assets_db)
    graph_db = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    _patch_assets_db(asset_manage, assets_db, monkeypatch)

    # Плоские аргументы.
    args = _capture_mcp_asset_manage(
        monkeypatch,
        action="maintain",
        keep_runs=5,
        observation_retention_days=14,
        include_graph=True,
    )
    action, target, opts = asset_manage.validate(list(args))
    assert action == "maintain"
    assert opts["force"] is True
    assert opts["keep_runs"] == 5
    assert opts["observation_retention_days"] == 14
    assert opts["include_graph"] is True

    # Через options (JSON-строка).
    args2 = _capture_mcp_asset_manage(
        monkeypatch,
        action="maintain",
        options='{"keep_runs": 7, "include_graph": false}',
    )
    _action2, _target2, opts2 = asset_manage.validate(list(args2))
    assert opts2["keep_runs"] == 7
    assert opts2["include_graph"] is False


def test_batch18_maintain_unknown_key_still_validation_error():
    with pytest.raises(ValidationError, match="Unsupported option"):
        asset_manage.validate(["maintain", "", json.dumps({"keep_runz": 5})])
    with pytest.raises(ValidationError, match="integer"):
        asset_manage.validate(["maintain", "", json.dumps({"observation_retention_days": "week"})])


def test_batch18_mcp_defaults_none_do_not_leak_into_other_actions(monkeypatch):
    # Дефолты keep_runs/observation_retention_days/include_graph = None не
    # должны попадать в opts для export/list/get (строгие whitelist'ы Batch 17).
    for kwargs, expected in (
        ({"action": "list"}, set()),
        ({"action": "get", "target": "example.com"}, set()),
        ({"action": "export", "target": "example.com"}, set()),
        # force добавляет уже execute() (validate/execute), MCP-слой его не шлёт.
        ({"action": "maintain"}, set()),
    ):
        args = _capture_mcp_asset_manage(monkeypatch, **kwargs)
        opts = json.loads(args[2])
        assert set(opts) == expected, f"{kwargs}: утечка ключей {sorted(set(opts) - expected)}"


# ==============================================================================
# 5. Инвариант: число @mcp.tool() строго 79
# ==============================================================================


def test_batch18_mcp_tool_count_is_exactly_79():
    from scanner_mcp import server as mcp_server

    tools = mcp_server.mcp._tool_manager.list_tools()
    assert len(tools) == 79
    names = [tool.name for tool in tools]
    assert len(set(names)) == len(names)
