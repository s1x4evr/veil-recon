#!/usr/bin/env python3
"""Batch 9: лёгкий SQLite-граф фактов и связей для delta-диффов.

Слоями повторяет паттерн ``wrappers/storage.py`` (EASM assets.db), но живёт в
отдельной БД ``fact_graph.db`` (путь: ``SCANNER_FACT_GRAPH_DB``, по умолчанию
``/opt/data/scanner/fact_graph.db``) и хранит:

* ``entities`` — нормализованные узлы (``kind`` + ``value``, strip+lowercase);
* ``relations`` — рёбра с типом из строгого allowlist, ``confidence`` и
  ``seen_count`` (инкремент при повторном upsert);
* ``scan_runs`` — прогоны (runbook-сессии) с привязкой к цели;
* ``run_observations`` — какие рёбра видели в каждом прогоне (для точного
  delta-diff ``added`` / ``removed`` / ``changed`` между двумя прогонами).

Гарантии:
* только stdlib ``sqlite3``; все значения — через плейсхолдеры ``?``;
* ``meta_json`` перед сериализацией проходит ``wrappers.redaction.redact_obj``;
* жёсткие allowlist-словари ``ALLOWED_KINDS`` / ``ALLOWED_REL_TYPES`` /
  ``ALLOWED_CONFIDENCE``;
* лимиты батчей: не более ``MAX_BATCH_ENTITIES`` / ``MAX_BATCH_RELATIONS``.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from typing import Any

from wrappers.redaction import redact_obj
from wrappers.validation import ValidationError

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = "/opt/data/scanner/fact_graph.db"

ALLOWED_KINDS = frozenset(
    {
        "domain",
        "subdomain",
        "ip",
        "asn",
        "port",
        "service",
        "cert",
        "org",
        "url",
    }
)

ALLOWED_REL_TYPES = frozenset(
    {
        "resolves_to",
        "belongs_to_asn",
        "exposes_port",
        "runs_service",
        "serves_cert",
        "redirects_to",
        "hosts_url",
        "owned_by",
        "subdomain_of",
    }
)

ALLOWED_CONFIDENCE = frozenset({"confirmed", "inferred"})

# Жёсткие лимиты батча на один вызов graph_upsert.
MAX_BATCH_ENTITIES = 500
MAX_BATCH_RELATIONS = 500

MAX_VALUE_LEN = 512
MAX_TEXT_LEN = 256
MAX_SOURCE_TOOL_LEN = 128

MAX_QUERY_DEPTH = 2
DEFAULT_QUERY_LIMIT = 50
MAX_QUERY_LIMIT = 200

# Batch 18 / PR-7: обслуживание fact_graph.db (ротация прогонов, очистка
# протухших наблюдений/сирот и компактивизация) с 24-часовым best-effort троттлингом.
GRAPH_MAINTENANCE_META_KEY = "last_graph_maintenance_ts"
GRAPH_MAINTENANCE_INTERVAL_SECONDS = 24 * 3600
DEFAULT_KEEP_RUNS = 100
DEFAULT_OBSERVATION_RETENTION_DAYS = 90


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _db_path(db_path: str | Path | None = None) -> Path:
    """Путь к БД: явный аргумент > env SCANNER_FACT_GRAPH_DB > /opt/data/scanner."""
    if db_path is not None:
        return Path(db_path)
    return Path(os.environ.get("SCANNER_FACT_GRAPH_DB", DEFAULT_DB_PATH))


def _connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = _db_path(db_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError:
        # Каталог может уже существовать или быть недоступен для создания —
        # sqlite3.connect сам сообщит об ошибке открытия БД.
        pass
    conn = sqlite3.connect(str(path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: str | Path | None = None) -> None:
    """Создаёт таблицы и индексы, если их ещё нет."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                meta_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(kind, value)
            );

            CREATE INDEX IF NOT EXISTS idx_entities_kind_value
                ON entities(kind, value);

            CREATE TABLE IF NOT EXISTS relations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_id INTEGER NOT NULL,
                rel_type TEXT NOT NULL,
                dst_id INTEGER NOT NULL,
                source_tool TEXT NOT NULL DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'inferred',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                seen_count INTEGER NOT NULL DEFAULT 1,
                meta_json TEXT NOT NULL DEFAULT '{}',
                UNIQUE(src_id, rel_type, dst_id),
                FOREIGN KEY (src_id) REFERENCES entities(id) ON DELETE CASCADE,
                FOREIGN KEY (dst_id) REFERENCES entities(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_relations_src
                ON relations(src_id);

            CREATE INDEX IF NOT EXISTS idx_relations_dst
                ON relations(dst_id);

            CREATE INDEX IF NOT EXISTS idx_relations_rel_type
                ON relations(rel_type);

            CREATE TABLE IF NOT EXISTS scan_runs (
                run_id TEXT PRIMARY KEY,
                target TEXT NOT NULL DEFAULT '',
                runbook TEXT NOT NULL DEFAULT '',
                started_at TEXT NOT NULL,
                meta_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE INDEX IF NOT EXISTS idx_scan_runs_target_started
                ON scan_runs(target, started_at);

            CREATE TABLE IF NOT EXISTS run_observations (
                run_id TEXT NOT NULL,
                relation_id INTEGER NOT NULL,
                meta_json TEXT NOT NULL DEFAULT '{}',
                PRIMARY KEY (run_id, relation_id),
                FOREIGN KEY (run_id) REFERENCES scan_runs(run_id) ON DELETE CASCADE,
                FOREIGN KEY (relation_id) REFERENCES relations(id) ON DELETE CASCADE
            );
            """
        )


# ============================================================
# Normalization & validation helpers
# ============================================================


def _normalize_value(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"Field '{field}' must be a string")
    normalized = value.strip().lower()
    if not normalized:
        raise ValidationError(f"Field '{field}' must not be empty")
    if len(normalized) > MAX_VALUE_LEN:
        raise ValidationError(f"Field '{field}' exceeds {MAX_VALUE_LEN} characters")
    return normalized


def _check_kind(kind: Any, field: str = "kind") -> str:
    if not isinstance(kind, str) or kind.strip().lower() not in ALLOWED_KINDS:
        raise ValidationError(f"Invalid {field}: must be one of {sorted(ALLOWED_KINDS)}")
    return kind.strip().lower()


def _check_rel_type(rel_type: Any) -> str:
    if not isinstance(rel_type, str) or rel_type.strip().lower() not in ALLOWED_REL_TYPES:
        raise ValidationError(f"Invalid rel_type: must be one of {sorted(ALLOWED_REL_TYPES)}")
    return rel_type.strip().lower()


def _check_confidence(confidence: Any) -> str:
    if not isinstance(confidence, str) or confidence.strip().lower() not in ALLOWED_CONFIDENCE:
        raise ValidationError(f"Invalid confidence: must be one of {sorted(ALLOWED_CONFIDENCE)}")
    return confidence.strip().lower()


def _check_optional_text(value: Any, field: str, max_len: int) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"Field '{field}' must be a string")
    text = value.strip()
    if len(text) > max_len:
        raise ValidationError(f"Field '{field}' exceeds {max_len} characters")
    return text


def _check_meta(meta: Any) -> dict:
    if meta is None:
        return {}
    if not isinstance(meta, dict):
        raise ValidationError("Field 'meta' must be an object")
    return meta


def _dump_meta(meta: dict) -> str:
    """Сериализует meta в JSON после маскирования секретов (wrappers/redaction)."""
    return json.dumps(redact_obj(meta), ensure_ascii=False, sort_keys=True)


def _parse_iso(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"Field '{field}' must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"Field '{field}' is not a valid ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


# ============================================================
# Serialization helpers
# ============================================================


def _load_meta(raw: Any) -> dict:
    """Безопасный разбор meta_json: повреждённый или не-объект → {}."""
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _entity_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "kind": row["kind"],
        "value": row["value"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "meta": _load_meta(row["meta_json"]),
    }


def _relation_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["relation_id"],
        "src": {"kind": row["src_kind"], "value": row["src_value"]},
        "rel_type": row["rel_type"],
        "dst": {"kind": row["dst_kind"], "value": row["dst_value"]},
        "source_tool": row["source_tool"],
        "confidence": row["confidence"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "seen_count": row["seen_count"],
        "meta": _load_meta(row["meta_json"]),
    }


def _relation_diff_dict(row: sqlite3.Row) -> dict:
    data = _relation_dict(row)
    data["relation_id"] = data.pop("id")
    return data


# ============================================================
# graph_upsert core
# ============================================================


def _validate_entity_item(item: Any) -> tuple[str, str, dict]:
    if not isinstance(item, dict):
        raise ValidationError("Each entity must be an object {kind, value, meta?}")
    kind = _check_kind(item.get("kind"))
    value = _normalize_value(item.get("value"), "value")
    meta = _check_meta(item.get("meta"))
    return kind, value, meta


def _looks_like_host_port(value: str) -> bool:
    """Значение уже привязано к хосту: ``<host>:<port>`` (IPv6 в ``[...]`` тоже ок)."""
    if ":" not in value:
        return False
    host, _, tail = value.rpartition(":")
    return bool(host) and bool(tail) and tail.isdigit()


def _bind_port_value(kind: str, value: str, host: str) -> str:
    """r3-fix: нормализация узла ``port`` к каноническому формату ``<host>:<port>``.

    Авто-ингест (naabu/httpx) исторически пишет ``"<host>:<port>"``, а ручной
    graph_upsert принимал голый ``"443"`` — общий узел порта притягивал чужие
    IP на depth=2. Голый порт теперь привязывается к хосту:

    * в ребре ``exposes_port`` — к ``src_value`` (src — хост, dst — порт);
    * у явной entity kind=port с ``meta.host``/``meta.ip`` — к meta-хосту.

    Значения в формате ``<host>:<port>`` остаются без изменений.
    """
    if kind != "port" or _looks_like_host_port(value):
        return value
    if not host or not host.strip():
        return value
    return f"{host.strip().lower()}:{value}"


def _validate_relation_item(item: Any) -> dict:
    if not isinstance(item, dict):
        raise ValidationError("Each relation must be an object with src/dst/rel_type")
    src_kind = _check_kind(item.get("src_kind"), "src_kind")
    src_value = _normalize_value(item.get("src_value"), "src_value")
    rel_type = _check_rel_type(item.get("rel_type"))
    dst_kind = _check_kind(item.get("dst_kind"), "dst_kind")
    dst_value = _normalize_value(item.get("dst_value"), "dst_value")
    meta = _check_meta(item.get("meta"))
    # r3-fix: голый порт ("443") в exposes_port → привязка к хосту-src.
    if rel_type == "exposes_port" and dst_kind == "port":
        dst_value = _bind_port_value(dst_kind, dst_value, src_value)
    return {
        "src_kind": src_kind,
        "src_value": src_value,
        "rel_type": rel_type,
        "dst_kind": dst_kind,
        "dst_value": dst_value,
        "source_tool": _check_optional_text(item.get("source_tool"), "source_tool", MAX_SOURCE_TOOL_LEN),
        "confidence": _check_confidence(item.get("confidence", "inferred")),
        "meta": meta,
    }


def _insert_id(cur: sqlite3.Cursor) -> int:
    lastrowid = cur.lastrowid
    if lastrowid is None:
        raise sqlite3.DatabaseError("INSERT did not return lastrowid")
    return lastrowid  # SQLite INTEGER всегда int; int() не требуется


def _upsert_entity(
    conn: sqlite3.Connection,
    kind: str,
    value: str,
    meta: dict,
    now: str,
) -> int:
    row = conn.execute(
        "SELECT id, meta_json, first_seen FROM entities WHERE kind = ? AND value = ?",
        (kind, value),
    ).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES (?, ?, ?, ?, ?)",
            (kind, value, now, now, _dump_meta(meta)),
        )
        return _insert_id(cur)
    merged = _load_meta(row["meta_json"])
    merged.update(meta)
    conn.execute(
        "UPDATE entities SET last_seen = ?, meta_json = ? WHERE id = ?",
        (now, _dump_meta(merged), row["id"]),
    )
    return row["id"]  # SQLite INTEGER всегда int


def _upsert_relation(
    conn: sqlite3.Connection,
    rel: dict,
    now: str,
) -> tuple[int, str]:  # (relation_id, meta_json после upsert — для снапшота наблюдения)
    src_id = _upsert_entity(conn, rel["src_kind"], rel["src_value"], {}, now)
    dst_id = _upsert_entity(conn, rel["dst_kind"], rel["dst_value"], {}, now)
    row = conn.execute(
        "SELECT id, meta_json FROM relations WHERE src_id = ? AND rel_type = ? AND dst_id = ?",
        (src_id, rel["rel_type"], dst_id),
    ).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO relations "
            "(src_id, rel_type, dst_id, source_tool, confidence, "
            " first_seen, last_seen, seen_count, meta_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (
                src_id,
                rel["rel_type"],
                dst_id,
                rel["source_tool"],
                rel["confidence"],
                now,
                now,
                _dump_meta(rel["meta"]),
            ),
        )
        return _insert_id(cur), _dump_meta(rel["meta"])
    merged = _load_meta(row["meta_json"])
    merged.update(rel["meta"])
    meta_json = _dump_meta(merged)
    conn.execute(
        "UPDATE relations SET last_seen = ?, seen_count = seen_count + 1, "
        "source_tool = ?, confidence = ?, meta_json = ? WHERE id = ?",
        (now, rel["source_tool"], rel["confidence"], meta_json, row["id"]),
    )
    return row["id"], meta_json  # id: SQLite INTEGER всегда int


def upsert_graph(
    entities: list | None = None,
    relations: list | None = None,
    run_id: str | None = None,
    target: str | None = None,
    runbook: str | None = None,
    db_path: str | Path | None = None,
) -> dict:
    """Идемпотентный батч-upsert узлов и рёбер (+ опциональная регистрация прогона).

    Возвращает ``{"entities_upserted", "relations_upserted", "run_id"}``.
    """
    entities = entities or []
    relations = relations or []

    if not isinstance(entities, list) or not isinstance(relations, list):
        raise ValidationError("'entities' and 'relations' must be lists")
    if len(entities) > MAX_BATCH_ENTITIES:
        raise ValidationError(f"Too many entities: maximum is {MAX_BATCH_ENTITIES} per call")
    if len(relations) > MAX_BATCH_RELATIONS:
        raise ValidationError(f"Too many relations: maximum is {MAX_BATCH_RELATIONS} per call")
    if not entities and not relations:
        raise ValidationError("Nothing to upsert: 'entities' and 'relations' are both empty")

    entity_items = [_validate_entity_item(item) for item in entities]
    relation_items = [_validate_relation_item(item) for item in relations]

    run_id_clean = _check_optional_text(run_id, "run_id", MAX_TEXT_LEN)
    target_clean = _check_optional_text(target, "target", MAX_TEXT_LEN)
    runbook_clean = _check_optional_text(runbook, "runbook", MAX_TEXT_LEN)
    if run_id_clean and not (target_clean or runbook_clean):
        raise ValidationError("'run_id' requires 'target' or 'runbook' to be provided")

    now = _now_iso()
    conn = _connect(db_path)
    try:
        init_db(db_path if db_path is not None else _db_path())
        # Дедупликация явных сущностей: последнее вхождение перекрывает meta.
        deduped: dict[tuple[str, str], dict] = {}
        for kind, value, meta in entity_items:
            # r3-fix: явный порт-узел с meta.host/meta.ip привязывается к хосту —
            # тот же канонический формат "<host>:<port>", что и у авто-ингеста.
            if kind == "port" and not _looks_like_host_port(value):
                host = meta.get("host") or meta.get("ip")
                if isinstance(host, str) and host.strip():
                    value = _bind_port_value(kind, value, host)
            deduped[(kind, value)] = meta

        for (kind, value), meta in deduped.items():
            _upsert_entity(conn, kind, value, meta, now)
        entities_upserted = len(deduped)

        observation_rows: list[tuple[int, str]] = []
        for rel in relation_items:
            observation_rows.append(_upsert_relation(conn, rel, now))
        relations_upserted = len(relation_items)

        if run_id_clean:
            conn.execute(
                "INSERT INTO scan_runs (run_id, target, runbook, started_at, meta_json) "
                "VALUES (?, ?, ?, ?, '{}') "
                "ON CONFLICT(run_id) DO UPDATE SET "
                "target = CASE WHEN excluded.target <> '' THEN excluded.target ELSE scan_runs.target END, "
                "runbook = CASE WHEN excluded.runbook <> '' THEN excluded.runbook ELSE scan_runs.runbook END",
                (run_id_clean, target_clean, runbook_clean, now),
            )
            # Снапшот meta на момент наблюдения: повторное наблюдение в том же
            # прогоне перезаписывает снапшот (актуальное состояние рёбра для diff).
            conn.executemany(
                "INSERT INTO run_observations (run_id, relation_id, meta_json) VALUES (?, ?, ?) "
                "ON CONFLICT(run_id, relation_id) DO UPDATE SET meta_json = excluded.meta_json",
                [(run_id_clean, relation_id, meta_json) for relation_id, meta_json in observation_rows],
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # Batch 18 / PR-7: best-effort троттлированное (24ч) обслуживание после
    # успешного коммита. Любой сбой ротации/оптимизации не должен ронять
    # запись фактов — только warning в лог.
    try:
        maintain_graph(db_path=db_path)
    except Exception as exc:  # noqa: BLE001 — обслуживание строго best-effort
        logger.warning("maintain_graph (auto, from upsert_graph) failed: %s", exc)

    return {
        "entities_upserted": entities_upserted,
        "relations_upserted": relations_upserted,
        "run_id": run_id_clean or None,
    }


# ============================================================
# Batch 18 / PR-7: maintenance of fact_graph.db
# ============================================================


def _ensure_graph_maintenance_meta(db_path: str | Path) -> None:
    """Служебная мета-таблица троттлинга (аналог maintenance_meta в wrappers/storage.py)."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS maintenance_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )


def _last_graph_maintenance_ts(db_path: str | Path) -> float | None:
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT value FROM maintenance_meta WHERE key = ?",
                (GRAPH_MAINTENANCE_META_KEY,),
            ).fetchone()
        if row is None:
            return None
        return float(row["value"])
    except (sqlite3.Error, TypeError, ValueError):
        return None


def _set_graph_maintenance_ts(db_path: str | Path, ts: float) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            "INSERT INTO maintenance_meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (GRAPH_MAINTENANCE_META_KEY, str(ts)),
        )


def maintain_graph(
    keep_runs: int = DEFAULT_KEEP_RUNS,
    observation_retention_days: int = DEFAULT_OBSERVATION_RETENTION_DAYS,
    force: bool = False,
    db_path: str | Path | None = None,
) -> dict:
    """Обслуживание fact_graph.db: ротация scan_runs, протухшие наблюдения, сироты, оптимизация.

    Семантика очистки сирот (защита ручных фактов ``graph_upsert``):

    * у ``run_observations`` нет собственного таймстемпа — «устаревшесть»
      наблюдения наследуется от родительского прогона (``scan_runs.started_at``);
    * ребро становится кандидатом на удаление, только если у него БЫЛИ
      наблюдения, в выжившем наборе наблюдений (kept-прогоны c ``started_at``
      не старше retention) их нет, И ``relations.last_seen`` тоже старше
      retention — свежие и вручную обновлённые рёбра не сносятся;
    * рёбра вообще без наблюдений (чистый ручной ``graph_upsert`` без ``run_id``)
      никогда не являются кандидатами;
    * узел (entity) удаляется, только если на него ссылаются ИСКЛЮЧИТЕЛЬНО
      рёбра-кандидаты и его ``last_seen`` старше retention: сущности
      entities-only upsert и свежие узлы surviving.

    Троттлинг 24ч через служебную таблицу ``maintenance_meta`` (обходится
    ``force=True``). Оптимизация (``PRAGMA optimize`` +
    ``incremental_vacuum`` при auto_vacuum=INCREMENTAL либо
    ``wal_checkpoint(TRUNCATE)``) выполняется отдельным соединением ПОСЛЕ
    коммита DELETE-транзакции.
    """
    path = _db_path(db_path)
    now_dt = datetime.now(timezone.utc)
    now_ts = now_dt.timestamp()

    init_db(path)
    _ensure_graph_maintenance_meta(path)

    if not force:
        last_ts = _last_graph_maintenance_ts(path)
        if last_ts is not None and (now_ts - last_ts) < GRAPH_MAINTENANCE_INTERVAL_SECONDS:
            return {
                "status": "success",
                "skipped": True,
                "reason": (
                    f"Last graph maintenance ran {round(now_ts - last_ts)}s ago "
                    f"(< {GRAPH_MAINTENANCE_INTERVAL_SECONDS}s)"
                ),
                "runs_deleted": 0,
                "observations_deleted": 0,
                "edges_deleted": 0,
                "nodes_deleted": 0,
                "optimized": False,
            }

    keep_runs = max(1, int(keep_runs))
    observation_retention_days = max(1, int(observation_retention_days))
    # cutoff в ISO-8601 UTC — том же формате, в котором хранятся started_at/last_seen.
    cutoff_iso = (now_dt - timedelta(days=observation_retention_days)).isoformat()

    runs_deleted = 0
    observations_deleted = 0
    edges_deleted = 0
    nodes_deleted = 0

    conn = _connect(path)
    try:
        # Кандидат ребра на удаление: БЫЛИ наблюдения + r.last_seen старше
        # cutoff + нет «выживающих» наблюдений (наблюдения в kept-прогонах с
        # started_at не старше cutoff). Предикат захардкожен статическим
        # текстом в каждом запросе — никакой интерполяции строк, все значения
        # передаются только через плейсхолдеры ?.
        obs_before = int(conn.execute("SELECT COUNT(*) AS c FROM run_observations").fetchone()["c"])
        # Полный счётчик удалённых рёбер: удаление узлов (шаг 1) сносит их
        # рёбра по FK CASCADE мимо rowcount шага 2 — считаем дельтой.
        rel_before = int(conn.execute("SELECT COUNT(*) AS c FROM relations").fetchone()["c"])

        # 1. Узлы, которые осиротеют после зачистки рёбер, — удаляем ПЕРВЫМИ
        #    (их предикат ссылается на relations до удаления рёбер): узел
        #    старше cutoff и КАЖДОЕ его ребро — кандидат на удаление.
        #    Удаление узла сносит его рёбра по FK CASCADE, но они все и так
        #    кандидаты (иначе предикат NOT EXISTS ниже не выполнился бы).
        nodes_deleted = conn.execute(
            """
            DELETE FROM entities
            WHERE id IN (
                SELECT DISTINCT e.id FROM entities e
                WHERE e.last_seen < ?
                  AND EXISTS (
                      SELECT 1 FROM relations rc
                      WHERE (rc.src_id = e.id OR rc.dst_id = e.id)
                        AND EXISTS (
                            SELECT 1 FROM run_observations oc WHERE oc.relation_id = rc.id
                        )
                        AND rc.last_seen < ?
                        AND NOT EXISTS (
                            SELECT 1 FROM run_observations oc2
                            JOIN scan_runs src ON src.run_id = oc2.run_id
                            WHERE oc2.relation_id = rc.id
                              AND src.started_at >= ?
                              AND src.run_id IN (
                                  SELECT run_id FROM scan_runs
                                  ORDER BY started_at DESC, run_id DESC LIMIT ?
                              )
                        )
                  )
                  AND NOT EXISTS (
                      SELECT 1 FROM relations rn
                      WHERE (rn.src_id = e.id OR rn.dst_id = e.id)
                        AND NOT (
                            EXISTS (
                                SELECT 1 FROM run_observations on1 WHERE on1.relation_id = rn.id
                            )
                            AND rn.last_seen < ?
                            AND NOT EXISTS (
                                SELECT 1 FROM run_observations on2
                                JOIN scan_runs srn ON srn.run_id = on2.run_id
                                WHERE on2.relation_id = rn.id
                                  AND srn.started_at >= ?
                                  AND srn.run_id IN (
                                      SELECT run_id FROM scan_runs
                                      ORDER BY started_at DESC, run_id DESC LIMIT ?
                                  )
                            )
                        )
                  )
            )
            """,
            (
                cutoff_iso,  # e.last_seen
                cutoff_iso,  # rc.last_seen
                cutoff_iso,  # src.started_at
                keep_runs,
                cutoff_iso,  # rn.last_seen
                cutoff_iso,  # srn.started_at
                keep_runs,
            ),
        ).rowcount

        # 2. Рёбра-кандидаты (их наблюдения сносятся CASCADE).
        conn.execute(
            """
            DELETE FROM relations
            WHERE id IN (
                SELECT r.id FROM relations r
                WHERE EXISTS (
                    SELECT 1 FROM run_observations o WHERE o.relation_id = r.id
                )
                AND r.last_seen < ?
                AND NOT EXISTS (
                    SELECT 1 FROM run_observations o2
                    JOIN scan_runs sr ON sr.run_id = o2.run_id
                    WHERE o2.relation_id = r.id
                      AND sr.started_at >= ?
                      AND sr.run_id IN (
                          SELECT run_id FROM scan_runs
                          ORDER BY started_at DESC, run_id DESC LIMIT ?
                      )
                )
            )
            """,
            (cutoff_iso, cutoff_iso, keep_runs),
        )
        rel_after = int(conn.execute("SELECT COUNT(*) AS c FROM relations").fetchone()["c"])
        edges_deleted = max(0, rel_before - rel_after)

        # 3. Ротация прогонов сверх keep_runs (run_observations сносят CASCADE).
        runs_deleted = conn.execute(
            """
            DELETE FROM scan_runs
            WHERE run_id NOT IN (
                SELECT run_id FROM scan_runs
                ORDER BY started_at DESC, run_id DESC LIMIT ?
            )
            """,
            (keep_runs,),
        ).rowcount

        # 4. Протухшие наблюдения: устаревшесть наследуется от родительского
        #    прогона (даже если сам прогон остался в рамках keep_runs).
        conn.execute(
            """
            DELETE FROM run_observations
            WHERE run_id IN (SELECT run_id FROM scan_runs WHERE started_at < ?)
            """,
            (cutoff_iso,),
        )

        obs_after = int(conn.execute("SELECT COUNT(*) AS c FROM run_observations").fetchone()["c"])
        observations_deleted = max(0, obs_before - obs_after)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # 6. Оптимизация SQLite — отдельное соединение ПОСЛЕ коммита транзакции
    #    DELETE (PRAGMA optimize/incremental_vacuum/wal_checkpoint внутри
    #    открытой транзакции записи запрещены/бесполезны).
    optimized = False
    try:
        with _connect(path) as opt_conn:
            opt_conn.execute("PRAGMA optimize;")
            av_row = opt_conn.execute("PRAGMA auto_vacuum;").fetchone()
            av_mode = int(av_row[0]) if av_row is not None else 0
            if av_mode == 2:
                opt_conn.execute("PRAGMA incremental_vacuum;")
            else:
                opt_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            optimized = True
    except sqlite3.Error as exc:
        logger.warning("fact_graph.db optimization step failed (best-effort): %s", exc)

    _set_graph_maintenance_ts(path, now_ts)

    return {
        "status": "success",
        "skipped": False,
        "keep_runs": keep_runs,
        "observation_retention_days": observation_retention_days,
        "runs_deleted": runs_deleted,
        "observations_deleted": observations_deleted,
        "edges_deleted": edges_deleted,
        "nodes_deleted": nodes_deleted,
        "optimized": optimized,
    }


# ============================================================
# Одноразовая миграция легаси-узлов port -> канонический "<host>:<port>"
# ============================================================

# Типы рёбер, которые привязываются к портам и мигрируются (см. Batch 20B/r3-fix:
# exposes_port host->port, runs_service port->service, serves_cert port->cert).
MIGRATION_REL_TYPES = frozenset({"exposes_port", "runs_service", "serves_cert"})


def _ensure_canonical_port_entity(
    conn: sqlite3.Connection,
    canonical_value: str,
    legacy_row: sqlite3.Row,
) -> int:
    """Гарантирует существование канонического port-узла ``"<host>:<port>"``.

    Безопасный merge с уже существующим узлом: meta легаси-узла сливается
    (существующие ключи приоритетнее), ``last_seen`` — максимум.
    """
    row = conn.execute(
        "SELECT id, meta_json, last_seen FROM entities WHERE kind = 'port' AND value = ?",
        (canonical_value,),
    ).fetchone()
    legacy_meta = _load_meta(legacy_row["meta_json"])
    if row is None:
        cur = conn.execute(
            "INSERT INTO entities (kind, value, first_seen, last_seen, meta_json) VALUES ('port', ?, ?, ?, ?)",
            (canonical_value, legacy_row["first_seen"], legacy_row["last_seen"], _dump_meta(legacy_meta)),
        )
        return _insert_id(cur)
    merged = dict(legacy_meta)
    merged.update(_load_meta(row["meta_json"]))
    conn.execute(
        "UPDATE entities SET last_seen = ?, meta_json = ? WHERE id = ?",
        (max(row["last_seen"], legacy_row["last_seen"]), _dump_meta(merged), row["id"]),
    )
    return int(row["id"])


def _merge_relation_into_existing(
    conn: sqlite3.Connection,
    existing: sqlite3.Row,
    rel: sqlite3.Row,
    stats: dict,
    delete_source_id: int | None,
) -> None:
    """Сливает легаси-ребро в уже существующее идентичное ребро.

    Merge: ``seen_count`` суммируется, meta сливается (существующие ключи
    приоритетнее), ``first_seen``/``last_seen`` — минимум/максимум; наблюдения
    ``run_observations`` переезжают на выжившее ребро, дубли (тот же run уже
    наблюдал каноническое ребро) отбрасываются. ``delete_source_id`` — id
    легаси-ребра, которое удаляется после переноса наблюдений (None — если
    исходная строка уже не существует, например её занял первый рёбайнд).
    """
    merged_meta = _load_meta(rel["meta_json"])
    merged_meta.update(_load_meta(existing["meta_json"]))
    conn.execute(
        "UPDATE relations SET seen_count = seen_count + ?, "
        "first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?), meta_json = ? WHERE id = ?",
        (rel["seen_count"], rel["first_seen"], rel["last_seen"], _dump_meta(merged_meta), existing["id"]),
    )
    # Дедупликация наблюдений: run, уже имевший наблюдение канонического ребра,
    # не получает второй записи (PK (run_id, relation_id)).
    if delete_source_id is not None:
        conn.execute(
            "DELETE FROM run_observations WHERE relation_id = ? AND run_id IN "
            "(SELECT run_id FROM run_observations WHERE relation_id = ?)",
            (int(existing["id"]), int(delete_source_id)),
        )
        conn.execute(
            "UPDATE run_observations SET relation_id = ? WHERE relation_id = ?",
            (int(existing["id"]), int(delete_source_id)),
        )
        conn.execute("DELETE FROM relations WHERE id = ?", (int(delete_source_id),))
    stats["relations_merged"] += 1


def _rebind_relation(
    conn: sqlite3.Connection,
    rel: sqlite3.Row,
    new_src_id: int,
    new_dst_id: int,
    stats: dict,
) -> None:
    """Перепривязывает легаси-ребро к каноническим концам (in-place).

    Идентичного ребра нет — ``UPDATE`` концов (id ребра сохраняется, поэтому
    ``run_observations`` продолжают на него ссылаться); идентичное ребро уже
    есть — merge через ``_merge_relation_into_existing`` с удалением легаси-строки.
    """
    existing = conn.execute(
        "SELECT id, meta_json FROM relations WHERE src_id = ? AND rel_type = ? AND dst_id = ?",
        (new_src_id, rel["rel_type"], new_dst_id),
    ).fetchone()
    if existing is None:
        conn.execute(
            "UPDATE relations SET src_id = ?, dst_id = ? WHERE id = ?",
            (new_src_id, new_dst_id, rel["id"]),
        )
        stats["relations_rebound"] += 1
        return
    _merge_relation_into_existing(conn, existing, rel, stats, delete_source_id=int(rel["id"]))


def _clone_relation_for_host(
    conn: sqlite3.Connection,
    rel: sqlite3.Row,
    new_src_id: int,
    new_dst_id: int,
    stats: dict,
) -> None:
    """Дублирует легаси-ребро для ДОПОЛНИТЕЛЬНОГО хоста того же порта.

    Исходная строка ребра уже занята первым рёбаиндом (или смержена и удалена),
    поэтому копия вставляется новой строкой со свежим ``seen_count=1`` (это
    отдельное наблюдение на этом хосте); при совпадении с существующим ребром —
    merge без удаления исходной строки.
    """
    existing = conn.execute(
        "SELECT id, meta_json FROM relations WHERE src_id = ? AND rel_type = ? AND dst_id = ?",
        (new_src_id, rel["rel_type"], new_dst_id),
    ).fetchone()
    if existing is None:
        conn.execute(
            "INSERT INTO relations (src_id, rel_type, dst_id, source_tool, confidence, "
            " first_seen, last_seen, seen_count, meta_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)",
            (
                new_src_id,
                rel["rel_type"],
                new_dst_id,
                rel["source_tool"],
                rel["confidence"],
                rel["first_seen"],
                rel["last_seen"],
                rel["meta_json"],
            ),
        )
        stats["relations_rebound"] += 1
        return
    _merge_relation_into_existing(conn, existing, rel, stats, delete_source_id=None)


def migrate_legacy_port_nodes(
    db_path: str | Path | None = None,
    dry_run: bool = False,
) -> dict:
    """Одноразовая миграция легаси-узлов ``kind='port'`` без формата ``"<host>:<port>"``.

    До Batch 20B/r3-fix авто-ингест (naabu/httpx) писал голые номера портов
    (``"443"``), из-за чего один узел порта связывал разные хосты на depth=2.
    Миграция:

    * находит узлы ``port`` с числовым голым значением (не ``"<host>:<port>"``);
    * определяет хост(ы) порта из ``meta.host``/``meta.ip`` узла и из ``src``
      рёбер ``exposes_port`` этого порта;
    * перепривязывает рёбра ``exposes_port`` / ``runs_service`` / ``serves_cert``
      к каноническому ``"<host>:<port>"`` (merge ``seen_count``/meta при дублях,
      наблюдения ``run_observations`` переезжают за ребром);
    * удаляет осиротевшие голые port-узлы (без оставшихся рёбер).

    Голый порт без единого известного хоста (ни meta, ни ``exposes_port``) не
    трогается и попадает в ``nodes_unresolved`` — угадывать хост миграция не
    может. Нечисловые ноканонические значения (не ``isdigit()``) тоже пропускаются
    (``nodes_skipped_nonnumeric``). Итерация повторного запуска — no-op.

    ``dry_run=True`` выполняет весь расчёт в транзакции и откатывает её (БД не
    изменяется). Возвращает счётчики миграции.
    """
    path = _db_path(db_path)
    init_db(path)
    stats: dict = {
        "status": "success",
        "dry_run": bool(dry_run),
        "legacy_port_nodes": 0,
        "canonical_targets": 0,
        "relations_rebound": 0,
        "relations_merged": 0,
        "nodes_deleted": 0,
        "nodes_unresolved": 0,
        "nodes_skipped_nonnumeric": 0,
    }

    conn = _connect(path)
    try:
        legacy_rows = [
            row
            for row in conn.execute("SELECT * FROM entities WHERE kind = 'port'").fetchall()
            if not _looks_like_host_port(row["value"])
        ]
        numeric_rows = [row for row in legacy_rows if row["value"].isdigit()]
        stats["legacy_port_nodes"] = len(numeric_rows)
        stats["nodes_skipped_nonnumeric"] = len(legacy_rows) - len(numeric_rows)

        # Хост(ы) каждого голого порта: meta.host/meta.ip + src рёбер exposes_port.
        hosts_by_port: dict[str, set[str]] = {}
        for row in numeric_rows:
            hosts = hosts_by_port.setdefault(row["value"], set())
            meta = _load_meta(row["meta_json"])
            for key in ("host", "ip"):
                val = meta.get(key)
                if isinstance(val, str) and val.strip():
                    hosts.add(val.strip().lower())
        # Статический параметризованный запрос на каждый порт (без динамики в SQL):
        # хосты порта — src рёбер exposes_port с этим голым значением.
        for row in numeric_rows:
            host_rows = conn.execute(
                "SELECT e.value AS host_value "
                "FROM relations r "
                "JOIN entities p ON p.id = r.dst_id "
                "JOIN entities e ON e.id = r.src_id "
                "WHERE r.rel_type = 'exposes_port' AND p.kind = 'port' AND p.value = ?",
                (row["value"],),
            ).fetchall()
            for host_row in host_rows:
                hosts_by_port.setdefault(row["value"], set()).add(host_row["host_value"])

        for legacy in numeric_rows:
            port = legacy["value"]
            legacy_id = int(legacy["id"])
            hosts = sorted(hosts_by_port.get(port, set()))
            unresolved = False
            legacy_edges = conn.execute(
                "SELECT r.*, s.kind AS src_kind, s.value AS src_value, "
                "d.kind AS dst_kind, d.value AS dst_value "
                "FROM relations r "
                "JOIN entities s ON s.id = r.src_id "
                "JOIN entities d ON d.id = r.dst_id "
                "WHERE r.src_id = ? OR r.dst_id = ? ORDER BY r.id",
                (legacy_id, legacy_id),
            ).fetchall()
            for rel in legacy_edges:
                if rel["rel_type"] not in MIGRATION_REL_TYPES:
                    continue  # посторонние рёбра не мигрируем — узел не осиротеет
                if rel["rel_type"] == "exposes_port":
                    # Каноническое направление: host(src) -> port(dst).
                    if int(rel["dst_id"]) != legacy_id:
                        unresolved = True
                        continue
                    canonical = _bind_port_value("port", port, str(rel["src_value"]))
                    if canonical == port:
                        unresolved = True
                        continue
                    dst_id = _ensure_canonical_port_entity(conn, canonical, legacy)
                    stats["canonical_targets"] += 1
                    _rebind_relation(conn, rel, int(rel["src_id"]), dst_id, stats)
                    continue
                # runs_service / serves_cert: канонический источник — порт.
                # Хостов может быть несколько (общий голый "443" на двух
                # хостах): первое ребро рёбаимится in-place, остальные хосты
                # получают дубли — иначе повторный UPDATE перезаписал бы
                # уже привязанное ребро вместо дедуплицируемого дубля.
                if int(rel["src_id"]) != legacy_id or not hosts:
                    unresolved = True
                    continue
                rebound = False
                for host in hosts:
                    canonical = _bind_port_value("port", port, host)
                    if canonical == port:
                        unresolved = True
                        continue
                    src_id = _ensure_canonical_port_entity(conn, canonical, legacy)
                    stats["canonical_targets"] += 1
                    if not rebound:
                        _rebind_relation(conn, rel, src_id, int(rel["dst_id"]), stats)
                        rebound = True
                    else:
                        _clone_relation_for_host(conn, rel, src_id, int(rel["dst_id"]), stats)

            remaining = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM relations WHERE src_id = ? OR dst_id = ?",
                    (legacy_id, legacy_id),
                ).fetchone()["c"]
            )
            if remaining == 0:
                conn.execute("DELETE FROM entities WHERE id = ?", (legacy_id,))
                stats["nodes_deleted"] += 1
            elif unresolved:
                stats["nodes_unresolved"] += 1

        if dry_run:
            conn.rollback()
        else:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return stats


# ============================================================
# graph_query core
# ============================================================


def query_graph(
    kind: str,
    value: str,
    depth: int = 1,
    rel_types: list | None = None,
    since: str | None = None,
    limit: int = DEFAULT_QUERY_LIMIT,
    db_path: str | Path | None = None,
) -> dict:
    """Обход графа от корня ``(kind, value)`` на глубину 1-2.

    Batch 9.2: ``value`` нормализуется тем же ``_normalize_value`` (strip + lower),
    что и при ``graph_upsert`` — запрос по ``AS202051`` находит узел ``as202051``.
    """
    root_kind = _check_kind(kind)
    root_value = _normalize_value(value, "value")

    if not isinstance(depth, int) or isinstance(depth, bool) or depth < 1 or depth > MAX_QUERY_DEPTH:
        raise ValidationError(f"Field 'depth' must be an integer in 1..{MAX_QUERY_DEPTH}")

    if rel_types is not None:
        if not isinstance(rel_types, list) or not rel_types:
            raise ValidationError("Field 'rel_types' must be a non-empty list")
        rel_types_clean = [_check_rel_type(item) for item in rel_types]
    else:
        rel_types_clean = None

    since_clean = _parse_iso(since, "since") if since is not None else None

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > MAX_QUERY_LIMIT:
        raise ValidationError(f"Field 'limit' must be an integer in 1..{MAX_QUERY_LIMIT}")

    conn = _connect(db_path)
    try:
        init_db(db_path if db_path is not None else _db_path())
        root_row = conn.execute(
            "SELECT * FROM entities WHERE kind = ? AND value = ?",
            (root_kind, root_value),
        ).fetchone()
        if root_row is None:
            return {
                "root": None,
                "nodes": [],
                "edges": [],
                "truncated": False,
                "depth": depth,
            }

        frontier = [int(root_row["id"])]
        seen_nodes: set[int] = {frontier[0]}
        collected: list[sqlite3.Row] = []
        seen_edges: set[int] = set()
        rel_type_filter = set(rel_types_clean) if rel_types_clean else None

        for _hop in range(depth):
            if not frontier:
                break
            next_frontier: list[int] = []
            for node_id in frontier:
                if since_clean is not None:
                    edge_rows = conn.execute(
                        "SELECT r.id AS relation_id, r.rel_type, r.source_tool, r.confidence, "
                        "r.first_seen, r.last_seen, r.seen_count, r.meta_json, "
                        "r.src_id, r.dst_id, "
                        "s.kind AS src_kind, s.value AS src_value, "
                        "d.kind AS dst_kind, d.value AS dst_value "
                        "FROM relations r "
                        "JOIN entities s ON s.id = r.src_id "
                        "JOIN entities d ON d.id = r.dst_id "
                        "WHERE (r.src_id = ? OR r.dst_id = ?) AND r.last_seen >= ? ORDER BY r.id",
                        (node_id, node_id, since_clean),
                    )
                else:
                    edge_rows = conn.execute(
                        "SELECT r.id AS relation_id, r.rel_type, r.source_tool, r.confidence, "
                        "r.first_seen, r.last_seen, r.seen_count, r.meta_json, "
                        "r.src_id, r.dst_id, "
                        "s.kind AS src_kind, s.value AS src_value, "
                        "d.kind AS dst_kind, d.value AS dst_value "
                        "FROM relations r "
                        "JOIN entities s ON s.id = r.src_id "
                        "JOIN entities d ON d.id = r.dst_id "
                        "WHERE r.src_id = ? OR r.dst_id = ? ORDER BY r.id",
                        (node_id, node_id),
                    )
                for row in edge_rows:
                    if rel_type_filter is not None and row["rel_type"] not in rel_type_filter:
                        continue
                    edge_id = int(row["relation_id"])
                    if edge_id in seen_edges:
                        continue
                    seen_edges.add(edge_id)
                    collected.append(row)
                    for neighbor_id in (int(row["src_id"]), int(row["dst_id"])):
                        if neighbor_id not in seen_nodes:
                            seen_nodes.add(neighbor_id)
                            next_frontier.append(neighbor_id)
            frontier = next_frontier

        collected.sort(key=lambda row: int(row["relation_id"]))
        truncated = len(collected) > limit
        edges = [_relation_dict(row) for row in collected[:limit]]

        nodes: list[dict] = []
        for node_id in sorted(seen_nodes):
            node_row = conn.execute(
                "SELECT * FROM entities WHERE id = ?",
                (node_id,),
            ).fetchone()
            if node_row is not None:
                nodes.append(_entity_dict(node_row))
        nodes.sort(key=lambda item: (item["kind"], item["value"]))
    finally:
        conn.close()

    return {
        "root": _entity_dict(root_row),
        "nodes": nodes,
        "edges": edges,
        "truncated": truncated,
        "depth": depth,
    }


# ============================================================
# graph_diff core
# ============================================================


def _resolve_run_pair(
    conn: sqlite3.Connection,
    target: str,
    base_run_id: str | None,
    head_run_id: str | None,
) -> tuple[dict, dict]:
    if base_run_id or head_run_id:
        if not base_run_id or not head_run_id:
            raise ValidationError("Both 'base_run_id' and 'head_run_id' must be provided together")
        runs = {}
        for run_id in (str(base_run_id), str(head_run_id)):
            row = conn.execute("SELECT * FROM scan_runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None:
                raise ValidationError(f"Unknown run_id: {run_id}")
            runs[run_id] = dict(row)
        return runs[str(base_run_id)], runs[str(head_run_id)]

    rows = conn.execute(
        "SELECT * FROM scan_runs WHERE target = ? ORDER BY started_at DESC, run_id DESC LIMIT 2",
        (target,),
    ).fetchall()
    if len(rows) < 2:
        raise ValidationError(
            f"Target '{target}' has fewer than two scan_runs; provide base_run_id/head_run_id explicitly"
        )
    return dict(rows[1]), dict(rows[0])


def _run_observation_relations(
    conn: sqlite3.Connection,
    run_id: str,
) -> dict[int, sqlite3.Row]:  # relation_id — INTEGER PK, sqlite3 уже отдаёт int
    rows = conn.execute(
        "SELECT r.id AS relation_id, r.rel_type, r.source_tool, r.confidence, "
        "r.first_seen, r.last_seen, r.seen_count, r.meta_json, "
        "o.meta_json AS obs_meta_json, "
        "r.src_id, r.dst_id, "
        "s.kind AS src_kind, s.value AS src_value, "
        "d.kind AS dst_kind, d.value AS dst_value "
        "FROM relations r "
        "JOIN entities s ON s.id = r.src_id "
        "JOIN entities d ON d.id = r.dst_id "
        "JOIN run_observations o ON o.relation_id = r.id "
        "WHERE o.run_id = ? ORDER BY r.id",
        (run_id,),
    ).fetchall()
    return {row["relation_id"]: row for row in rows}


def _sort_key(item: dict) -> tuple:
    return (
        item["src"]["value"],
        item["rel_type"],
        item["dst"]["value"],
        item["relation_id"],
    )


def diff_runs(
    target: str | None = None,
    base_run_id: str | None = None,
    head_run_id: str | None = None,
    since: str | None = None,
    db_path: str | Path | None = None,
) -> dict:
    """Детерминированный diff между двумя прогонами (или всё после ``since``)."""
    since_clean = _parse_iso(since, "since") if since is not None else None
    if since_clean is not None and (base_run_id or head_run_id or target):
        raise ValidationError("'since' is mutually exclusive with target/run ids")
    target_clean = ""
    if since_clean is None:
        target_clean = _check_optional_text(target, "target", MAX_TEXT_LEN)
        if not target_clean:
            raise ValidationError("'target' is required unless 'since' is provided")
        base_run_id = str(base_run_id).strip() if base_run_id else None
        head_run_id = str(head_run_id).strip() if head_run_id else None
    else:
        base_run_id = None
        head_run_id = None

    conn = _connect(db_path)
    try:
        init_db(db_path if db_path is not None else _db_path())

        if since_clean is not None:
            rows = conn.execute(
                "SELECT r.id AS relation_id, r.rel_type, r.source_tool, r.confidence, "
                "r.first_seen, r.last_seen, r.seen_count, r.meta_json, "
                "r.src_id, r.dst_id, "
                "s.kind AS src_kind, s.value AS src_value, "
                "d.kind AS dst_kind, d.value AS dst_value "
                "FROM relations r "
                "JOIN entities s ON s.id = r.src_id "
                "JOIN entities d ON d.id = r.dst_id "
                "WHERE r.last_seen >= ? ORDER BY r.last_seen, r.id",
                (since_clean,),
            ).fetchall()
            relations = [_relation_diff_dict(row) for row in rows]
            return {
                "mode": "since",
                "since": since_clean,
                "relations": relations,
                "summary": {"count": len(relations)},
            }

        base_run, head_run = _resolve_run_pair(conn, target_clean, base_run_id, head_run_id)
        base_rels = _run_observation_relations(conn, base_run["run_id"])
        head_rels = _run_observation_relations(conn, head_run["run_id"])

        added: list[dict] = []
        removed: list[dict] = []
        changed: list[dict] = []

        # Строгая разность множеств по relation_id: идентичность ребра —
        # (src_id, rel_type, dst_id). Смена dst — это added+removed, а не
        # «переброс» в changed: иначе двойной учёт на мультизначных связях.
        for rel_id in sorted(set(head_rels) - set(base_rels)):
            added.append(_relation_diff_dict(head_rels[rel_id]))

        for rel_id in sorted(set(base_rels) - set(head_rels)):
            removed.append(_relation_diff_dict(base_rels[rel_id]))

        # changed — только рёбра, присутствующие в ОБОИХ прогонах, у которых
        # изменился снапшот meta_json (сравнение по наблюдениям, а не по
        # текущему состоянию рёбра: иначе base и head видели бы одну строку).
        for rel_id in sorted(set(base_rels) & set(head_rels)):
            base_row = base_rels[rel_id]
            head_row = head_rels[rel_id]
            if base_row["obs_meta_json"] != head_row["obs_meta_json"]:
                entry = _relation_diff_dict(head_row)
                entry["change"] = "meta"
                entry["previous_meta"] = _load_meta(base_row["obs_meta_json"])
                entry["current_meta"] = _load_meta(head_row["obs_meta_json"])
                changed.append(entry)

        added.sort(key=_sort_key)
        removed.sort(key=_sort_key)
        changed.sort(key=_sort_key)

        return {
            "mode": "runs",
            "target": target_clean,
            "base_run_id": base_run["run_id"],
            "head_run_id": head_run["run_id"],
            "base_started_at": base_run["started_at"],
            "head_started_at": head_run["started_at"],
            "added": added,
            "removed": removed,
            "changed": changed,
            "summary": {
                "added_count": len(added),
                "removed_count": len(removed),
                "changed_count": len(changed),
            },
        }
    finally:
        conn.close()
