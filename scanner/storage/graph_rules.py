#!/usr/bin/env python3
"""PR-13: детерминированный движок YAML-правил поверх fact_graph.db.

Правила объявлены в ``configs/rules/*.yaml`` (см. ``default.yaml``) и
сопоставляются с графом фактов (``storage/fact_graph.py``) по четырём
детерминированным паттернам:

* ``entity_meta`` — сущности заданного ``kind`` с предикатами на ``value``
  (``in`` / ``regex``) и/или ``meta`` (``equals`` / ``contains`` / ``in`` /
  ``exists``; список предикатов — семантика OR);
* ``relation`` — 1-hop рёберный паттерн (``src_kind``, ``rel_type``,
  ``dst_kind``, опционально ``dst_value_in`` / ``dst_value_regex`` /
  ``min_confidence``);
* ``path`` — 2-hop цепочка (``hop1`` → ``hop2``, где dst hop1 = src hop2);
* ``fan_in`` — агрегация: >= ``min_sources`` источников одного ``rel_type``
  сходятся в один целевой узел.

Гарантии:
* evaluation строго read-only (``PRAGMA query_only=ON`` + ``mode=ro`` URI),
  все значения — только через плейсхолдеры ``?`` (IN-списки раскрываются в
  повторяющиеся ``?``);
* отсутствующая или нечитаемая БД → пустой успешный результат, без исключения;
* детерминированный вывод: дедупликация + сортировка
  ``(severity_rank, rule_id, matched_entities)``.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

import yaml

from storage.fact_graph import ALLOWED_KINDS, ALLOWED_REL_TYPES, DEFAULT_DB_PATH, _load_meta

logger = logging.getLogger(__name__)

RULES_DIR = Path(__file__).resolve().parents[1] / "configs" / "rules"

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

MATCH_TYPES = ("entity_meta", "relation", "path", "fan_in")

# confidence в fact_graph — текстовый allowlist {confirmed, inferred};
# min_confidence = минимально допустимый уровень (confirmed > inferred).
CONFIDENCE_RANK = {"confirmed": 2, "inferred": 1}

RULE_ID_RE = re.compile(r"^[a-z0-9_-]+$")

DEFAULT_LIMIT = 100
# Кап источников в evidence fan_in-находки (matched_entities остаётся полным).
MAX_EVIDENCE_SOURCES = 50


# ============================================================
# Загрузка и валидация правил
# ============================================================


def _fail(rule_id: Any, message: str) -> None:
    raise ValueError(f"Invalid rule {rule_id!r}: {message}")


def _require(rule: dict, field: str, rule_id: Any) -> Any:
    if field not in rule:
        _fail(rule_id, f"missing required field '{field}'")
    return rule[field]


def _normalize_kinds(value: Any, field: str, rule_id: Any) -> list[str]:
    """kind/rel_type могут быть строкой или списком — нормализуем в список."""
    items = value if isinstance(value, list) else [value]
    if not items:
        _fail(rule_id, f"'{field}' must not be empty")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or item.strip().lower() not in ALLOWED_KINDS:
            _fail(rule_id, f"'{field}' entry {item!r} is not an allowed kind ({sorted(ALLOWED_KINDS)})")
        result.append(item.strip().lower())
    return result


def _normalize_rel_type(value: Any, field: str, rule_id: Any) -> str:
    if not isinstance(value, str) or value.strip().lower() not in ALLOWED_REL_TYPES:
        _fail(rule_id, f"'{field}' {value!r} is not an allowed rel_type ({sorted(ALLOWED_REL_TYPES)})")
    return value.strip().lower()


def _compile_regex(value: Any, field: str, rule_id: Any) -> str:
    if not isinstance(value, str) or not value:
        _fail(rule_id, f"'{field}' must be a non-empty string")
    try:
        re.compile(value)
    except re.error as exc:
        _fail(rule_id, f"'{field}' is not a valid regex: {exc}")
    return value


def _check_value_list(value: Any, field: str, rule_id: Any) -> list[str]:
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        _fail(rule_id, f"'{field}' must be a non-empty list of strings")
    return [v.strip().lower() for v in value]


_META_OPS = ("equals", "contains", "in", "exists")


def _validate_meta_predicates(preds: Any, rule_id: Any) -> list[dict]:
    if not isinstance(preds, list) or not preds:
        _fail(rule_id, "'meta' must be a non-empty list of predicates")
    result: list[dict] = []
    for pred in preds:
        if not isinstance(pred, dict) or not pred.get("key"):
            _fail(rule_id, f"meta predicate {pred!r} must be an object with 'key'")
        key = str(pred["key"])
        # Два допустимых формата: плоский shorthand {key, <op>: value}
        # и явный {key, op: <op>, value: ...}.
        explicit_ops = [name for name in _META_OPS if name in pred and name != "key"]
        if "op" in pred:
            op = pred["op"]
            if op not in _META_OPS:
                _fail(rule_id, f"meta predicate op {op!r} must be one of {_META_OPS}")
            shorthand = explicit_ops and op != pred.get("op")
            if shorthand:
                _fail(rule_id, f"meta predicate {pred!r}: duplicate op definitions")
            entry = {"key": key, "op": op}
            if op != "exists":
                if "value" not in pred:
                    _fail(rule_id, f"meta predicate {pred!r} requires 'value' for op '{op}'")
                entry["value"] = pred["value"]
                if op == "in" and (not isinstance(pred["value"], list) or not pred["value"]):
                    _fail(rule_id, f"meta predicate 'in' requires a non-empty list value: {pred!r}")
            result.append(entry)
            continue
        if len(explicit_ops) != 1:
            _fail(
                rule_id,
                f"meta predicate {pred!r} must define exactly one op "
                f"({', '.join(_META_OPS)}) or an explicit 'op' field",
            )
        op = explicit_ops[0]
        entry = {"key": key, "op": op}
        if op == "exists":
            if pred[op] is not True:
                _fail(rule_id, f"meta predicate 'exists' expects a boolean value: {pred!r}")
            result.append(entry)
            continue
        entry["value"] = pred[op]
        if op == "in" and (not isinstance(pred[op], list) or not pred[op]):
            _fail(rule_id, f"meta predicate 'in' requires a non-empty list value: {pred!r}")
        result.append(entry)
    return result


def _validate_match(match: Any, rule_id: Any) -> dict:
    if not isinstance(match, dict) or "type" not in match:
        _fail(rule_id, "'match' must be an object with 'type'")
    mtype = match["type"]
    if mtype not in MATCH_TYPES:
        _fail(rule_id, f"unknown match.type {mtype!r} (supported: {MATCH_TYPES})")

    if mtype == "entity_meta":
        kind = _require(match, "kind", rule_id)
        if isinstance(kind, list):
            _fail(rule_id, "entity_meta 'kind' must be a single kind")
        kinds = _normalize_kinds(kind, "kind", rule_id)
        out: dict = {"type": mtype, "kind": kinds[0]}
        value_pred = match.get("value")
        if value_pred is not None:
            if not isinstance(value_pred, dict):
                _fail(rule_id, "entity_meta 'value' must be an object {in: [...]} or {regex: ...}")
            if "in" in value_pred and "regex" in value_pred:
                _fail(rule_id, "entity_meta 'value' accepts either 'in' or 'regex', not both")
            if "in" in value_pred:
                value_pred = {"in": _check_value_list(value_pred["in"], "value.in", rule_id)}
            elif "regex" in value_pred:
                value_pred = {"regex": _compile_regex(value_pred["regex"], "value.regex", rule_id)}
            else:
                _fail(rule_id, "entity_meta 'value' must contain 'in' or 'regex'")
            out["value"] = value_pred
        if "meta" in match:
            out["meta"] = _validate_meta_predicates(match["meta"], rule_id)
        if "value" not in out and "meta" not in out:
            _fail(rule_id, "entity_meta match requires 'value' and/or 'meta' predicates")
        return out

    if mtype == "relation":
        out = {
            "type": mtype,
            "src_kind": _normalize_kinds(_require(match, "src_kind", rule_id), "src_kind", rule_id),
            "rel_type": _normalize_rel_type(_require(match, "rel_type", rule_id), "rel_type", rule_id),
            "dst_kind": _normalize_kinds(_require(match, "dst_kind", rule_id), "dst_kind", rule_id),
        }
        if "dst_value_in" in match:
            out["dst_value_in"] = _check_value_list(match["dst_value_in"], "dst_value_in", rule_id)
        if "dst_value_regex" in match:
            out["dst_value_regex"] = _compile_regex(match["dst_value_regex"], "dst_value_regex", rule_id)
        if "min_confidence" in match:
            mc = match["min_confidence"]
            if not isinstance(mc, str) or mc.strip().lower() not in CONFIDENCE_RANK:
                _fail(rule_id, f"'min_confidence' must be one of {sorted(CONFIDENCE_RANK)}")
            out["min_confidence"] = mc.strip().lower()
        return out

    if mtype == "path":
        hop1 = _require(match, "hop1", rule_id)
        hop2 = _require(match, "hop2", rule_id)
        for hop in (hop1, hop2):
            if not isinstance(hop, dict):
                _fail(rule_id, "'hop1'/'hop2' must be objects")
        h1: dict = {
            "src_kind": _normalize_kinds(_require(hop1, "src_kind", rule_id), "hop1.src_kind", rule_id),
            "rel_type": _normalize_rel_type(_require(hop1, "rel_type", rule_id), "hop1.rel_type", rule_id),
            "dst_kind": _normalize_kinds(_require(hop1, "dst_kind", rule_id), "hop1.dst_kind", rule_id),
        }
        h2: dict = {
            "rel_type": _normalize_rel_type(_require(hop2, "rel_type", rule_id), "hop2.rel_type", rule_id),
            "dst_kind": _normalize_kinds(_require(hop2, "dst_kind", rule_id), "hop2.dst_kind", rule_id),
        }
        if "dst_value_in" in hop2:
            h2["dst_value_in"] = _check_value_list(hop2["dst_value_in"], "hop2.dst_value_in", rule_id)
        if "dst_value_regex" in hop2:
            h2["dst_value_regex"] = _compile_regex(hop2["dst_value_regex"], "hop2.dst_value_regex", rule_id)
        return {"type": mtype, "hop1": h1, "hop2": h2}

    # fan_in
    min_sources = _require(match, "min_sources", rule_id)
    if not isinstance(min_sources, int) or isinstance(min_sources, bool) or min_sources < 1:
        _fail(rule_id, "'min_sources' must be an integer >= 1")
    return {
        "type": mtype,
        "src_kind": _normalize_kinds(_require(match, "src_kind", rule_id), "src_kind", rule_id),
        "rel_type": _normalize_rel_type(_require(match, "rel_type", rule_id), "rel_type", rule_id),
        "dst_kind": _normalize_kinds(_require(match, "dst_kind", rule_id), "dst_kind", rule_id),
        "min_sources": min_sources,
    }


def _validate_rule(rule: Any, seen_ids: set[str], index: int) -> dict:
    if not isinstance(rule, dict):
        raise ValueError(f"Invalid rule at index {index}: rule must be a mapping")
    rule_id = rule.get("id")
    if not isinstance(rule_id, str) or not RULE_ID_RE.match(rule_id):
        raise ValueError(f"Invalid rule at index {index}: 'id' is required and must match [a-z0-9_-]+")
    if rule_id in seen_ids:
        raise ValueError(f"Duplicate rule id: {rule_id!r}")
    seen_ids.add(rule_id)

    title = _require(rule, "title", rule_id)
    if not isinstance(title, str) or not title.strip():
        _fail(rule_id, "'title' must be a non-empty string")
    severity = _require(rule, "severity", rule_id)
    if severity not in SEVERITIES:
        _fail(rule_id, f"unknown severity {severity!r} (allowed: {SEVERITIES})")
    description = _require(rule, "description", rule_id)
    if not isinstance(description, str) or not description.strip():
        _fail(rule_id, "'description' must be a non-empty string")
    if "enabled" in rule and not isinstance(rule["enabled"], bool):
        _fail(rule_id, "'enabled' must be a boolean")

    return {
        "id": rule_id,
        "title": title.strip(),
        "severity": severity,
        "description": description.strip(),
        "enabled": bool(rule.get("enabled", True)),
        "match": _validate_match(_require(rule, "match", rule_id), rule_id),
    }


def load_rules(rules_dir: Path | None = None) -> list[dict[str, Any]]:
    """Загружает и валидирует все ``*.yaml`` из ``rules_dir`` (по умолчанию RULES_DIR).

    Правила с ``enabled: false`` отбрасываются. Битая схема (нет id/severity/
    match, неизвестный severity или match.type, дубликат id, невалидный
    regex/kind/rel_type) — ``ValueError``.
    """
    directory = Path(rules_dir) if rules_dir is not None else RULES_DIR
    if not directory.is_dir():
        return []
    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for path in sorted(directory.glob("*.yaml")) + sorted(directory.glob("*.yml")):
        try:
            with path.open("r", encoding="utf-8") as handle:
                data = yaml.safe_load(handle)
        except yaml.YAMLError as exc:
            raise ValueError(f"Rules file {path.name} is not valid YAML: {exc}") from exc
        if data is None:
            continue
        if not isinstance(data, dict) or "rules" not in data:
            raise ValueError(f"Rules file {path.name} must contain a top-level 'rules:' list")
        items = data["rules"]
        if not isinstance(items, list):
            raise ValueError(f"Rules file {path.name}: 'rules' must be a list")
        for index, item in enumerate(items):
            rule = _validate_rule(item, seen_ids, index)
            if rule["enabled"]:
                rules.append(rule)
    return rules


# ============================================================
# Read-only доступ к fact_graph.db
# ============================================================


def _db_path(db_path: str | Path | None = None) -> Path:
    if db_path is not None:
        return Path(db_path)
    return Path(os.environ.get("SCANNER_FACT_GRAPH_DB", DEFAULT_DB_PATH))


def _open_readonly(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only=ON;")
    return conn


# ============================================================
# Предикаты и матчеры
# ============================================================


def _entity(kind: str, value: str) -> dict:
    return {"kind": kind, "value": value}


def _port_tail(value: str) -> str:
    """Номер порта из значения узла: из ``"<host>:<port>"`` — tail после
    последней ``:`` (формат авто-ингеста и канон graph_upsert); из старых
    записей ``"<port>"`` — само значение (или tail, если запись была
    ``"host:port"``; у IPv6 ``[...]`` хвостовой сегмент — сам порт)."""
    if ":" not in value:
        return value
    tail = value.rsplit(":", 1)[1]
    return tail if tail else value


def _match_port_set(value: str, port_set: set[str]) -> bool:
    return value in port_set or _port_tail(value) in port_set


def _dst_value_ok(value: str, match: dict) -> bool:
    if "dst_value_in" in match and not _match_port_set(value, set(match["dst_value_in"])):
        return False
    if "dst_value_regex" in match and re.search(match["dst_value_regex"], value) is None:
        return False
    return True


def _value_matches(value: str, pred: dict) -> bool:
    if "in" in pred:
        return value in pred["in"]
    return re.search(pred["regex"], value) is not None


def _meta_matches(meta: dict, pred: dict) -> bool:
    key = pred["key"]
    op = pred["op"]
    if op == "exists":
        return key in meta
    if key not in meta:
        return False
    actual = meta[key]
    expected = pred["value"]
    if op == "equals":
        if actual == expected:
            return True
        # Метаданные приходят из разных тулов — сравниваем и строковое
        # представление регистронезависимо ("True" == true, "true" == true).
        return str(actual).strip().lower() == str(expected).strip().lower()
    if op == "contains":
        expected_s = str(expected).strip().lower()
        if isinstance(actual, str):
            return expected_s in actual.lower()
        if isinstance(actual, list):
            return any(str(item).strip().lower() == expected_s for item in actual)
        return False
    # op == "in"
    actual_s = str(actual).strip().lower()
    return any(str(item).strip().lower() == actual_s for item in expected)


def _make_finding(rule: dict, matched_entities: list[dict], evidence: dict) -> dict:
    return {
        "rule_id": rule["id"],
        "title": rule["title"],
        "severity": rule["severity"],
        "description": rule["description"],
        "matched_entities": matched_entities,
        "evidence": evidence,
    }


def _match_entity_meta(conn: sqlite3.Connection, rule: dict, match: dict) -> list[dict]:
    findings: list[dict] = []
    rows = conn.execute(
        "SELECT id, kind, value, meta_json FROM entities WHERE kind = ? ORDER BY id",
        (match["kind"],),
    ).fetchall()
    value_pred = match.get("value")
    meta_preds = match.get("meta") or []
    for row in rows:
        if value_pred is not None and not _value_matches(row["value"], value_pred):
            continue
        meta = _load_meta(row["meta_json"])
        if meta_preds and not any(_meta_matches(meta, pred) for pred in meta_preds):
            continue
        findings.append(
            _make_finding(
                rule,
                [_entity(row["kind"], row["value"])],
                {"kind": row["kind"], "value": row["value"], "meta": meta},
            )
        )
    return findings


def _match_relation(conn: sqlite3.Connection, rule: dict, match: dict) -> list[dict]:
    findings: list[dict] = []
    min_confidence = match.get("min_confidence")
    min_rank = CONFIDENCE_RANK[min_confidence] if min_confidence in CONFIDENCE_RANK else 0
    # kind/rel_type нормализованы валидатором; один src_kind на правило —
    # раскрываем в IN только для единообразия с fan_in.
    # SQL — единый строковый литерал; все значения только через плейсхолдеры ?.
    for src_kind in match["src_kind"]:
        for dst_kind in match["dst_kind"]:
            rows = conn.execute(
                "SELECT s.kind AS src_kind, s.value AS src_value, "
                "d.kind AS dst_kind, d.value AS dst_value, "
                "r.rel_type, r.confidence, r.meta_json "
                "FROM relations r "
                "JOIN entities s ON s.id = r.src_id "
                "JOIN entities d ON d.id = r.dst_id "
                "WHERE s.kind = ? AND r.rel_type = ? AND d.kind = ? ORDER BY r.id",
                (src_kind, match["rel_type"], dst_kind),
            ).fetchall()
            for row in rows:
                if not _dst_value_ok(row["dst_value"], match):
                    continue
                if CONFIDENCE_RANK.get(row["confidence"], 0) < min_rank:
                    continue
                findings.append(
                    _make_finding(
                        rule,
                        [_entity(row["src_kind"], row["src_value"]), _entity(row["dst_kind"], row["dst_value"])],
                        {
                            "src": _entity(row["src_kind"], row["src_value"]),
                            "rel_type": row["rel_type"],
                            "dst": _entity(row["dst_kind"], row["dst_value"]),
                            "confidence": row["confidence"],
                            "meta": _load_meta(row["meta_json"]),
                        },
                    )
                )
    return findings


def _match_path(conn: sqlite3.Connection, rule: dict, match: dict) -> list[dict]:
    hop1, hop2 = match["hop1"], match["hop2"]
    findings: list[dict] = []
    # SQL — единый строковый литерал; все значения только через плейсхолдеры ?.
    for src_kind in hop1["src_kind"]:
        for mid_kind in hop1["dst_kind"]:
            for dst_kind in hop2["dst_kind"]:
                rows = conn.execute(
                    "SELECT s1.kind AS src_kind, s1.value AS src_value, "
                    "e2.kind AS mid_kind, e2.value AS mid_value, "
                    "r1.rel_type AS hop1_rel_type, "
                    "r2.rel_type AS hop2_rel_type, "
                    "e3.kind AS dst_kind, e3.value AS dst_value, "
                    "r2.confidence AS hop2_confidence "
                    "FROM relations r1 "
                    "JOIN entities s1 ON s1.id = r1.src_id "
                    "JOIN entities e2 ON e2.id = r1.dst_id "
                    "JOIN relations r2 ON r2.src_id = r1.dst_id "
                    "JOIN entities e3 ON e3.id = r2.dst_id "
                    "WHERE s1.kind = ? AND r1.rel_type = ? AND e2.kind = ? "
                    "AND r2.rel_type = ? AND e3.kind = ? ORDER BY r1.id, r2.id",
                    (src_kind, hop1["rel_type"], mid_kind, hop2["rel_type"], dst_kind),
                ).fetchall()
                for row in rows:
                    if not _dst_value_ok(row["dst_value"], hop2):
                        continue
                    findings.append(
                        _make_finding(
                            rule,
                            [
                                _entity(row["src_kind"], row["src_value"]),
                                _entity(row["mid_kind"], row["mid_value"]),
                                _entity(row["dst_kind"], row["dst_value"]),
                            ],
                            {
                                "hop1": {
                                    "src": _entity(row["src_kind"], row["src_value"]),
                                    "rel_type": row["hop1_rel_type"],
                                    "dst": _entity(row["mid_kind"], row["mid_value"]),
                                },
                                "hop2": {
                                    "src": _entity(row["mid_kind"], row["mid_value"]),
                                    "rel_type": row["hop2_rel_type"],
                                    "dst": _entity(row["dst_kind"], row["dst_value"]),
                                },
                            },
                        )
                    )
    return findings


def _match_fan_in(conn: sqlite3.Connection, rule: dict, match: dict) -> list[dict]:
    findings: list[dict] = []
    src_placeholders = ", ".join("?" for _ in match["src_kind"])
    for dst_kind in match["dst_kind"]:
        rows = conn.execute(
            "SELECT d.id AS dst_id, d.value AS dst_value, COUNT(DISTINCT s.id) AS source_count "
            "FROM relations r "
            "JOIN entities s ON s.id = r.src_id "
            "JOIN entities d ON d.id = r.dst_id "
            f"WHERE s.kind IN ({src_placeholders}) AND r.rel_type = ? AND d.kind = ? "
            "GROUP BY d.id, d.value HAVING COUNT(DISTINCT s.id) >= ? "
            "ORDER BY COUNT(DISTINCT s.id) DESC, d.value ASC",
            (*match["src_kind"], match["rel_type"], dst_kind, match["min_sources"]),
        ).fetchall()
        for row in rows:
            source_rows = conn.execute(
                "SELECT DISTINCT s.kind AS src_kind, s.value AS src_value "
                "FROM relations r "
                "JOIN entities s ON s.id = r.src_id "
                "JOIN entities d ON d.id = r.dst_id "
                f"WHERE d.id = ? AND r.rel_type = ? AND s.kind IN ({src_placeholders}) "
                "ORDER BY src_kind ASC, src_value ASC",
                (row["dst_id"], match["rel_type"], *match["src_kind"]),
            ).fetchall()
            sources = [_entity(source_row["src_kind"], source_row["src_value"]) for source_row in source_rows]
            findings.append(
                _make_finding(
                    rule,
                    [_entity(dst_kind, row["dst_value"]), *sources],
                    {
                        "dst": _entity(dst_kind, row["dst_value"]),
                        "rel_type": match["rel_type"],
                        "source_count": int(row["source_count"]),
                        "min_sources": match["min_sources"],
                        "sources": sources[:MAX_EVIDENCE_SOURCES],
                        "sources_truncated": len(sources) > MAX_EVIDENCE_SOURCES,
                    },
                )
            )
    return findings


_MATCHERS = {
    "entity_meta": _match_entity_meta,
    "relation": _match_relation,
    "path": _match_path,
    "fan_in": _match_fan_in,
}


# ============================================================
# evaluate_rules
# ============================================================


def _entity_key(entity: dict) -> str:
    return f"{entity['kind']}:{entity['value']}"


def _finding_matches_target(finding: dict, target: str) -> bool:
    """Цель релевантна находке, если target совпал с value одного из узлов
    точно или как суффикс поддомена (``sub.example.com`` при цели ``example.com``)."""
    needle = target.strip().lower()
    if not needle:
        return True
    return any(
        entity["value"] == needle or entity["value"].endswith("." + needle) for entity in finding["matched_entities"]
    )


def _sort_key(finding: dict) -> tuple:
    return (
        SEVERITY_RANK.get(finding["severity"], len(SEVERITY_RANK)),
        finding["rule_id"],
        tuple(sorted(_entity_key(entity) for entity in finding["matched_entities"])),
    )


def evaluate_rules(
    *,
    db_path: str | Path | None = None,
    rules: list[dict] | None = None,
    target: str | None = None,
    limit: int = DEFAULT_LIMIT,
) -> dict[str, Any]:
    """Прогоняет правила по fact_graph.db строго в read-only режиме.

    Возвращает ``{"status", "rules_evaluated", "findings_count", "findings"}``;
    при отсутствующей/нечитаемой БД — пустые находки без исключения.
    """
    if rules is None:
        rules = load_rules()
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        limit = DEFAULT_LIMIT

    path = _db_path(db_path)
    findings: list[dict] = []
    if not path.exists():
        logger.debug("evaluate_rules: fact graph db %s missing, no findings", path)
    else:
        try:
            conn = _open_readonly(path)
            try:
                for rule in rules:
                    findings.extend(_MATCHERS[rule["match"]["type"]](conn, rule, rule["match"]))
            finally:
                conn.close()
        except sqlite3.Error as exc:
            # Повреждённая/чужая БД или отсутствующие таблицы — best-effort.
            logger.warning("evaluate_rules: read-only query failed: %s", exc)
            findings = []

    if target is not None and str(target).strip():
        findings = [finding for finding in findings if _finding_matches_target(finding, str(target))]

    # r3-fix: дедупликация по (rule_id, frozenset(matched_entities)). Набор
    # сущностей в находке ВСЕГДА есть (каждый matcher его заполняет), но
    # дубли могли возникать из пересечения kind-разворачиваний (relation/path
    # перебирают списки src/dst kinds) — раньше ключ строился из отсортированного
    # кортежа и не спасал от нестрогих повторных находок. frozenset даёт
    # единичный счётчик на один и тот же хост с одинаковым набором сущностей;
    # host с РАЗНЫМИ наборами (например 4 домена на одном IP) остаётся
    # отдельными находками — каждая показывает свою конкретную связку.
    deduped: dict[tuple, dict] = {}
    for finding in findings:
        key = (
            finding["rule_id"],
            frozenset(_entity_key(entity) for entity in finding["matched_entities"]),
        )
        deduped.setdefault(key, finding)

    ordered = sorted(deduped.values(), key=_sort_key)[:limit]
    return {
        "status": "success",
        "rules_evaluated": len(rules),
        "findings_count": len(ordered),
        "findings": ordered,
    }
