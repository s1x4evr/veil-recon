#!/usr/bin/env python3
"""PR-13: детерминированный YAML-движок правил поверх fact_graph.db.

Покрывает: валидацию default.yaml и битых правил (ValueError), по одному
тесту на каждый тип сопоставления (relation, path 2-hop, fan_in, entity_meta)
на изолированной fact_graph.db в tmp_path, фильтрацию по target,
детерминированную сортировку по severity, graceful-поведение при отсутствующей
БД и интеграцию tools/graph_query.execute() с ключом "rule_findings".
"""

from __future__ import annotations

import pytest

from storage import fact_graph, graph_rules
from tools import graph_query

# ============================================================
# Хелперы и фикстуры
# ============================================================


@pytest.fixture
def graph_db(tmp_path):
    db = tmp_path / "fact_graph.db"
    fact_graph.init_db(db)
    return db


def _upsert(db, *, entities=None, relations=None):
    fact_graph.upsert_graph(entities=entities or [], relations=relations or [], db_path=db)


def _rule(match, *, rid="test-rule", severity="high"):
    return {
        "id": rid,
        "title": f"Test rule {rid}",
        "severity": severity,
        "description": "Test description.",
        "enabled": True,
        "match": match,
    }


def _rules_yaml(body: str) -> str:
    return f"rules:\n{body}"


# ============================================================
# Загрузка и валидация default.yaml
# ============================================================


def test_load_default_rules_all_valid():
    rules = graph_rules.load_rules()
    assert len(rules) >= 5
    ids = {rule["id"] for rule in rules}
    expected = {
        "exposed-sensitive-port",
        "domain-to-sensitive-port",
        "cleartext-legacy-port",
        "shared-ip-cluster",
        "self-signed-or-expired-cert",
    }
    assert expected <= ids
    severities = {rule["id"]: rule["severity"] for rule in rules}
    assert severities["exposed-sensitive-port"] == "high"
    assert severities["domain-to-sensitive-port"] == "high"
    assert severities["cleartext-legacy-port"] == "medium"
    assert severities["shared-ip-cluster"] == "info"
    assert severities["self-signed-or-expired-cert"] == "medium"
    for rule in rules:
        assert rule["enabled"] is True
        assert rule["match"]["type"] in graph_rules.MATCH_TYPES
        assert all(entity_key in graph_rules.ALLOWED_KINDS for entity_key in _all_kinds(rule["match"]))


def _all_kinds(match: dict):
    """Все kind-значения правила (для проверки против ALLOWED_KINDS)."""
    out = []
    if match["type"] == "entity_meta":
        out.append(match["kind"])
    elif match["type"] == "relation":
        out.extend([*match["src_kind"], *match["dst_kind"]])
    elif match["type"] == "path":
        out.extend([*match["hop1"]["src_kind"], *match["hop1"]["dst_kind"], *match["hop2"]["dst_kind"]])
    elif match["type"] == "fan_in":
        out.extend([*match["src_kind"], *match["dst_kind"]])
    return out


@pytest.mark.parametrize(
    "body",
    [
        # missing severity
        _rules_yaml(
            "  - id: r1\n    title: t\n    description: d\n"
            "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        ),
        # unknown severity
        _rules_yaml(
            "  - id: r1\n    title: t\n    severity: apocalypse\n    description: d\n"
            "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        ),
        # missing match
        _rules_yaml("  - id: r1\n    title: t\n    severity: high\n    description: d\n"),
        # unknown match.type
        _rules_yaml("  - id: r1\n    title: t\n    severity: high\n    description: d\n    match: {type: vibes}\n"),
        # bad id
        _rules_yaml(
            "  - id: Bad_Id\n    title: t\n    severity: high\n    description: d\n"
            "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        ),
        # invalid kind
        _rules_yaml(
            "  - id: r1\n    title: t\n    severity: high\n    description: d\n"
            "    match: {type: relation, src_kind: hostname, rel_type: exposes_port, dst_kind: port}\n"
        ),
        # invalid rel_type
        _rules_yaml(
            "  - id: r1\n    title: t\n    severity: high\n    description: d\n"
            "    match: {type: relation, src_kind: ip, rel_type: teleports_to, dst_kind: port}\n"
        ),
        # invalid regex
        _rules_yaml(
            "  - id: r1\n    title: t\n    severity: high\n    description: d\n"
            "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port, dst_value_regex: '[unclosed'}\n"
        ),
        # fan_in without min_sources
        _rules_yaml(
            "  - id: r1\n    title: t\n    severity: high\n    description: d\n"
            "    match: {type: fan_in, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        ),
    ],
)
def test_broken_rule_raises_value_error(tmp_path, body):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "broken.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ValueError):
        graph_rules.load_rules(rules_dir)


def test_duplicate_rule_id_raises(tmp_path):
    body = _rules_yaml(
        "  - id: dup\n    title: t1\n    severity: high\n    description: d\n"
        "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        "  - id: dup\n    title: t2\n    severity: low\n    description: d\n"
        "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
    )
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "dupes.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ValueError):
        graph_rules.load_rules(rules_dir)


def test_disabled_rules_dropped(tmp_path):
    body = _rules_yaml(
        "  - id: rule-on\n    title: t\n    severity: high\n    description: d\n    enabled: true\n"
        "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
        "  - id: rule-off\n    title: t\n    severity: high\n    description: d\n    enabled: false\n"
        "    match: {type: relation, src_kind: ip, rel_type: exposes_port, dst_kind: port}\n"
    )
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "mixed.yaml").write_text(body, encoding="utf-8")
    rules = graph_rules.load_rules(rules_dir)
    assert [rule["id"] for rule in rules] == ["rule-on"]


def test_missing_rules_dir_returns_empty(tmp_path):
    assert graph_rules.load_rules(tmp_path / "nope") == []


# ============================================================
# Матчинг по типам (изолированная fact_graph.db)
# ============================================================


def test_relation_match(graph_db):
    _upsert(
        graph_db,
        entities=[
            {"kind": "ip", "value": "203.0.113.10"},
            {"kind": "port", "value": "3389"},
            {"kind": "port", "value": "80"},
        ],
        relations=[
            {
                "src_kind": "ip",
                "src_value": "203.0.113.10",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "3389",
                "confidence": "confirmed",
            },
            {
                "src_kind": "ip",
                "src_value": "203.0.113.10",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "80",
                "confidence": "confirmed",
            },
        ],
    )
    rules = [
        _rule(
            {
                "type": "relation",
                "src_kind": ["ip"],
                "rel_type": "exposes_port",
                "dst_kind": ["port"],
                "dst_value_in": ["3389"],
                "min_confidence": "confirmed",
            },
            rid="exposed-sensitive-port",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    assert res["status"] == "success"
    assert res["rules_evaluated"] == 1
    assert res["findings_count"] == 1
    finding = res["findings"][0]
    assert finding["rule_id"] == "exposed-sensitive-port"
    assert finding["severity"] == "high"
    assert {"kind": "ip", "value": "203.0.113.10"} in finding["matched_entities"]
    # r3-fix: голый порт "3389" при upsert привязывается к хосту-src —
    # канонический формат "<host>:<port>" (правило матчит его по tail порта).
    assert {"kind": "port", "value": "203.0.113.10:3389"} in finding["matched_entities"]
    assert finding["evidence"]["confidence"] == "confirmed"


def test_relation_min_confidence_filters_inferred(graph_db):
    _upsert(
        graph_db,
        entities=[{"kind": "ip", "value": "203.0.113.11"}, {"kind": "port", "value": "23"}],
        relations=[
            {
                "src_kind": "ip",
                "src_value": "203.0.113.11",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "23",
                "confidence": "inferred",
            },
        ],
    )
    rules = [
        _rule(
            {
                "type": "relation",
                "src_kind": ["ip"],
                "rel_type": "exposes_port",
                "dst_kind": ["port"],
                "dst_value_in": ["23"],
                "min_confidence": "confirmed",
            },
            rid="needs-confirmed",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    assert res["findings_count"] == 0


def test_path_match_two_hop(graph_db):
    _upsert(
        graph_db,
        entities=[
            {"kind": "domain", "value": "example.com"},
            {"kind": "subdomain", "value": "www.example.com"},
            {"kind": "domain", "value": "other.org"},
            {"kind": "ip", "value": "203.0.113.10"},
            {"kind": "ip", "value": "203.0.113.11"},
            {"kind": "port", "value": "445"},
        ],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.10",
            },
            {
                "src_kind": "subdomain",
                "src_value": "www.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.10",
            },
            {
                "src_kind": "domain",
                "src_value": "other.org",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.11",
            },
            {
                "src_kind": "ip",
                "src_value": "203.0.113.10",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "445",
            },
        ],
    )
    rules = [
        _rule(
            {
                "type": "path",
                "hop1": {"src_kind": ["domain", "subdomain"], "rel_type": "resolves_to", "dst_kind": ["ip"]},
                "hop2": {"rel_type": "exposes_port", "dst_kind": ["port"], "dst_value_in": ["445"]},
            },
            rid="domain-to-sensitive-port",
            severity="high",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    # example.com и www.example.com ведут на ip с 445; other.org — на ip без порта.
    assert res["findings_count"] == 2
    srcs = sorted(f["matched_entities"][0]["value"] for f in res["findings"])
    assert srcs == ["example.com", "www.example.com"]
    for finding in res["findings"]:
        assert [entity["value"] for entity in finding["matched_entities"]] == [
            finding["matched_entities"][0]["value"],
            "203.0.113.10",
            # r3-fix: порт хранится в каноническом формате "<host>:<port>".
            "203.0.113.10:445",
        ]


def test_fan_in_match(graph_db):
    _upsert(
        graph_db,
        entities=[
            {"kind": "domain", "value": "a.example.com"},
            {"kind": "subdomain", "value": "b.example.com"},
            {"kind": "subdomain", "value": "c.example.com"},
            {"kind": "domain", "value": "solo.org"},
            {"kind": "ip", "value": "203.0.113.20"},
            {"kind": "ip", "value": "203.0.113.21"},
        ],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "a.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.20",
            },
            {
                "src_kind": "subdomain",
                "src_value": "b.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.20",
            },
            {
                "src_kind": "subdomain",
                "src_value": "c.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.20",
            },
            {
                "src_kind": "domain",
                "src_value": "solo.org",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.21",
            },
        ],
    )
    rules = [
        _rule(
            {
                "type": "fan_in",
                "src_kind": ["domain", "subdomain"],
                "rel_type": "resolves_to",
                "dst_kind": ["ip"],
                "min_sources": 3,
            },
            rid="shared-ip-cluster",
            severity="info",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    assert res["findings_count"] == 1
    finding = res["findings"][0]
    assert finding["matched_entities"][0] == {"kind": "ip", "value": "203.0.113.20"}
    assert finding["evidence"]["source_count"] == 3
    sources = {entity["value"] for entity in finding["evidence"]["sources"]}
    assert sources == {"a.example.com", "b.example.com", "c.example.com"}


def test_entity_meta_match(graph_db):
    _upsert(
        graph_db,
        entities=[
            {"kind": "cert", "value": "sha256:bad", "meta": {"self_signed": True}},
            {"kind": "cert", "value": "sha256:expired", "meta": {"expired": "true"}},
            {"kind": "cert", "value": "sha256:good", "meta": {"issuer": "example CA"}},
            {"kind": "cert", "value": "sha256:none"},
        ],
        relations=[],
    )
    rules = [
        _rule(
            {
                "type": "entity_meta",
                "kind": "cert",
                "meta": [
                    {"key": "self_signed", "op": "equals", "value": True},
                    {"key": "expired", "op": "equals", "value": True},
                ],
            },
            rid="self-signed-or-expired-cert",
            severity="medium",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    assert res["findings_count"] == 2
    values = sorted(finding["matched_entities"][0]["value"] for finding in res["findings"])
    assert values == ["sha256:bad", "sha256:expired"]


def test_entity_meta_value_regex(graph_db):
    _upsert(
        graph_db,
        entities=[
            {"kind": "url", "value": "https://example.com/admin/login"},
            {"kind": "url", "value": "https://example.com/index.html"},
        ],
        relations=[],
    )
    rules = [
        _rule(
            {"type": "entity_meta", "kind": "url", "value": {"regex": r"/admin/"}},
            rid="admin-url",
            severity="low",
        )
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules)
    assert res["findings_count"] == 1
    assert res["findings"][0]["matched_entities"][0]["value"] == "https://example.com/admin/login"


# ============================================================
# Фильтрация по target + детерминированная сортировка
# ============================================================


def _two_chain_graph(db):
    _upsert(
        db,
        entities=[
            {"kind": "domain", "value": "example.com"},
            {"kind": "domain", "value": "other.org"},
            {"kind": "ip", "value": "203.0.113.10"},
            {"kind": "ip", "value": "203.0.113.11"},
            {"kind": "port", "value": "3389"},
        ],
        relations=[
            {
                "src_kind": "domain",
                "src_value": "example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.10",
            },
            {
                "src_kind": "domain",
                "src_value": "other.org",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.11",
            },
            {
                "src_kind": "ip",
                "src_value": "203.0.113.10",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "3389",
            },
            {
                "src_kind": "ip",
                "src_value": "203.0.113.11",
                "rel_type": "exposes_port",
                "dst_kind": "port",
                "dst_value": "3389",
            },
        ],
    )


_TARGET_RULES = [
    _rule(
        {
            "type": "relation",
            "src_kind": ["ip"],
            "rel_type": "exposes_port",
            "dst_kind": ["port"],
            "dst_value_in": ["3389"],
        },
        rid="exposed-sensitive-port",
        severity="high",
    ),
    _rule(
        {
            "type": "path",
            "hop1": {"src_kind": ["domain"], "rel_type": "resolves_to", "dst_kind": ["ip"]},
            "hop2": {"rel_type": "exposes_port", "dst_kind": ["port"], "dst_value_in": ["3389"]},
        },
        rid="domain-to-sensitive-port",
        severity="high",
    ),
]


def test_target_filter_returns_only_relevant(graph_db):
    _two_chain_graph(graph_db)
    rules = [
        _TARGET_RULES[0],  # relation high: обе цепочки
        _TARGET_RULES[1],  # path high: обе цепочки
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules, target="other.org")
    # Только path-находка содержит other.org в matched_entities; relation-находки
    # (ip+port) целью не затронуты и отфильтрованы.
    assert res["findings_count"] == 1
    finding = res["findings"][0]
    assert finding["rule_id"] == "domain-to-sensitive-port"
    values = {entity["value"] for entity in finding["matched_entities"]}
    # r3-fix: порт канонически привязан к хосту ("<host>:<port>").
    assert values == {"other.org", "203.0.113.11", "203.0.113.11:3389"}
    assert "example.com" not in values
    assert "203.0.113.10" not in values


def test_target_subdomain_suffix_and_deterministic_sort(graph_db):
    _two_chain_graph(graph_db)
    # www.example.com резолвится в тот же ip — цель example.com должна
    # захватить находки по суффиксу поддомена.
    fact_graph.upsert_graph(
        entities=[{"kind": "subdomain", "value": "www.example.com"}],
        relations=[
            {
                "src_kind": "subdomain",
                "src_value": "www.example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "203.0.113.10",
            },
        ],
        db_path=graph_db,
    )
    rules = [
        _TARGET_RULES[0],  # high relation
        _rule(
            {
                "type": "path",
                "hop1": {"src_kind": ["domain", "subdomain"], "rel_type": "resolves_to", "dst_kind": ["ip"]},
                "hop2": {"rel_type": "exposes_port", "dst_kind": ["port"], "dst_value_in": ["3389"]},
            },
            rid="domain-path-high",
            severity="high",
        ),
        _rule(
            {
                "type": "path",
                "hop1": {"src_kind": ["domain"], "rel_type": "resolves_to", "dst_kind": ["ip"]},
                "hop2": {"rel_type": "exposes_port", "dst_kind": ["port"], "dst_value_in": ["3389"]},
            },
            rid="domain-path-info",
            severity="info",
        ),
    ]
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=rules, target="example.com")
    # high-path: example.com + www.example.com (цель поймана по суффиксу
    # поддомена — в его находках нет точного 'example.com'); info-path: только example.com.
    assert res["findings_count"] == 3
    srcs = sorted(
        finding["matched_entities"][0]["value"]
        for finding in res["findings"]
        if finding["rule_id"] == "domain-path-high"
    )
    assert srcs == ["example.com", "www.example.com"]
    ranks = [graph_rules.SEVERITY_RANK[finding["severity"]] for finding in res["findings"]]
    assert ranks == sorted(ranks), "находки должны идти по возрастанию severity_rank"
    # Детерминизм: повторный прогон даёт идентичный порядок.
    res2 = graph_rules.evaluate_rules(db_path=graph_db, rules=rules, target="example.com")
    assert res == res2


# ============================================================
# Отсутствующая БД
# ============================================================


def test_missing_db_graceful_empty(tmp_path):
    res = graph_rules.evaluate_rules(db_path=tmp_path / "nope" / "fact_graph.db")
    assert res == {
        "status": "success",
        "rules_evaluated": res["rules_evaluated"],
        "findings_count": 0,
        "findings": [],
    }


def test_empty_db_zero_findings(graph_db):
    res = graph_rules.evaluate_rules(db_path=graph_db, rules=_TARGET_RULES)
    assert res["status"] == "success"
    assert res["findings_count"] == 0
    assert res["findings"] == []


# ============================================================
# Интеграция tools/graph_query.execute()
# ============================================================


def test_graph_query_execute_includes_rule_findings(tmp_path, monkeypatch, graph_db):
    _two_chain_graph(graph_db)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    validated = graph_query.validate([{"kind": "domain", "value": "example.com"}])
    res = graph_query.execute([*validated])

    # Существующие ключи и поведение сохранены.
    assert res["status"] == "success"
    assert res["root"] is not None
    assert isinstance(res["nodes"], list)
    assert isinstance(res["edges"], list)
    # Новый ключ присутствует и содержит сработавшие правила для цели.
    assert "rule_findings" in res
    rule_ids = {finding["rule_id"] for finding in res["rule_findings"]}
    assert "domain-to-sensitive-port" in rule_ids
    for finding in res["rule_findings"]:
        values = {entity["value"] for entity in finding["matched_entities"]}
        assert any(value == "example.com" or value.endswith(".example.com") for value in values)


def test_graph_query_execute_rule_findings_empty_without_db(tmp_path, monkeypatch):
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(tmp_path / "missing.db"))
    validated = graph_query.validate([{"kind": "domain", "value": "example.com"}])
    res = graph_query.execute([*validated])
    assert res["rule_findings"] == []
