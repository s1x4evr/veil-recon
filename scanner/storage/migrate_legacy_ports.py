#!/usr/bin/env python3
"""Одноразовая CLI-миграция легаси-узлов port в fact_graph.db.

Приводит узлы ``kind='port'`` старого формата (голый ``"443"``) к каноническому
``"<host>:<port>"`` (Batch 20B/r3-fix): перепривязывает рёбра exposes_port /
runs_service / serves_cert, мержит дубли (``seen_count``/meta), переносит
``run_observations`` и удаляет осиротевшие голые port-узлы. Вся логика —
``storage.fact_graph.migrate_legacy_port_nodes``; этот модуль — тонкая обёртка.

Использование (внутри контейнера ``scanner`` или на хосте с доступом к БД)::

    /opt/venv/bin/python3 -m storage.migrate_legacy_ports --dry-run
    /opt/venv/bin/python3 -m storage.migrate_legacy_ports

Путь к БД: ``--db PATH`` > env ``SCANNER_FACT_GRAPH_DB`` >
``/opt/data/scanner/fact_graph.db``. Миграция идемпотентна: повторный запуск
на ужемигрированной БД — no-op (нулевые счётчики).
"""

from __future__ import annotations

import argparse
import json
import sys

from storage.fact_graph import _db_path, migrate_legacy_port_nodes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m storage.migrate_legacy_ports",
        description="One-shot migration of legacy bare port nodes ('443') to canonical '<host>:<port>' in fact_graph.db.",
    )
    parser.add_argument(
        "--db",
        default=None,
        help="Path to fact_graph.db (default: $SCANNER_FACT_GRAPH_DB or /opt/data/scanner/fact_graph.db).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Compute the migration inside a transaction and roll it back (no changes persisted).",
    )
    args = parser.parse_args(argv)

    path = _db_path(args.db)
    if not path.exists():
        print(
            json.dumps(
                {"status": "error", "error": f"fact_graph.db not found: {path}"},
                ensure_ascii=False,
            )
        )
        return 1

    result = migrate_legacy_port_nodes(db_path=args.db, dry_run=args.dry_run)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("status") == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
