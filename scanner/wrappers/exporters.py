#!/usr/bin/env python3
"""PR-12: Standalone HTML и zero-dependency XLSX экспорт отчётов по активам.

Только Python stdlib (``html``, ``zipfile``, ``xml``, ``sqlite3``, ``hashlib``) —
никаких новых pip-зависимостей. Гарантии:

* Каталог отчётов ``resolve_reports_dir()``: env ``SCANNER_REPORTS_DIR`` >
  ``/opt/data/uploads/reports`` (если базовый каталог существует и writable) >
  ``BASE_DIR / "reports"``. Имена файлов раскладываются по подкаталогам
  ``YYYY-MM-DD/`` и санитизируются (только ``[A-Za-z0-9._-]``, без ``..``/``/``).
* HTML — один полностью автономный файл: inline CSS + vanilla JS + SVG, НОЛЬ
  внешних URL/CDN/шрифтов; все пользовательские данные проходят ``html.escape()``
  (защита от XSS в отчёте).
* XLSX — валидный OOXML через ``zipfile`` + XML c ``inlineStr``-ячейками; XML
  экранируется и очищается от недопустимых в XML 1.0 управляющих символов;
  защита от Formula Injection (значения на ``= + - @ \\t \\r`` префиксуются ``'``).
* Сбор контекста (граф фактов, методология из audit-логов) — строго
  best-effort: недоступная БД графа или отсутствующие логи не роняют экспорт.
"""

from __future__ import annotations

import hashlib
import html
import json
import math
import os
import re
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .common import BASE_DIR
from .redaction import redact_obj, redact_text

# ---------------------------------------------------------------------------
# Каталог сохранения отчётов
# ---------------------------------------------------------------------------

DEFAULT_REPORTS_SUBDIR = "reports"
UPLOADS_ROOT = Path("/opt/data/uploads")


def resolve_reports_dir() -> Path:
    """Каталог отчётов: SCANNER_REPORTS_DIR > /opt/data/uploads/reports > BASE_DIR/reports."""
    env_dir = os.environ.get("SCANNER_REPORTS_DIR", "").strip()
    if env_dir:
        return Path(env_dir)

    candidate = UPLOADS_ROOT / DEFAULT_REPORTS_SUBDIR
    try:
        if UPLOADS_ROOT.exists() and os.access(UPLOADS_ROOT, os.W_OK):
            return candidate
    except OSError:
        pass

    return BASE_DIR / DEFAULT_REPORTS_SUBDIR


_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def sanitize_filename(value: str, *, max_len: int = 96) -> str:
    """Санитизация имени файла: только [A-Za-z0-9._-], без '..' и '/'."""
    text = str(value or "").strip().replace("..", "_")
    text = _SAFE_FILENAME_RE.sub("_", text).strip("._")
    if not text:
        text = "report"
    return text[:max_len]


def report_file_path(
    target: str,
    ext: str,
    *,
    when: datetime | None = None,
    reports_dir: Path | None = None,
) -> Path:
    """``<reports_dir>/YYYY-MM-DD/<safe_target>_<YYYYMMDD_HHMMSS>.<ext>`` (каталог создаётся)."""
    when = when if when is not None else datetime.now(timezone.utc)
    base_dir = Path(reports_dir) if reports_dir is not None else resolve_reports_dir()
    day = when.strftime("%Y-%m-%d")
    stem = f"{sanitize_filename(target)}_{when.strftime('%Y%m%d_%H%M%S')}"
    dest = base_dir / day / f"{stem}.{ext}"
    dest.parent.mkdir(parents=True, exist_ok=True)
    return dest


# ---------------------------------------------------------------------------
# Сбор контекста для отчёта (best-effort, никогда не бросает)
# ---------------------------------------------------------------------------


def _fact_graph_db_path() -> Path:
    return Path(os.environ.get("SCANNER_FACT_GRAPH_DB", "/opt/data/scanner/fact_graph.db"))


def _clamp_limit(value: Any, lo: int, hi: int, default: int) -> int:
    """Безопасный клампинг числового лимита: невалидный ввод → default."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    return max(lo, min(number, hi))


def collect_graph_subgraph(target: str, limit: int = 200, depth: int = 2, db_path: Path | None = None) -> dict:
    """Узлы и рёбра fact_graph.db вокруг ``target`` (точное совпадение или подстрока).

    PR-12 polish: обход на ``depth`` хохов (по умолчанию 2) — после 1-го хопа
    (seed → сосед) собираются и рёбра 2-го хопа (например ``domain → ip → port``),
    с дедупликацией по relation_id / id узла и соблюдением ``limit``.

    Строго best-effort: недоступная/повреждённая БД → ``{"nodes": [], "edges": [], "error": ...}``.
    """
    result: dict = {"nodes": [], "edges": [], "target": str(target or ""), "error": None}
    limit = _clamp_limit(limit, 1, 200, 200)
    norm_target = str(target or "").strip().lower().rstrip(".")
    if not norm_target:
        return result

    db_file = Path(db_path) if db_path is not None else _fact_graph_db_path()
    conn: sqlite3.Connection | None = None
    try:
        if not db_file.exists():
            return result
        conn = sqlite3.connect(str(db_file), timeout=5.0)
        conn.row_factory = sqlite3.Row
        # Read-only режим на уровне SQL (как в storage.py — без URI-строк).
        conn.execute("PRAGMA query_only=ON;")

        seed_rows = conn.execute(
            "SELECT * FROM entities WHERE value = ? OR value LIKE ? ORDER BY id LIMIT ?",
            (norm_target, f"%{norm_target}%", limit),
        ).fetchall()
        nodes = [dict(r) for r in seed_rows]
        node_ids = {int(n["id"]) for n in nodes}
        if not node_ids:
            return result

        # Все запросы строго параметризованы (только ?-плейсхолдеры): рёбра
        # собираются по одному узлу за вызов, дедуп по relation_id / id узла.
        # BFS по хопам: hop 1 — соседи seed'а, hop 2 — соседи соседей
        # (domain → ip → port); глубина ограничена depth, выборка — limit.
        edges: list[dict] = []
        seen_edges: set[int] = set()
        frontier: set[int] = set(node_ids)
        # visited — узлы, попавшие в выборку; frontier — узлы текущего хопа,
        # рёбра которых ещё не опрошены (не путать: соседи, добавленные на
        # этом хопе, формируют следующий frontier — именно так работает hop 2).
        visited: set[int] = set(node_ids)
        max_depth = _clamp_limit(depth, 1, 3, 2)

        for _hop in range(max_depth):
            if not frontier or len(edges) >= limit:
                break
            hop_edges: list[sqlite3.Row] = []
            for node_id in sorted(frontier):
                if len(edges) >= limit:
                    break
                hop_edges.extend(
                    conn.execute(
                        "SELECT r.id AS relation_id, r.rel_type, r.source_tool, r.confidence, "
                        "r.first_seen, r.last_seen, r.seen_count, "
                        "r.src_id, r.dst_id, "
                        "s.kind AS src_kind, s.value AS src_value, "
                        "d.kind AS dst_kind, d.value AS dst_value "
                        "FROM relations r "
                        "JOIN entities s ON s.id = r.src_id "
                        "JOIN entities d ON d.id = r.dst_id "
                        "WHERE r.src_id = ? OR r.dst_id = ? ORDER BY r.id",
                        (node_id, node_id),
                    ).fetchall()
                )

            new_neighbors: set[int] = set()
            for row in hop_edges:
                relation_id = int(row["relation_id"])
                if relation_id in seen_edges or len(edges) >= limit:
                    continue
                seen_edges.add(relation_id)
                edges.append(
                    {
                        "id": relation_id,
                        "src": {"id": int(row["src_id"]), "kind": row["src_kind"], "value": row["src_value"]},
                        "rel_type": row["rel_type"],
                        "dst": {"id": int(row["dst_id"]), "kind": row["dst_kind"], "value": row["dst_value"]},
                        "source_tool": row["source_tool"],
                        "confidence": row["confidence"],
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                        "seen_count": int(row["seen_count"]),
                    }
                )
                for key in ("src_id", "dst_id"):
                    neighbor = int(row[key])
                    if neighbor not in visited:
                        new_neighbors.add(neighbor)

            # Подтягиваем узлы нового хопа, чтобы рёбра были замкнуты в выборке.
            for neighbor in sorted(new_neighbors):
                if len(nodes) >= limit:
                    break
                neighbor_row = conn.execute("SELECT * FROM entities WHERE id = ?", (neighbor,)).fetchone()
                if neighbor_row is not None:
                    nodes.append(dict(neighbor_row))
                visited.add(neighbor)
            frontier = new_neighbors

        result["nodes"] = redact_obj(nodes)[:limit]
        result["edges"] = redact_obj(edges)[:limit]
        return result
    except Exception as exc:  # noqa: BLE001 — секция графа строго best-effort
        result["error"] = f"fact_graph unavailable: {exc}"
        return {"nodes": [], "edges": [], "target": str(target or ""), "error": result["error"]}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def _audit_log_paths() -> list[Path]:
    """audit.jsonl (wrappers/common) и mcp_audit.jsonl (scanner_mcp/audit) — best-effort."""
    from .common import LOG_FILE  # audit.jsonl

    data_dir = BASE_DIR
    candidates = [
        LOG_FILE,
        data_dir / "logs" / "audit.jsonl",
        Path(os.environ.get("SCANNER_MCP_AUDIT_LOG", str(data_dir / "logs" / "mcp_audit.jsonl"))),
    ]
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        if path not in seen:
            seen.add(path)
            unique.append(path)
    return unique


def collect_methodology(target: str, limit: int = 50) -> list[dict]:
    """Последние audit-записи, относящиеся к ``target``, после redact_obj/redact_text.

    Строго best-effort: отсутствующие/недоступные логи → ``[]``.
    """
    norm_target = str(target or "").strip().lower().rstrip(".")
    limit = _clamp_limit(limit, 1, 50, 50)
    if not norm_target:
        return []

    matched: list[dict] = []
    for log_path in _audit_log_paths():
        try:
            if not log_path.exists():
                continue
            lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        # Проходим с конца: нужны ПОСЛЕДНИЕ записи, а не первые по файлу.
        for line in reversed(lines[-5000:]):
            line = line.strip()
            if not line or norm_target not in line.lower():
                continue
            try:
                entry = json.loads(line)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
            if not isinstance(entry, dict):
                continue
            matched.append(redact_obj(entry))
            if len(matched) >= limit:
                return matched
    return matched


# ---------------------------------------------------------------------------
# HTML-экспорт (standalone, zero external references)
# ---------------------------------------------------------------------------


def _esc(value: Any) -> str:
    """html.escape для любого скалярного значения (None → '')."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _svg_fact_graph(graph: dict) -> str:
    """Inline SVG-визуализация графа (radial layout вокруг первого узла)."""
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    if not nodes:
        return '<p class="muted">No fact graph nodes available for this target.</p>'

    width, height = 900, 520
    cx, cy = width / 2.0, height / 2.0
    center_id = nodes[0].get("id")
    positions: dict[Any, tuple[float, float]] = {}
    radius = min(width, height) / 2.0 - 90
    positions[center_id] = (cx, cy)
    others = nodes[1:]
    n_others = len(others)
    if n_others == 1:
        # Один сосед — сверху, чтобы не лежать на одной горизонтали с длинной подписью.
        angles = [-math.pi / 2]
    elif n_others == 2:
        # Два соседа — треугольником (150° и 30°), чтобы 3 узла не были коллинеарны.
        angles = [math.radians(150), math.radians(30)]
    else:
        angles = [2 * math.pi * index / n_others - math.pi / 2 for index in range(n_others)]
    for index, node in enumerate(others):
        angle = angles[index]
        ring = radius * (0.55 + 0.45 * ((index % 2) + 1) / 2.0)
        positions[node.get("id")] = (cx + ring * math.cos(angle), cy + ring * math.sin(angle))

    parts: list[str] = [
        f'<svg viewBox="0 0 {width} {height}" role="img" aria-label="Fact graph" class="graph-svg">',
        '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 0 L 10 5 L 0 10 z" fill="#6e7681"/></marker></defs>',
    ]
    for edge in edges:
        src_id = (edge.get("src") or {}).get("id")
        dst_id = (edge.get("dst") or {}).get("id")
        src_pos = positions.get(src_id)
        dst_pos = positions.get(dst_id)
        if not src_pos or not dst_pos:
            continue
        # Укорачиваем конец линии на радиус целевого узла (+4), чтобы стрелка
        # упиралась в границу кружка, а не в его центр.
        dx, dy = dst_pos[0] - src_pos[0], dst_pos[1] - src_pos[1]
        dist = math.hypot(dx, dy)
        x2, y2 = dst_pos
        if dist > 0:
            trim = (14 if dst_id == center_id else 9) + 4
            x2, y2 = dst_pos[0] - dx / dist * trim, dst_pos[1] - dy / dist * trim
        parts.append(
            f'<line x1="{src_pos[0]:.1f}" y1="{src_pos[1]:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
            f'class="graph-edge" marker-end="url(#arrow)"><title>{_esc(edge.get("rel_type"))}</title></line>'
        )
    for node in nodes:
        pos = positions.get(node.get("id"))
        if not pos:
            continue
        x, y = pos
        is_center = node.get("id") == center_id
        label = f"{node.get('kind')}: {node.get('value')}"
        # Клип длинных подписей, чтобы SVG не разъезжался.
        shown = label if len(label) <= 34 else label[:31] + "..."
        cls = "graph-node graph-node-center" if is_center else "graph-node"
        label_y = 28 if is_center else 22
        parts.append(
            f'<g class="{cls}" transform="translate({x:.1f},{y:.1f})">'
            f'<circle r="{14 if is_center else 9}"></circle>'
            f'<text text-anchor="middle" x="0" y="{label_y}">{_esc(shown)}</text></g>'
        )
    parts.append("</svg>")
    return "".join(parts)


_HTML_STYLE = """
:root { color-scheme: dark; }
* { box-sizing: border-box; }
body { margin: 0; background: #0d1117; color: #e6edf3; font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 1100px; margin: 0 auto; padding: 24px; }
h1 { font-size: 1.6em; margin: 0 0 4px; }
h2 { font-size: 1.2em; border-bottom: 1px solid #30363d; padding-bottom: 6px; margin-top: 32px; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 12px; background: #21262d; border: 1px solid #30363d; font-size: 0.85em; margin-right: 6px; }
.muted { color: #8b949e; }
table { border-collapse: collapse; width: 100%; margin-top: 8px; }
th, td { text-align: left; padding: 6px 10px; border-bottom: 1px solid #21262d; font-size: 0.9em; vertical-align: top; word-break: break-word; }
th { color: #8b949e; font-weight: 600; white-space: nowrap; }
pre.json { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 12px; overflow-x: auto; font-size: 0.85em; }
.graph-svg { width: 100%; height: auto; background: #161b22; border: 1px solid #30363d; border-radius: 6px; }
.graph-edge { stroke: #6e7681; stroke-width: 1.2; }
.graph-node circle { fill: #388bfd; stroke: #1f6feb; }
.graph-node-center circle { fill: #f0883e; stroke: #bd561d; }
.graph-node text { fill: #e6edf3; font-size: 11px; }
.methodology-table th { white-space: nowrap; }
.methodology-table td:nth-child(1), .methodology-table td:nth-child(2), .methodology-table td:nth-child(3) { white-space: nowrap; width: 1%; }
.methodology-table td:nth-child(4) { word-break: break-word; overflow-wrap: anywhere; }
.findings-table td:nth-child(1), .findings-table td:nth-child(2) { white-space: nowrap; width: 1%; }
.sev-critical, .sev-high { color: #f85149; }
.sev-medium { color: #d29922; }
.sev-low, .sev-info { color: #8b949e; }
footer { margin-top: 40px; padding-top: 12px; border-top: 1px solid #21262d; color: #8b949e; font-size: 0.8em; }
"""

_HTML_SCRIPT = """
function toggleSection(id) {
  var el = document.getElementById(id);
  if (!el) { return; }
  el.style.display = el.style.display === 'none' ? '' : 'none';
}
function filterTable(inputId, tableId) {
  var q = (document.getElementById(inputId).value || '').toLowerCase();
  var rows = document.getElementById(tableId).querySelectorAll('tbody tr');
  rows.forEach(function (row) {
    row.style.display = row.textContent.toLowerCase().indexOf(q) === -1 ? 'none' : '';
  });
}
document.querySelectorAll('table[data-filterable] tbody tr').forEach(function (row) {
  row.style.cursor = 'pointer';
  row.addEventListener('click', function () {
    row.classList.toggle('expanded');
  });
});
"""


def render_html_report(
    report_data: dict, graph: dict, methodology: list[dict], rule_findings: list[dict] | None = None
) -> str:
    """Полностью автономный HTML5-отчёт (dark-mode, inline CSS/JS/SVG, ноль внешних URL).

    ``rule_findings`` — опционально (обратная совместимость при вызове с 3 аргументами).
    """
    report_data = report_data if isinstance(report_data, dict) else {}
    graph = graph if isinstance(graph, dict) else {}
    methodology = methodology if isinstance(methodology, list) else []
    rule_findings = rule_findings if isinstance(rule_findings, list) else []

    asset = report_data.get("asset") or {}
    generated_at = report_data.get("generated_at") or ""
    events = report_data.get("events") or []
    event_counts = report_data.get("event_counts") or {}
    snapshots = report_data.get("latest_snapshots") or []

    head = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>Asset Report: {_esc(asset.get('value'))}</title>",
        f"<style>{_HTML_STYLE}</style>",
        "</head>",
        "<body>",
        "<main>",
    ]

    # --- Header ------------------------------------------------------------
    head.append(f"<h1>Asset Report: {_esc(asset.get('value'))}</h1>")
    head.append("<div>")
    head.append(f'<span class="badge">type: {_esc(asset.get("asset_type"))}</span>')
    head.append(f'<span class="badge">ownership: {_esc(asset.get("ownership"))}</span>')
    head.append(f'<span class="badge">lifecycle: {_esc(asset.get("lifecycle"))}</span>')
    head.append(f'<span class="badge">asset_id: {_esc(asset.get("id"))}</span>')
    head.append(f'<span class="badge">generated: {_esc(generated_at)}</span>')
    head.append("</div>")

    # --- Summary & Latest Snapshot ------------------------------------------
    head.append("<h2>Summary &amp; Latest Snapshot</h2>")
    head.append("<table><tbody>")
    head.append(f"<tr><th>notes</th><td>{_esc(asset.get('notes'))}</td></tr>")
    head.append(f"<tr><th>first_seen</th><td>{_esc(asset.get('first_seen'))}</td></tr>")
    head.append(f"<tr><th>last_seen</th><td>{_esc(asset.get('last_seen'))}</td></tr>")
    head.append("</tbody></table>")
    if snapshots:
        for snap in snapshots:
            head.append(
                f"<h3>{_esc(snap.get('source_tool'))} "
                f'<span class="muted">(snapshot_id={_esc(snap.get("snapshot_id"))}, taken_at={_esc(snap.get("taken_at"))})</span></h3>'
            )
            data = snap.get("data")
            head.append(
                f'<pre class="json">{_esc(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True, default=str))}</pre>'
            )
    else:
        head.append('<p class="muted">No snapshots recorded.</p>')

    # --- Rule Findings (движок правил storage.graph_rules) --------------------
    head.append("<h2>Rule Findings</h2>")
    if rule_findings:
        head.append(
            '<table class="findings-table"><thead><tr><th>severity</th><th>rule_id</th><th>title</th>'
            "<th>matched_entities</th><th>description</th></tr></thead><tbody>"
        )
        for finding in rule_findings:
            severity = _esc(finding.get("severity"))
            severity_class = html.escape(str(finding.get("severity") or "").lower(), quote=True)
            head.append(
                f'<tr><td class="sev-{severity_class}">{severity}</td>'
                f"<td>{_esc(finding.get('rule_id'))}</td>"
                f"<td>{_esc(finding.get('title'))}</td>"
                f"<td>{_esc(_finding_entities_text(finding.get('matched_entities')))}</td>"
                f"<td>{_esc(finding.get('description'))}</td></tr>"
            )
        head.append("</tbody></table>")
    else:
        head.append('<p class="muted">No rule findings triggered.</p>')

    # --- Events / Delta -------------------------------------------------------
    head.append(
        f"<h2>Events / Delta</h2>"
        f'<p class="muted">showing {len(events)}; unacknowledged={_esc(event_counts.get("unacknowledged"))}, '
        f"total={_esc(event_counts.get('total'))}</p>"
    )
    if events:
        head.append(
            '<input type="search" id="events-filter" placeholder="Filter events..." oninput="filterTable(\'events-filter\',\'events-table\')">'
        )
        head.append(
            '<table id="events-table" data-filterable><thead><tr><th>id</th><th>severity</th><th>type</th><th>summary</th><th>acknowledged</th><th>created_at</th></tr></thead><tbody>'
        )
        for ev in events:
            severity = _esc(ev.get("severity"))
            head.append(
                f"<tr><td>{_esc(ev.get('id'))}</td>"
                f'<td class="sev-{html.escape(str(ev.get("severity") or "").lower(), quote=True)}">{severity}</td>'
                f"<td>{_esc(ev.get('event_type'))}</td>"
                f"<td>{_esc(ev.get('summary'))}</td>"
                f"<td>{_esc('ack' if ev.get('acknowledged') else 'unack')}</td>"
                f"<td>{_esc(ev.get('created_at'))}</td></tr>"
            )
        head.append("</tbody></table>")
    else:
        head.append('<p class="muted">No events.</p>')

    # --- Interactive Fact Graph -----------------------------------------------
    head.append("<h2>Interactive Fact Graph</h2>")
    if graph.get("error"):
        head.append(f'<p class="muted">{_esc(graph.get("error"))}</p>')
    head.append(_svg_fact_graph(graph))
    if graph.get("edges"):
        head.append("<h3>Edges</h3>")
        head.append(
            "<table><thead><tr><th>src</th><th>rel</th><th>dst</th><th>confidence</th><th>seen</th><th>source_tool</th></tr></thead><tbody>"
        )
        for edge in graph.get("edges") or []:
            src = edge.get("src") or {}
            dst = edge.get("dst") or {}
            head.append(
                f"<tr><td>{_esc(src.get('kind'))}: {_esc(src.get('value'))}</td>"
                f"<td>{_esc(edge.get('rel_type'))}</td>"
                f"<td>{_esc(dst.get('kind'))}: {_esc(dst.get('value'))}</td>"
                f"<td>{_esc(edge.get('confidence'))}</td>"
                f"<td>{_esc(edge.get('seen_count'))}</td>"
                f"<td>{_esc(edge.get('source_tool'))}</td></tr>"
            )
        head.append("</tbody></table>")

    # --- Methodology ------------------------------------------------------------
    head.append("<h2>Methodology</h2>")
    if methodology:
        head.append('<p class="muted">Tool calls from audit logs related to this target (redacted).</p>')
        head.append(
            '<table class="methodology-table"><thead><tr><th>ts_utc</th><th>tool</th><th>status</th><th>args</th></tr></thead><tbody>'
        )
        for entry in methodology:
            # audit.jsonl пишет time/event, mcp_audit.jsonl — ts_utc/status: оба варианта вёрстываем.
            ts_value = entry.get("ts_utc") or entry.get("time") or ""
            status_value = entry.get("status") or entry.get("event") or ""
            head.append(
                f"<tr><td>{_esc(ts_value)}</td>"
                f"<td>{_esc(entry.get('tool'))}</td>"
                f"<td>{_esc(status_value)}</td>"
                f"<td>{_esc(entry.get('args_summary') or entry.get('args') or '')}</td></tr>"
            )
        head.append("</tbody></table>")
    else:
        head.append('<p class="muted">No audit records found for this target.</p>')

    head.append(
        f"<footer>Generated {generated_at} &middot; veil-recon scanner &middot; PR-12 standalone report</footer>"
    )
    head.append("</main>")
    head.append(f"<script>{_HTML_SCRIPT}</script>")
    head.append("</body>")
    head.append("</html>")
    return "\n".join(head)


# ---------------------------------------------------------------------------
# XLSX-экспорт (zero-dependency OOXML)
# ---------------------------------------------------------------------------

# Управляющие символы, недопустимые в XML 1.0 (кроме \t \n \r, которые
# допустимы в content, но для ячеек надёжнее вырезать \x0b \x0c тоже).
_XML_ILLEGAL_CHARS_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f]")

# Символы, запускающие formula injection в Excel/LibreOffice.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

_XL_CONTENT_TYPES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet3.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet4.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/worksheets/sheet5.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>"""

_XL_RELS = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"""

_XL_STYLES = """<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
<borders count="1"><border/></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>
</styleSheet>"""


def _xlsx_workbook_xml(sheet_names: list[str]) -> str:
    sheets = "".join(
        f'<sheet name="{_xml_escape_text(name)}" sheetId="{index + 1}" r:id="rId{index + 1}"/>'
        for index, name in enumerate(sheet_names)
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<sheets>{sheets}</sheets></workbook>"
    )


def _xlsx_workbook_rels(sheet_count: int) -> str:
    rels = "".join(
        f'<Relationship Id="rId{i + 1}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        f'Target="worksheets/sheet{i + 1}.xml"/>'
        for i in range(sheet_count)
    )
    # Без обязательной связи на styles.xml Excel ругается на «repairable» файл.
    # rId{sheet_count + 1} не пересекается с рИд листов rId1..rId{sheet_count}.
    styles_rel = (
        f'<Relationship Id="rId{sheet_count + 1}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f"{rels}{styles_rel}</Relationships>"
    )


def _xml_escape_text(text: str) -> str:
    """XML 1.0 escape: недопустимые управляющие символы вырезаются, спецсимволы экранируются."""
    cleaned = _XML_ILLEGAL_CHARS_RE.sub("", str(text))
    return cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _col_letter(index: int) -> str:
    """0-based индекс колонки → буква (0 → A, 27 → AB)."""
    letters = ""
    index += 1
    while index > 0:
        index, rem = divmod(index - 1, 26)
        letters = chr(ord("A") + rem) + letters
    return letters


def _protect_formula(value: str) -> str:
    """Excel Formula Injection guard: строки на = + - @ \\t \\r префиксуются апострофом."""
    if value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def _cell_xml(ref: str, value: Any, *, header: bool = False) -> str:
    """Одна inlineStr-ячейка (style 1 — жирный заголовок, 0 — обычная)."""
    if value is None:
        text = ""
    elif isinstance(value, bool):
        text = str(value)
    elif isinstance(value, (int, float)):
        # Числовые значения не трогаем formula-guard'ом (числа не исполняются).
        style = "1" if header else "0"
        return f'<c r="{ref}" s="{style}"><v>{value}</v></c>'
    else:
        text = _protect_formula(str(value))
    escaped = _xml_escape_text(text)
    style = "1" if header else "0"
    return f'<c r="{ref}" s="{style}" t="inlineStr"><is><t>{escaped}</t></is></c>'


def _cols_xml(rows: list[list[Any]]) -> str:
    """Блок <cols>: автоширина по максимальному значению колонки (по строке до \n)."""
    col_count = max((len(row) for row in rows), default=0)
    if not col_count:
        return ""
    cols: list[str] = []
    for col_index in range(col_count):
        max_len = 0
        for row in rows:
            if col_index >= len(row):
                continue
            value = row[col_index]
            text = "" if value is None else (value if isinstance(value, str) else str(value))
            max_len = max(max_len, len(text.split("\n", 1)[0]))
        width = min(80, max(12, max_len + 4))
        cols.append(f'<col min="{col_index + 1}" max="{col_index + 1}" width="{width}" customWidth="1"/>')
    return "<cols>" + "".join(cols) + "</cols>"


def _sheet_xml(rows: list[list[Any]], *, header_row: bool = True) -> str:
    parts: list[str] = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        _cols_xml(rows),
        "<sheetData>",
    ]
    for row_index, row in enumerate(rows):
        header = header_row and row_index == 0
        cells = "".join(
            _cell_xml(f"{_col_letter(col_index)}{row_index + 1}", value, header=header)
            for col_index, value in enumerate(row)
        )
        parts.append(f'<row r="{row_index + 1}">{cells}</row>')
    parts.append("</sheetData></worksheet>")
    return "".join(parts)


def _xlsx_toc_rows(sheets: list[tuple[str, str, int]]) -> list[list[Any]]:
    rows: list[list[Any]] = [["Sheet", "Description", "Rows"]]
    for name, description, count in sheets:
        rows.append([name, description, count])
    return rows


def _xlsx_summary_rows(report_data: dict, rule_findings: list[dict] | None = None) -> list[list[Any]]:
    asset = report_data.get("asset") or {}
    event_counts = report_data.get("event_counts") or {}
    rows: list[list[Any]] = [["Field", "Value"]]
    rows.append(["target", asset.get("value")])
    rows.append(["asset_id", asset.get("id")])
    rows.append(["asset_type", asset.get("asset_type")])
    rows.append(["ownership", asset.get("ownership")])
    rows.append(["lifecycle", asset.get("lifecycle")])
    rows.append(["notes", asset.get("notes")])
    rows.append(["first_seen", asset.get("first_seen")])
    rows.append(["last_seen", asset.get("last_seen")])
    rows.append(["generated_at", report_data.get("generated_at")])
    rows.append(["events_total", event_counts.get("total")])
    rows.append(["events_unacknowledged", event_counts.get("unacknowledged")])
    rows.append(["rule_findings_count", len(rule_findings or [])])
    return rows


def _xlsx_events_rows(report_data: dict) -> list[list[Any]]:
    rows: list[list[Any]] = [["id", "severity", "event_type", "summary", "acknowledged", "created_at"]]
    for ev in report_data.get("events") or []:
        rows.append(
            [
                ev.get("id"),
                ev.get("severity"),
                ev.get("event_type"),
                ev.get("summary"),
                "yes" if ev.get("acknowledged") else "no",
                ev.get("created_at"),
            ]
        )
    return rows


def _xlsx_factgraph_rows(graph: dict, rule_findings: list[dict] | None = None) -> list[list[Any]]:
    rows: list[list[Any]] = [["entity_id", "kind", "value", "first_seen", "last_seen"]]
    for node in graph.get("nodes") or []:
        rows.append(
            [node.get("id"), node.get("kind"), node.get("value"), node.get("first_seen"), node.get("last_seen")]
        )
    if graph.get("nodes"):
        rows.append([])
        rows.append(
            ["src_id", "src_value", "rel_type", "dst_id", "dst_value", "confidence", "seen_count", "source_tool"]
        )
        for edge in graph.get("edges") or []:
            src = edge.get("src") or {}
            dst = edge.get("dst") or {}
            rows.append(
                [
                    src.get("id"),
                    src.get("value"),
                    edge.get("rel_type"),
                    dst.get("id"),
                    dst.get("value"),
                    edge.get("confidence"),
                    edge.get("seen_count"),
                    edge.get("source_tool"),
                ]
            )
    if rule_findings:
        rows.append([])
        rows.append(["rule_id", "severity", "title", "matched_entities", "description"])
        for finding in rule_findings:
            rows.append(
                [
                    finding.get("rule_id"),
                    finding.get("severity"),
                    finding.get("title"),
                    _finding_entities_text(finding.get("matched_entities")),
                    finding.get("description"),
                ]
            )
    return rows


def _xlsx_raw_rows(report_data: dict, methodology: list[dict]) -> list[list[Any]]:
    rows: list[list[Any]] = [["artifact", "content"]]
    for snap in report_data.get("latest_snapshots") or []:
        rows.append(
            [
                f"snapshot:{snap.get('source_tool')}#{snap.get('snapshot_id')}",
                json.dumps(snap.get("data") or {}, ensure_ascii=False, sort_keys=True, default=str),
            ]
        )
    for index, entry in enumerate(methodology):
        rows.append([f"methodology:{index}", json.dumps(entry, ensure_ascii=False, sort_keys=True, default=str)])
    return rows


def collect_rule_findings(target: str, limit: int = 100, db_path: Path | None = None) -> list[dict]:
    """Прогон детерминированного движка правил (``storage.graph_rules``) по target.

    Возвращает находки после ``redact_obj``. Строго best-effort: отсутствующая/
    битая БД, ошибка импорта или битый YAML правил → ``[]``, экспорт не роняется.
    """
    norm_target = str(target or "").strip()
    if not norm_target:
        return []
    limit = _clamp_limit(limit, 1, 1000, 100)
    try:
        from storage import graph_rules

        res = graph_rules.evaluate_rules(
            target=norm_target,
            db_path=db_path if db_path is not None else _fact_graph_db_path(),
            limit=limit,
        )
        return redact_obj(res.get("findings") or [])
    except Exception:  # noqa: BLE001 — best-effort: любой сбой движка правил не роняет отчёт.
        return []


def _finding_entities_text(matched: Any) -> str:
    """Компактное представление ``matched_entities``: ``kind: value, ...``."""
    if not isinstance(matched, list):
        return ""
    return ", ".join(f"{entity.get('kind')}: {entity.get('value')}" for entity in matched if isinstance(entity, dict))


SHEET_DEFS = (
    ("TOC", "Оглавление: вкладки, описания, число строк"),
    ("Summary", "Метаданные актива: ownership, lifecycle, notes, даты"),
    ("Events", "Журнал событий/дельта по активу"),
    ("FactGraph", "Узлы и связи из fact_graph.db"),
    ("RawArtifacts", "Редактированный JSON снапшотов + методология аудита"),
)


def write_xlsx_report(
    dest_path: Path, report_data: dict, graph: dict, methodology: list[dict], rule_findings: list[dict] | None = None
) -> dict:
    """Генерирует валидный 5-листовой .xlsx (zipfile + XML, inlineStr) в ``dest_path``."""
    report_data = report_data if isinstance(report_data, dict) else {}
    graph = graph if isinstance(graph, dict) else {}
    methodology = methodology if isinstance(methodology, list) else []
    rule_findings = rule_findings if isinstance(rule_findings, list) else []

    events_rows = _xlsx_events_rows(report_data)
    graph_rows = _xlsx_factgraph_rows(graph, rule_findings)
    raw_rows = _xlsx_raw_rows(report_data, methodology)
    summary_rows = _xlsx_summary_rows(report_data, rule_findings)
    content_rows = [summary_rows, events_rows, graph_rows, raw_rows]
    toc_rows = _xlsx_toc_rows(
        [(name, desc, len(rows)) for (name, desc), rows in zip(SHEET_DEFS[1:], content_rows, strict=True)]
    )
    sheet_rows: list[list[list[Any]]] = [toc_rows, *content_rows]

    dest_path = Path(dest_path)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _XL_CONTENT_TYPES)
        zf.writestr("_rels/.rels", _XL_RELS)
        zf.writestr("xl/workbook.xml", _xlsx_workbook_xml([name for name, _ in SHEET_DEFS]))
        zf.writestr("xl/_rels/workbook.xml.rels", _xlsx_workbook_rels(len(SHEET_DEFS)))
        zf.writestr("xl/styles.xml", _XL_STYLES)
        for index, rows in enumerate(sheet_rows, start=1):
            zf.writestr(f"xl/worksheets/sheet{index}.xml", _sheet_xml(rows))

    return {
        "sheets": [name for name, _ in SHEET_DEFS],
        "sheet_files": [f"xl/worksheets/sheet{index}.xml" for index in range(1, len(SHEET_DEFS) + 1)],
        "row_counts": {name: len(rows) for (name, _), rows in zip(SHEET_DEFS, sheet_rows, strict=True)},
    }


# ---------------------------------------------------------------------------
# Публичная точка входа
# ---------------------------------------------------------------------------


def export_file_report(
    report_data: dict,
    fmt: str,
    *,
    reports_dir: Path | None = None,
    graph: dict | None = None,
    methodology: list[dict] | None = None,
    rule_findings: list[dict] | None = None,
) -> dict:
    """Пишет standalone-отчёт (html|xlsx) на диск и возвращает метаданные файла.

    ``graph`` / ``methodology`` / ``rule_findings`` можно передать явно; иначе
    собираются best-effort по target из fact_graph.db, audit-логов и движка правил.
    """
    fmt = str(fmt or "").strip().lower()
    if fmt not in {"html", "xlsx"}:
        raise ValueError(f"Unsupported file format '{fmt}'. Allowed: ['html', 'xlsx']")

    asset = (report_data or {}).get("asset") or {}
    target = str(asset.get("value") or "report")
    graph = graph if isinstance(graph, dict) else collect_graph_subgraph(target)
    methodology = methodology if isinstance(methodology, list) else collect_methodology(target)
    rule_findings = rule_findings if isinstance(rule_findings, list) else collect_rule_findings(target)

    common: dict[str, Any] = {
        "status": "success",
        "format": fmt,
        "target": target,
        "graph_nodes": len(graph.get("nodes") or []),
        "graph_edges": len(graph.get("edges") or []),
        "rule_findings_count": len(rule_findings),
    }

    if fmt == "html":
        content = render_html_report(report_data, graph, methodology, rule_findings)
        dest = report_file_path(target, "html", reports_dir=reports_dir)
        payload = content.encode("utf-8")
        dest.write_bytes(payload)
        return {
            **common,
            "file_path": str(dest),
            "size_bytes": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
        }

    dest = report_file_path(target, "xlsx", reports_dir=reports_dir)
    info = write_xlsx_report(dest, report_data, graph, methodology, rule_findings)
    payload = dest.read_bytes()
    return {
        **common,
        "file_path": str(dest),
        "size_bytes": len(payload),
        "sha256": hashlib.sha256(payload).hexdigest(),
        **info,
    }


__all__ = [
    "collect_graph_subgraph",
    "collect_methodology",
    "collect_rule_findings",
    "export_file_report",
    "render_html_report",
    "redact_text",
    "report_file_path",
    "resolve_reports_dir",
    "sanitize_filename",
    "write_xlsx_report",
]
