#!/usr/bin/env python3
"""SQLite persistence layer for EASM asset lifecycle, snapshots, deterministic diffing, and API TTL cache."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

from .common import BASE_DIR

DB_PATH = BASE_DIR / "assets.db"

VALID_ASSET_TYPES = {"domain", "subdomain", "ip", "url", "dns_record"}
VALID_OWNERSHIP = {"verified", "observed", "ignored"}
VALID_LIFECYCLE = {"active", "superseded", "archived"}

SENSITIVE_PORTS = {
    21, 22, 23, 25, 110, 135, 139, 143, 389, 445, 636, 873,
    1433, 1521, 2049, 2375, 2376, 2379, 2380, 3306, 3389,
    5432, 5672, 5900, 5984, 6379, 6443, 8200, 9000, 9090,
    9200, 9300, 10250, 11211, 15672, 27017, 27018,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(db_path: Path = DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: Path = DB_PATH) -> None:
    """Create tables and indexes if they do not exist."""
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL UNIQUE,
                asset_type TEXT NOT NULL DEFAULT 'domain',
                ownership TEXT NOT NULL DEFAULT 'observed',
                lifecycle TEXT NOT NULL DEFAULT 'active',
                notes TEXT DEFAULT '',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_assets_lifecycle_ownership
                ON assets(lifecycle, ownership);

            CREATE TABLE IF NOT EXISTS snapshots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL,
                source_tool TEXT NOT NULL,
                data_hash TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_snapshots_asset_tool_time
                ON snapshots(asset_id, source_tool, id DESC);

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER NOT NULL,
                snapshot_id INTEGER,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'info',
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE,
                FOREIGN KEY (snapshot_id) REFERENCES snapshots(id) ON DELETE SET NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_asset_ack
                ON events(asset_id, acknowledged, id DESC);

            CREATE TABLE IF NOT EXISTS api_cache (
                cache_key TEXT PRIMARY KEY,
                service TEXT NOT NULL,
                target TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_api_cache_expires
                ON api_cache(expires_at);
            """
        )


# ============================================================
# API TTL Cache
# ============================================================


def get_cached_response(
    service: str,
    cache_key: str,
    db_path: Path = DB_PATH,
) -> dict[str, Any] | None:
    """Return cached API response dict if present and not expired, otherwise None."""
    init_db(db_path)
    now_ts = time.time()
    full_key = f"{service.strip().lower()}:{cache_key.strip().lower()}"

    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT response_json, created_at, expires_at FROM api_cache WHERE cache_key = ?",
            (full_key,),
        ).fetchone()

        if row is None:
            return None

        if float(row["expires_at"]) <= now_ts:
            conn.execute("DELETE FROM api_cache WHERE cache_key = ?", (full_key,))
            return None

        try:
            payload = json.loads(row["response_json"])
            if isinstance(payload, dict):
                payload["cached"] = True
                payload["cache_age_seconds"] = round(now_ts - float(row["created_at"]), 1)
                payload["cache_ttl_remaining"] = round(float(row["expires_at"]) - now_ts, 1)
                return payload
        except Exception:
            return None

    return None


def set_cached_response(
    service: str,
    cache_key: str,
    target: str,
    payload: dict[str, Any],
    ttl_seconds: int,
    db_path: Path = DB_PATH,
) -> None:
    """Store successful API response in SQLite cache with TTL."""
    if ttl_seconds <= 0 or not isinstance(payload, dict):
        return

    init_db(db_path)
    now_ts = time.time()
    expires_at = now_ts + float(ttl_seconds)
    full_key = f"{service.strip().lower()}:{cache_key.strip().lower()}"

    clean_payload = dict(payload)
    clean_payload.pop("cached", None)
    clean_payload.pop("cache_age_seconds", None)
    clean_payload.pop("cache_ttl_remaining", None)

    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO api_cache (cache_key, service, target, response_json, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                response_json = excluded.response_json,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at
            """,
            (
                full_key,
                service.strip().lower(),
                target.strip().lower(),
                json.dumps(clean_payload, ensure_ascii=False),
                now_ts,
                expires_at,
            ),
        )
        conn.execute("DELETE FROM api_cache WHERE expires_at <= ?", (now_ts,))


# ============================================================
# Asset Inventory & Lifecycle
# ============================================================


def infer_asset_type(target: str) -> str:
    t = target.strip().lower()
    if t.startswith(("http://", "https://")):
        return "url"
    if t.startswith("_"):
        return "dns_record"
    parts = t.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return "ip"
    if ":" in t:
        return "ip"
    if len(parts) >= 3:
        return "subdomain"
    return "domain"


def upsert_asset(
    target: str,
    asset_type: str | None = None,
    ownership: str | None = None,
    lifecycle: str | None = None,
    notes: str | None = None,
    db_path: Path = DB_PATH,
    preserve_existing: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Insert or update an asset. Returns (asset_dict, is_new)."""
    init_db(db_path)
    norm_target = target.strip().lower().rstrip(".")
    if not norm_target:
        raise ValueError("Target cannot be empty")

    if asset_type and asset_type not in VALID_ASSET_TYPES:
        raise ValueError(f"Invalid asset_type '{asset_type}'. Allowed: {sorted(VALID_ASSET_TYPES)}")
    if ownership and ownership not in VALID_OWNERSHIP:
        raise ValueError(f"Invalid ownership '{ownership}'. Allowed: {sorted(VALID_OWNERSHIP)}")
    if lifecycle and lifecycle not in VALID_LIFECYCLE:
        raise ValueError(f"Invalid lifecycle '{lifecycle}'. Allowed: {sorted(VALID_LIFECYCLE)}")

    now = _now_iso()
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM assets WHERE target = ?",
            (norm_target,),
        ).fetchone()

        if row is None:
            resolved_type = asset_type or infer_asset_type(norm_target)
            resolved_own = ownership or "observed"
            resolved_life = lifecycle or "active"
            resolved_notes = notes or ""

            cur = conn.execute(
                """
                INSERT INTO assets (target, asset_type, ownership, lifecycle, notes, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    norm_target,
                    resolved_type,
                    resolved_own,
                    resolved_life,
                    resolved_notes,
                    now,
                    now,
                ),
            )
            asset_id = cur.lastrowid
            new_row = conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)).fetchone()
            return dict(new_row), True

        updates = ["last_seen = ?"]
        params: list[Any] = [now]

        if not preserve_existing:
            if asset_type:
                updates.append("asset_type = ?")
                params.append(asset_type)
            if ownership:
                updates.append("ownership = ?")
                params.append(ownership)
            if lifecycle:
                updates.append("lifecycle = ?")
                params.append(lifecycle)
            if notes is not None:
                updates.append("notes = ?")
                params.append(notes)

        params.append(row["id"])
        conn.execute(
            f"UPDATE assets SET {', '.join(updates)} WHERE id = ?",
            params,
        )
        updated_row = conn.execute("SELECT * FROM assets WHERE id = ?", (row["id"],)).fetchone()
        return dict(updated_row), False


def get_asset(target: str, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    init_db(db_path)
    norm_target = target.strip().lower().rstrip(".")
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM assets WHERE target = ?", (norm_target,)).fetchone()
        return dict(row) if row else None


def list_assets(
    ownership: str | None = None,
    lifecycle: str | None = "active",
    limit: int = 100,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if ownership:
        clauses.append("ownership = ?")
        params.append(ownership)
    if lifecycle and lifecycle != "all":
        clauses.append("lifecycle = ?")
        params.append(lifecycle)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(max(1, min(int(limit), 500)))

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"SELECT * FROM assets {where_sql} ORDER BY last_seen DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]


# ============================================================
# Snapshot Normalization & Deterministic Diff Engine
# ============================================================


def normalize_payload(source_tool: str, raw_payload: dict[str, Any]) -> dict[str, Any]:
    """Extract canonical, deterministic state from tool output."""
    base_tool = source_tool.strip().lower().split(":", 1)[0]
    embedded = raw_payload.get("data")
    data: dict[str, Any] = embedded if isinstance(embedded, dict) else raw_payload

    if base_tool == "subfinder":
        subs = data.get("subdomains") or []
        clean_subs = sorted({str(s).strip().lower().rstrip(".") for s in subs if s})
        return {"subdomains": clean_subs}

    if base_tool == "naabu":
        ports = data.get("open_ports") or data.get("ports") or []
        clean_ports = sorted({int(p) for p in ports if str(p).isdigit()})
        return {"open_ports": clean_ports}

    if base_tool == "dnsx":
        records = data.get("records") or []
        normalized_records: dict[str, list[str]] = {}
        for rec in records:
            if not isinstance(rec, dict):
                continue
            for rtype in ("a", "aaaa", "cname", "mx", "txt", "ns", "soa", "ptr"):
                vals = rec.get(rtype)
                if isinstance(vals, list) and vals:
                    existing = set(normalized_records.get(rtype.upper(), []))
                    existing.update(str(v).strip() for v in vals if v)
                    normalized_records[rtype.upper()] = sorted(existing)
        return {"dns_records": normalized_records}

    if base_tool == "doh_dns":
        rtype = str(data.get("type", "TXT")).upper()
        records = sorted({str(r).strip() for r in (data.get("records") or []) if r})
        notes = sorted({str(n).strip() for n in (data.get("notes") or []) if n})
        return {
            "record_type": rtype,
            "records": records,
            "notes": notes,
        }

    if base_tool == "httpx":
        probes = data.get("probes") or []
        endpoints = []
        for p in probes:
            if not isinstance(p, dict):
                continue
            tls_raw = p.get("tls")
            tls_info: dict[str, Any] = tls_raw if isinstance(tls_raw, dict) else {}
            fp_raw = tls_info.get("fingerprint_hash")
            fp_map: dict[str, Any] = fp_raw if isinstance(fp_raw, dict) else {}
            endpoints.append({
                "url": p.get("url", ""),
                "status_code": p.get("status_code"),
                "title": p.get("title", ""),
                "webserver": p.get("webserver", ""),
                "tech": sorted(p.get("tech") or []),
                "tls_subject_cn": tls_info.get("subject_cn"),
                "tls_issuer_org": tls_info.get("issuer_org"),
                "tls_not_after": tls_info.get("not_after"),
                "tls_fingerprint_sha256": fp_map.get("sha256"),
            })
        endpoints.sort(key=lambda x: str(x.get("url", "")))
        return {"endpoints": endpoints}

    return data if isinstance(data, dict) else {"value": data}


def _compute_hash(normalized: dict[str, Any]) -> str:
    canonical = json.dumps(normalized, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _diff_snapshots(
    source_tool: str,
    prev: dict[str, Any],
    curr: dict[str, Any],
) -> list[dict[str, Any]]:
    """Compute structured delta events between previous and current normalized snapshots."""
    base_tool = source_tool.strip().lower().split(":", 1)[0]
    events: list[dict[str, Any]] = []

    if base_tool == "subfinder":
        old_set = set(prev.get("subdomains", []))
        new_set = set(curr.get("subdomains", []))
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)
        if added:
            events.append({
                "event_type": "new_asset",
                "severity": "medium",
                "summary": f"Discovered {len(added)} new subdomain(s): {', '.join(added[:10])}",
                "details": {"added": added, "removed": removed},
            })
        elif removed:
            events.append({
                "event_type": "dns_changed",
                "severity": "info",
                "summary": f"{len(removed)} subdomain(s) no longer observed: {', '.join(removed[:10])}",
                "details": {"added": [], "removed": removed},
            })
        return events

    if base_tool == "naabu":
        old_ports = set(prev.get("open_ports", []))
        new_ports = set(curr.get("open_ports", []))
        opened = sorted(new_ports - old_ports)
        closed = sorted(old_ports - new_ports)

        if opened:
            has_sensitive = any(p in SENSITIVE_PORTS for p in opened)
            events.append({
                "event_type": "port_opened",
                "severity": "high" if has_sensitive else "medium",
                "summary": f"Opened port(s): {', '.join(map(str, opened))}",
                "details": {"opened": opened, "sensitive": [p for p in opened if p in SENSITIVE_PORTS]},
            })
        if closed:
            events.append({
                "event_type": "port_closed",
                "severity": "info",
                "summary": f"Closed port(s): {', '.join(map(str, closed))}",
                "details": {"closed": closed},
            })
        return events

    if base_tool == "dnsx":
        old_dns = prev.get("dns_records", {})
        new_dns = curr.get("dns_records", {})
        all_types = sorted(set(old_dns.keys()) | set(new_dns.keys()))
        changes = {}
        for rtype in all_types:
            if old_dns.get(rtype, []) != new_dns.get(rtype, []):
                changes[rtype] = {
                    "old": old_dns.get(rtype, []),
                    "new": new_dns.get(rtype, []),
                }
        if changes:
            events.append({
                "event_type": "dns_changed",
                "severity": "medium",
                "summary": f"DNS records changed for types: {', '.join(changes.keys())}",
                "details": changes,
            })
        return events

    if base_tool == "doh_dns":
        old_recs = prev.get("records", [])
        new_recs = curr.get("records", [])
        old_notes = " ".join(prev.get("notes", [])).lower()
        new_notes = " ".join(curr.get("notes", [])).lower()

        weakened = (
            ("p=none" in new_notes and "p=none" not in old_notes)
            or ("sp=none" in new_notes and "sp=none" not in old_notes)
            or ("no spf record" in new_notes and "no spf record" not in old_notes)
        )
        if weakened:
            events.append({
                "event_type": "policy_weakened",
                "severity": "high",
                "summary": f"Mail security policy weakened ({curr.get('record_type')})",
                "details": {"old_records": old_recs, "new_records": new_recs, "notes": curr.get("notes", [])},
            })
        elif old_recs != new_recs:
            events.append({
                "event_type": "dns_changed",
                "severity": "low",
                "summary": f"DoH {curr.get('record_type')} records updated",
                "details": {"old_records": old_recs, "new_records": new_recs},
            })
        return events

    if base_tool == "httpx":
        old_map = {e.get("url"): e for e in prev.get("endpoints", [])}
        new_map = {e.get("url"): e for e in curr.get("endpoints", [])}

        for url, ep in new_map.items():
            if url not in old_map:
                events.append({
                    "event_type": "new_asset",
                    "severity": "medium",
                    "summary": f"New HTTP endpoint live: {url} (HTTP {ep.get('status_code')})",
                    "details": ep,
                })
                continue

            old_ep = old_map[url]
            if (
                old_ep.get("tls_fingerprint_sha256") != ep.get("tls_fingerprint_sha256")
                or old_ep.get("tls_not_after") != ep.get("tls_not_after")
            ):
                events.append({
                    "event_type": "tls_changed",
                    "severity": "medium",
                    "summary": f"TLS certificate changed on {url}",
                    "details": {
                        "old_not_after": old_ep.get("tls_not_after"),
                        "new_not_after": ep.get("tls_not_after"),
                        "old_fp": old_ep.get("tls_fingerprint_sha256"),
                        "new_fp": ep.get("tls_fingerprint_sha256"),
                    },
                })

            if old_ep.get("status_code") != ep.get("status_code") or old_ep.get("tech") != ep.get("tech"):
                events.append({
                    "event_type": "http_changed",
                    "severity": "low",
                    "summary": (
                        f"HTTP state changed on {url}: "
                        f"{old_ep.get('status_code')} -> {ep.get('status_code')}"
                    ),
                    "details": {
                        "old_status": old_ep.get("status_code"),
                        "new_status": ep.get("status_code"),
                        "old_tech": old_ep.get("tech"),
                        "new_tech": ep.get("tech"),
                    },
                })
        return events

    events.append({
        "event_type": "state_changed",
        "severity": "info",
        "summary": f"Snapshot state changed for source '{source_tool}'",
        "details": {"prev": prev, "curr": curr},
    })
    return events


def record_snapshot(
    target: str,
    source_tool: str,
    raw_payload: dict[str, Any],
    asset_type: str | None = None,
    ownership: str | None = None,
    db_path: Path = DB_PATH,
) -> dict[str, Any]:
    """Save normalized snapshot, compare with previous snapshot, and emit delta events."""
    if not isinstance(raw_payload, dict):
        raise ValueError("raw_payload must be a dictionary")

    inner_data = raw_payload.get("data")
    inner: dict[str, Any] = inner_data if isinstance(inner_data, dict) else raw_payload
    if raw_payload.get("status") == "error" or inner.get("status") == "error":
        raise ValueError(
            f"Refusing to record snapshot from failed execution: {inner.get('error') or raw_payload.get('error')}"
        )

    asset, is_new_asset = upsert_asset(
        target=target,
        asset_type=asset_type,
        ownership=ownership,
        db_path=db_path,
        preserve_existing=True,
    )

    tool = source_tool.strip().lower()
    if tool == "doh_dns":
        rtype = str(inner.get("type", "TXT")).strip().upper()
        tool = f"doh_dns:{rtype}"

    normalized = normalize_payload(tool, raw_payload)
    data_hash = _compute_hash(normalized)
    now = _now_iso()

    suppress_events = (
        asset.get("ownership") == "ignored"
        or asset.get("lifecycle") in {"superseded", "archived"}
    )

    with _connect(db_path) as conn:
        prev_row = conn.execute(
            """
            SELECT id, data_hash, payload_json, created_at
            FROM snapshots
            WHERE asset_id = ? AND source_tool = ?
            ORDER BY id DESC LIMIT 1
            """,
            (asset["id"], tool),
        ).fetchone()

        if prev_row is not None and prev_row["data_hash"] == data_hash:
            return {
                "asset": asset,
                "snapshot_id": prev_row["id"],
                "source_tool": tool,
                "changed": False,
                "baseline_created": False,
                "events": [],
            }

        cur = conn.execute(
            """
            INSERT INTO snapshots (asset_id, source_tool, data_hash, payload_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                asset["id"],
                tool,
                data_hash,
                json.dumps(normalized, ensure_ascii=False),
                now,
            ),
        )
        snapshot_id = cur.lastrowid

        generated_events: list[dict[str, Any]] = []

        if prev_row is None:
            if is_new_asset and not suppress_events:
                ev = {
                    "event_type": "new_asset",
                    "severity": "info",
                    "summary": f"Baseline asset registered: {asset['target']} ({tool})",
                    "details": {"source_tool": tool},
                }
                conn.execute(
                    """
                    INSERT INTO events (asset_id, snapshot_id, event_type, severity, summary, details_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset["id"],
                        snapshot_id,
                        ev["event_type"],
                        ev["severity"],
                        ev["summary"],
                        json.dumps(ev["details"], ensure_ascii=False),
                        now,
                    ),
                )
                generated_events.append(ev)

            return {
                "asset": asset,
                "snapshot_id": snapshot_id,
                "source_tool": tool,
                "changed": True,
                "baseline_created": True,
                "events": generated_events,
            }

        if not suppress_events:
            prev_payload = json.loads(prev_row["payload_json"])
            raw_events = _diff_snapshots(tool, prev_payload, normalized)
            for ev in raw_events:
                conn.execute(
                    """
                    INSERT INTO events (asset_id, snapshot_id, event_type, severity, summary, details_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        asset["id"],
                        snapshot_id,
                        ev["event_type"],
                        ev["severity"],
                        ev["summary"],
                        json.dumps(ev.get("details", {}), ensure_ascii=False),
                        now,
                    ),
                )
                generated_events.append(ev)

        return {
            "asset": asset,
            "snapshot_id": snapshot_id,
            "source_tool": tool,
            "changed": True,
            "baseline_created": False,
            "suppressed": suppress_events,
            "events": generated_events,
        }


def get_events(
    target: str | None = None,
    only_unacknowledged: bool = True,
    limit: int = 50,
    db_path: Path = DB_PATH,
) -> list[dict[str, Any]]:
    init_db(db_path)
    clauses = [
        "a.ownership != 'ignored'",
        "a.lifecycle = 'active'",
    ]
    params: list[Any] = []

    if target:
        clauses.append("a.target = ?")
        params.append(target.strip().lower().rstrip("."))

    if only_unacknowledged:
        clauses.append("e.acknowledged = 0")

    params.append(max(1, min(int(limit), 200)))

    with _connect(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT
                e.id,
                a.target,
                a.asset_type,
                a.ownership,
                e.event_type,
                e.severity,
                e.summary,
                e.details_json,
                e.created_at,
                e.acknowledged
            FROM events e
            JOIN assets a ON a.id = e.asset_id
            WHERE {' AND '.join(clauses)}
            ORDER BY e.id DESC
            LIMIT ?
            """,
            params,
        ).fetchall()

        results = []
        for r in rows:
            item = dict(r)
            try:
                item["details"] = json.loads(item.pop("details_json", "{}"))
            except Exception:
                item["details"] = {}
            results.append(item)
        return results


def acknowledge_events(
    target: str | None = None,
    event_ids: list[int] | None = None,
    db_path: Path = DB_PATH,
) -> int:
    if not target and not event_ids:
        raise ValueError("acknowledge_events requires target or event_ids")

    init_db(db_path)
    with _connect(db_path) as conn:
        if event_ids:
            clean_ids = [int(i) for i in event_ids]
            placeholders = ",".join("?" for _ in clean_ids)
            cur = conn.execute(
                f"UPDATE events SET acknowledged = 1 WHERE id IN ({placeholders})",
                clean_ids,
            )
            return cur.rowcount

        norm_target = str(target or "").strip().lower().rstrip(".")
        cur = conn.execute(
            """
            UPDATE events
            SET acknowledged = 1
            WHERE acknowledged = 0
              AND asset_id IN (SELECT id FROM assets WHERE target = ?)
            """,
            (norm_target,),
        )
        return cur.rowcount