#!/usr/bin/env python3
"""SQLite persistence layer for EASM asset lifecycle, snapshots, deterministic diffing, and API TTL cache."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
import time
from typing import Any

from .common import BASE_DIR
from .redaction import redact_obj, redact_text

logger = logging.getLogger(__name__)

DB_PATH = BASE_DIR / "assets.db"

VALID_ASSET_TYPES = {"domain", "subdomain", "ip", "url", "dns_record"}
VALID_OWNERSHIP = {"verified", "observed", "ignored"}
VALID_LIFECYCLE = {"active", "superseded", "archived"}

SENSITIVE_PORTS = {
    21,
    22,
    23,
    25,
    110,
    135,
    139,
    143,
    389,
    445,
    636,
    873,
    1433,
    1521,
    2049,
    2375,
    2376,
    2379,
    2380,
    3306,
    3389,
    5432,
    5672,
    5900,
    5984,
    6379,
    6443,
    8200,
    9000,
    9090,
    9200,
    9300,
    10250,
    11211,
    15672,
    27017,
    27018,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    # Batch 20B (P2.6): резолвим дефолт в рантайме, чтобы monkeypatch
    # storage.DB_PATH в тестах действовал и на приватные хелперы.
    db_path = db_path if db_path is not None else DB_PATH
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create tables and indexes if they do not exist."""
    db_path = db_path if db_path is not None else DB_PATH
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
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Return cached API response dict if present and not expired, otherwise None."""
    db_path = db_path if db_path is not None else DB_PATH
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
    db_path: Path | None = None,
) -> None:
    """Store successful API response in SQLite cache with TTL."""
    db_path = db_path if db_path is not None else DB_PATH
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
# Database Maintenance (Batch 14 / PR-3)
# ============================================================

MAINTENANCE_META_KEY = "last_maintenance_ts"
MAINTENANCE_INTERVAL_SECONDS = 24 * 3600  # троттлинг best-effort обслуживания


def _ensure_maintenance_meta(db_path: Path) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS maintenance_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )


def _last_maintenance_ts(db_path: Path) -> float | None:
    try:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT value FROM maintenance_meta WHERE key = ?",
                (MAINTENANCE_META_KEY,),
            ).fetchone()
        if row is None:
            return None
        return float(row["value"])
    except (sqlite3.Error, TypeError, ValueError):
        return None


def _set_last_maintenance_ts(db_path: Path, ts: float) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO maintenance_meta (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (MAINTENANCE_META_KEY, str(ts)),
        )


def _enable_auto_vacuum_incremental(db_path: Path) -> bool:
    """Включить auto_vacuum=INCREMENTAL только для свежесозданной схемы.

    Вызывается до init_db (до перехода journal_mode в WAL): PRAGMA auto_vacuum
    нельзя сменить в WAL-режиме, поэтому на существующих БД режим не трогаем —
    безопасный fallback (wal_checkpoint(TRUNCATE)) применяется автоматически.
    """
    try:
        conn = sqlite3.connect(str(db_path), timeout=10.0)
        try:
            row = conn.execute("PRAGMA auto_vacuum;").fetchone()
            mode = int(row[0]) if row is not None else 0
            if mode == 2:
                return True
            if mode == 0:
                conn.execute("PRAGMA auto_vacuum = INCREMENTAL;")
                check = conn.execute("PRAGMA auto_vacuum;").fetchone()
                return int(check[0]) == 2 if check is not None else False
        finally:
            conn.close()
    except sqlite3.Error:
        pass
    return False


def purge_expired_cache(db_path: Path | None = None) -> int:
    """Batch 18 / PR-7: удалить просроченные строки api_cache и вернуть их число.

    ``expires_at`` хранится как unix epoch (REAL, ``time.time() + ttl``) —
    сравнение в том же домене, что и в get_cached_response/set_cached_response.
    """
    db_path = db_path if db_path is not None else DB_PATH
    now_ts = time.time()
    with _connect(db_path) as conn:
        cur = conn.execute("DELETE FROM api_cache WHERE expires_at <= ?", (now_ts,))
        return cur.rowcount


def maintain_database(
    keep_snapshots: int = 30,
    ack_retention_days: int = 90,
    force: bool = False,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Rotate snapshots, purge acknowledged events, and compact assets.db.

    - snapshots: на каждую пару (asset_id, source_tool) остаётся последние
      keep_snapshots (по умолчанию 30) самых свежих записей.
    - events: удаляются только acknowledged = 1 старше ack_retention_days;
      неподтверждённые события (acknowledged = 0) никогда не удаляются.
    - оптимизация: PRAGMA optimize + incremental_vacuum (если auto_vacuum
      INCREMENTAL) либо безопасный wal_checkpoint(TRUNCATE).
    - троттлинг: при force=False прогон пропускается, если с последнего
      обслуживания прошло меньше 24 часов (skipped: True).
    """
    # Batch 19 / PR-8: резолвим дефолт в рантайме (а не в signature), чтобы
    # тесты могли monkeypatch storage.DB_PATH на tmp_path.
    db_path = db_path if db_path is not None else DB_PATH
    # Свежая схема: таблицы ещё не созданы — успеваем включить
    # auto_vacuum=INCREMENTAL до перехода journal_mode в WAL.
    fresh_schema = True
    if db_path.exists():
        try:
            probe = sqlite3.connect(str(db_path), timeout=10.0)
            try:
                probe.row_factory = sqlite3.Row
                fresh_schema = (
                    probe.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='assets' LIMIT 1").fetchone()
                    is None
                )
            finally:
                probe.close()
        except sqlite3.Error:
            fresh_schema = False
    if fresh_schema:
        _enable_auto_vacuum_incremental(db_path)

    init_db(db_path)
    _ensure_maintenance_meta(db_path)

    now_ts = time.time()
    if not force:
        last_ts = _last_maintenance_ts(db_path)
        if last_ts is not None and (now_ts - last_ts) < MAINTENANCE_INTERVAL_SECONDS:
            return {
                "status": "success",
                "skipped": True,
                "reason": f"Last maintenance ran {round(now_ts - last_ts)}s ago (< {MAINTENANCE_INTERVAL_SECONDS}s)",
                "snapshots_deleted": 0,
                "events_deleted": 0,
                "cache_entries_deleted": 0,
                "optimized": False,
            }

    keep_snapshots = max(1, int(keep_snapshots))
    ack_retention_days = max(1, int(ack_retention_days))
    cutoff_iso = datetime.now(timezone.utc).timestamp() - ack_retention_days * 86400

    snapshots_deleted = 0
    events_deleted = 0
    cache_entries_deleted = 0
    optimized = False

    with _connect(db_path) as conn:
        # 1. Ротация снапшотов: старые записи каждой пары (asset_id, source_tool).
        snapshots_deleted = conn.execute(
            """
            DELETE FROM snapshots
            WHERE id NOT IN (
                SELECT id FROM snapshots s2
                WHERE s2.asset_id = snapshots.asset_id
                  AND s2.source_tool = snapshots.source_tool
                ORDER BY s2.id DESC
                LIMIT ?
            )
            """,
            (keep_snapshots,),
        ).rowcount

        # 2. Events: только подтверждённые и старше retention.
        # cutoff храним в ISO-8601 UTC — том же формате, в котором пишется created_at.
        cutoff_iso = datetime.fromtimestamp(cutoff_iso, tz=timezone.utc).isoformat()
        events_deleted = conn.execute(
            """
            DELETE FROM events
            WHERE acknowledged = 1
              AND created_at < ?
            """,
            (cutoff_iso,),
        ).rowcount

    # 3. Batch 18 / PR-7: очистка просроченного api_cache (expires_at —
    # unix epoch REAL; актуальные записи не затрагиваются). Отдельное
    # соединение — только ПОСЛЕ коммита ротации, иначе busy-lock на WAL
    # (внутри открытой write-транзакции выше второе соединение блокируется).
    cache_entries_deleted = purge_expired_cache(db_path)

    # 4. Оптимизация SQLite — после выхода из with-блока, где данные
    # закоммичены: PRAGMA optimize/incremental_vacuum/wal_checkpoint внутри
    # открытой транзакции SQLite запрещает.
    # (auto_vacuum уже переключён до init_db при создании свежей схемы.)
    try:
        with _connect(db_path) as opt_conn:
            opt_conn.execute("PRAGMA optimize;")
            av_row = opt_conn.execute("PRAGMA auto_vacuum;").fetchone()
            av_mode = int(av_row[0]) if av_row is not None else 0
            if av_mode == 2:
                opt_conn.execute("PRAGMA incremental_vacuum;")
            else:
                opt_conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            optimized = True
    except sqlite3.Error as exc:
        logger.warning("assets.db optimization step failed (best-effort): %s", exc)

    # Отдельное соединение — только после коммита ротации (иначе busy-lock на WAL).
    _set_last_maintenance_ts(db_path, now_ts)

    return {
        "status": "success",
        "skipped": False,
        "keep_snapshots": keep_snapshots,
        "ack_retention_days": ack_retention_days,
        "snapshots_deleted": snapshots_deleted,
        "events_deleted": events_deleted,
        "cache_entries_deleted": cache_entries_deleted,
        "optimized": optimized,
    }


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
    db_path: Path | None = None,
    preserve_existing: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Insert or update an asset. Returns (asset_dict, is_new)."""
    db_path = db_path if db_path is not None else DB_PATH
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

        # Batch 20B: UPDATE — только полностью СТАТИЧЕСКИЕ запросы на каждую
        # колонку фиксированного allowlist'а (asset_type/ownership/lifecycle/notes);
        # значения — только через плейсхолдеры. Динамической конкатенации
        # идентификаторов больше нет.
        conn.execute("UPDATE assets SET last_seen = ? WHERE id = ?", (now, row["id"]))
        if not preserve_existing:
            if asset_type:
                conn.execute("UPDATE assets SET asset_type = ? WHERE id = ?", (asset_type, row["id"]))
            if ownership:
                conn.execute("UPDATE assets SET ownership = ? WHERE id = ?", (ownership, row["id"]))
            if lifecycle:
                conn.execute("UPDATE assets SET lifecycle = ? WHERE id = ?", (lifecycle, row["id"]))
            if notes is not None:
                conn.execute("UPDATE assets SET notes = ? WHERE id = ?", (notes, row["id"]))
        updated_row = conn.execute("SELECT * FROM assets WHERE id = ?", (row["id"],)).fetchone()
        return dict(updated_row), False


def get_asset(target: str, db_path: Path | None = None) -> dict[str, Any] | None:
    db_path = db_path if db_path is not None else DB_PATH
    init_db(db_path)
    norm_target = target.strip().lower().rstrip(".")
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM assets WHERE target = ?", (norm_target,)).fetchone()
        return dict(row) if row else None


def list_assets(
    ownership: str | None = None,
    lifecycle: str | None = "active",
    limit: int = 100,
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    db_path = db_path if db_path is not None else DB_PATH
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if ownership:
        clauses.append("ownership = ?")
        params.append(ownership)
    if lifecycle and lifecycle != "all":
        clauses.append("lifecycle = ?")
        params.append(lifecycle)

    where_sql = "WHERE " + " AND ".join(clauses) if clauses else ""
    params.append(max(1, min(int(limit), 500)))

    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM assets " + where_sql + " ORDER BY last_seen DESC LIMIT ?",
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

    if base_tool == "enrich_domain":
        # Batch 15 / PR-2: компактный срез агрегатора — без сырых ответов источников.
        reg_raw = data.get("registration")
        reg: dict[str, Any] = reg_raw if isinstance(reg_raw, dict) else {}
        sub_raw = data.get("subdomain_summary")
        sub: dict[str, Any] = sub_raw if isinstance(sub_raw, dict) else {}
        normalized_out: dict[str, Any] = {
            "domain": str(data.get("domain", "")).strip().lower(),
            "current_ip": data.get("current_ip"),
            "public_ips": [str(v) for v in (data.get("public_ips") or [])[:10]],
            "is_behind_cdn": bool(data.get("is_behind_cdn")),
            "registrar": reg.get("registrar"),
            "created_date": reg.get("created_date"),
            "expiration_date": reg.get("expiration_date"),
            "nameservers": (reg.get("nameservers") or [])[:8],
            "subdomain_count": sub.get("total_count", 0),
            "hosts_sample": [str(v) for v in (sub.get("hosts_sample") or [])[:30]],
        }
        if data.get("degraded"):
            normalized_out["degraded"] = True
            normalized_out["degraded_reasons"] = [str(r)[:120] for r in (data.get("degraded_reasons") or [])[:8]]
        return normalized_out

    if base_tool == "enrich_ip":
        # Batch 15 / PR-2: компактный срез IP-агрегатора (ASN/гео/порты/репутация).
        net_raw = data.get("network")
        net: dict[str, Any] = net_raw if isinstance(net_raw, dict) else {}
        rep_raw = data.get("reputation")
        rep: dict[str, Any] = rep_raw if isinstance(rep_raw, dict) else {}
        normalized_ip: dict[str, Any] = {
            "ip": str(data.get("ip", "")).strip().lower(),
            "threat_level": data.get("threat_level"),
            "threat_reasons": [str(r)[:160] for r in (data.get("threat_reasons") or [])[:5]],
            "netname": net.get("netname"),
            "range": net.get("range"),
            "country": net.get("country"),
            "open_ports": sorted({int(p) for p in (data.get("ports") or []) if str(p).isdigit()})[:64],
            "hostnames": [str(v) for v in (data.get("hostnames") or [])[:10]],
            "cves": [str(v) for v in (data.get("cves") or [])[:15]],
            "abuseipdb_score": rep.get("abuseipdb_score"),
            "virustotal_malicious": rep.get("virustotal_malicious"),
            "botnet_families": (rep.get("botnet_families") or [])[:10],
        }
        if data.get("degraded"):
            normalized_ip["degraded"] = True
            normalized_ip["degraded_reasons"] = [str(r)[:120] for r in (data.get("degraded_reasons") or [])[:8]]
        return normalized_ip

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
        # Этап 3: нормализатор принимает как готовый массив probes, так и сырую
        # обёртку ответа инструмента ({"status": ..., "data": {"probes": [...]}}
        # или {"probes": [...]}) — агенту не нужно пересобирать JSON руками.
        # `data` уже распакован выше (embedded), но сырой массив может лежать
        # и в самом raw_payload.
        probes: Any = data.get("probes")
        if probes is None:
            probes = raw_payload.get("probes")
        if not isinstance(probes, list):
            probes = []

        endpoints = []
        for p in probes:
            if not isinstance(p, dict):
                continue
            url = str(p.get("url") or "").strip()
            # Провал записи без валидного URL: new_asset с пустым URL ломает дельты.
            if not url:
                continue
            tls_raw = p.get("tls")
            tls_info: dict[str, Any] = tls_raw if isinstance(tls_raw, dict) else {}
            fp_raw = tls_info.get("fingerprint_hash")
            fp_map: dict[str, Any] = fp_raw if isinstance(fp_raw, dict) else {}
            # Единый ключ sha256: основной путь — tls.fingerprint_hash.sha256,
            # ручной fallback (fingerprint_sha256 рядом или внутри tls-блока)
            # нормализуется к нему же.
            sha256 = fp_map.get("sha256") or tls_info.get("fingerprint_sha256") or p.get("fingerprint_sha256")
            endpoints.append(
                {
                    "url": url,
                    "status_code": p.get("status_code"),
                    "title": p.get("title", ""),
                    "webserver": p.get("webserver", ""),
                    "tech": sorted(p.get("tech") or []),
                    "tls_subject_cn": tls_info.get("subject_cn"),
                    "tls_issuer_org": tls_info.get("issuer_org"),
                    "tls_not_after": tls_info.get("not_after"),
                    "tls_fingerprint_sha256": sha256,
                }
            )

        # Непустой вход без единого валидного endpoint'а — явная ошибка
        # валидации вместо молчаливого new_asset с пустым URL.
        if probes and not endpoints:
            raise ValueError("httpx snapshot rejected: no probe entry contains a non-empty 'url'")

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
    """Compute structured delta events between previous and current normalized snapshots.

    Batch 16 (PR-5) — безопасная политика для частичных (degraded) снапшотов
    «пусто ≠ чисто»: обрезанный по soft_timeout скан наблюдает МЕНЬШЕ фактов,
    поэтому исчезновения из partial-снимка не являются доказательством
    исчезновения актива/порта. Политика:
      * добавления новых фактов (new_asset, port_opened) допускаются всегда;
      * removal-события (dns_changed по убранным садоменам, port_closed,
        policy_weakened по пустому выводу) при degraded curr подавляются;
      * dnsx при degraded emits только если в new появились значения, которых
        не было в old (чистое пополнение).
    """
    base_tool = source_tool.strip().lower().split(":", 1)[0]
    events: list[dict[str, Any]] = []

    # record_snapshot() помечает частичный снимок маркером degraded_scan в
    # нормализованном payload; enrich-нормализаторы несут собственный degraded.
    curr_degraded = bool(curr.get("degraded_scan")) or bool(curr.get("degraded"))

    if base_tool == "subfinder":
        old_set = set(prev.get("subdomains", []))
        new_set = set(curr.get("subdomains", []))
        added = sorted(new_set - old_set)
        # Batch 16: partial-наблюдение не доказывает исчезновение поддоменов.
        removed = [] if curr_degraded else sorted(old_set - new_set)
        if added:
            events.append(
                {
                    "event_type": "new_asset",
                    "severity": "medium",
                    "summary": f"Discovered {len(added)} new subdomain(s): {', '.join(added[:10])}",
                    "details": {"added": added, "removed": removed},
                }
            )
        elif removed:
            events.append(
                {
                    "event_type": "dns_changed",
                    "severity": "info",
                    "summary": f"{len(removed)} subdomain(s) no longer observed: {', '.join(removed[:10])}",
                    "details": {"added": [], "removed": removed},
                }
            )
        return events

    if base_tool == "naabu":
        old_ports = set(prev.get("open_ports", []))
        new_ports = set(curr.get("open_ports", []))
        opened = sorted(new_ports - old_ports)
        # Batch 16: обрезанный скан не доказывает закрытие порта.
        closed = [] if curr_degraded else sorted(old_ports - new_ports)

        if opened:
            has_sensitive = any(p in SENSITIVE_PORTS for p in opened)
            events.append(
                {
                    "event_type": "port_opened",
                    "severity": "high" if has_sensitive else "medium",
                    "summary": f"Opened port(s): {', '.join(map(str, opened))}",
                    "details": {"opened": opened, "sensitive": [p for p in opened if p in SENSITIVE_PORTS]},
                }
            )
        if closed:
            events.append(
                {
                    "event_type": "port_closed",
                    "severity": "info",
                    "summary": f"Closed port(s): {', '.join(map(str, closed))}",
                    "details": {"closed": closed},
                }
            )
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
        if changes and curr_degraded:
            # Batch 16: при частичном наблюдении emit только чистое пополнение —
            # сокращение набора записей может быть артефактом soft_timeout.
            has_additions = any(set(change["new"]) - set(change["old"]) for change in changes.values())
            if not has_additions:
                return events
        if changes:
            events.append(
                {
                    "event_type": "dns_changed",
                    "severity": "medium",
                    "summary": f"DNS records changed for types: {', '.join(changes.keys())}",
                    "details": changes,
                }
            )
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
        if weakened and curr_degraded:
            # Batch 16: пустой/обрезанный ответ DNS не доказывает ослабление
            # политики — ложный policy_weakened suppress'им.
            pass
        elif weakened:
            events.append(
                {
                    "event_type": "policy_weakened",
                    "severity": "high",
                    "summary": f"Mail security policy weakened ({curr.get('record_type')})",
                    "details": {"old_records": old_recs, "new_records": new_recs, "notes": curr.get("notes", [])},
                }
            )
        elif old_recs != new_recs:
            events.append(
                {
                    "event_type": "dns_changed",
                    "severity": "low",
                    "summary": f"DoH {curr.get('record_type')} records updated",
                    "details": {"old_records": old_recs, "new_records": new_recs},
                }
            )
        return events

    if base_tool == "httpx":
        old_map = {e.get("url"): e for e in prev.get("endpoints", [])}
        new_map = {e.get("url"): e for e in curr.get("endpoints", [])}

        for url, ep in new_map.items():
            if url not in old_map:
                events.append(
                    {
                        "event_type": "new_asset",
                        "severity": "medium",
                        "summary": f"New HTTP endpoint live: {url} (HTTP {ep.get('status_code')})",
                        "details": ep,
                    }
                )
                continue

            old_ep = old_map[url]
            if old_ep.get("tls_fingerprint_sha256") != ep.get("tls_fingerprint_sha256") or old_ep.get(
                "tls_not_after"
            ) != ep.get("tls_not_after"):
                events.append(
                    {
                        "event_type": "tls_changed",
                        "severity": "medium",
                        "summary": f"TLS certificate changed on {url}",
                        "details": {
                            "old_not_after": old_ep.get("tls_not_after"),
                            "new_not_after": ep.get("tls_not_after"),
                            "old_fp": old_ep.get("tls_fingerprint_sha256"),
                            "new_fp": ep.get("tls_fingerprint_sha256"),
                        },
                    }
                )

            if old_ep.get("status_code") != ep.get("status_code") or old_ep.get("tech") != ep.get("tech"):
                events.append(
                    {
                        "event_type": "http_changed",
                        "severity": "low",
                        "summary": (
                            f"HTTP state changed on {url}: {old_ep.get('status_code')} -> {ep.get('status_code')}"
                        ),
                        "details": {
                            "old_status": old_ep.get("status_code"),
                            "new_status": ep.get("status_code"),
                            "old_tech": old_ep.get("tech"),
                            "new_tech": ep.get("tech"),
                        },
                    }
                )
        return events

    events.append(
        {
            "event_type": "state_changed",
            "severity": "info",
            "summary": f"Snapshot state changed for source '{source_tool}'",
            "details": {"prev": prev, "curr": curr},
        }
    )
    return events


def record_snapshot(
    target: str,
    source_tool: str,
    raw_payload: dict[str, Any],
    asset_type: str | None = None,
    ownership: str | None = None,
    db_path: Path | None = None,
    preserve_existing: bool = True,
) -> dict[str, Any]:
    """Save normalized snapshot, compare with previous snapshot, and emit delta events.

    preserve_existing=True (default since Batch 15) не даёт новому снимку
    перезаписать ownership/asset_type/lifecycle/notes существующего актива —
    Verified-метаданные оператора выживают при любом source_tool.
    """
    # Batch 20B (P2.6): резолвим в рантайме — дальше прокидываем уже явный путь.
    db_path = db_path if db_path is not None else DB_PATH
    if not isinstance(raw_payload, dict):
        raise ValueError("raw_payload must be a dictionary")

    inner_data = raw_payload.get("data")
    inner: dict[str, Any] = inner_data if isinstance(inner_data, dict) else raw_payload
    if raw_payload.get("status") == "error" or inner.get("status") == "error":
        raise ValueError(
            f"Refusing to record snapshot from failed execution: {inner.get('error') or raw_payload.get('error')}"
        )

    # Batch 16 (PR-5): частичный payload (status "partial" или degraded True —
    # на верхнем уровне конверта или внутри data инструмента) помечается в
    # снимке маркером degraded_scan: _diff_snapshots по нему подавляет ложные
    # removal-события при сравнении с предыдущим полным снимком.
    degraded = (
        raw_payload.get("status") == "partial"
        or inner.get("status") == "partial"
        or raw_payload.get("degraded") is True
        or inner.get("degraded") is True
    )

    asset, is_new_asset = upsert_asset(
        target=target,
        asset_type=asset_type,
        ownership=ownership,
        db_path=db_path,
        preserve_existing=preserve_existing,
    )

    tool = source_tool.strip().lower()
    if tool == "doh_dns":
        rtype = str(inner.get("type", "TXT")).strip().upper()
        tool = f"doh_dns:{rtype}"

    normalized = normalize_payload(tool, raw_payload)
    if degraded:
        normalized["degraded_scan"] = True
    data_hash = _compute_hash(normalized)
    now = _now_iso()

    suppress_events = asset.get("ownership") == "ignored" or asset.get("lifecycle") in {"superseded", "archived"}

    result = _persist_snapshot(
        asset=asset,
        is_new_asset=is_new_asset,
        tool=tool,
        normalized=normalized,
        data_hash=data_hash,
        now=now,
        suppress_events=suppress_events,
        db_path=db_path,
    )
    if degraded:
        result["degraded"] = True

    # Batch 14 / PR-3: best-effort обслуживание БД после коммита снимка
    # (троттлинг 24ч внутри maintain_database). Любой сбой ротации/оптимизации
    # не должен ронять запись снимка — только warning в лог.
    try:
        maintain_database(db_path=db_path)
    except Exception as exc:  # noqa: BLE001 — обслуживание строго best-effort
        logger.warning("maintain_database (auto, from record_snapshot) failed: %s", exc)

    return result


def _persist_snapshot(
    *,
    asset: dict[str, Any],
    is_new_asset: bool,
    tool: str,
    normalized: dict[str, Any],
    data_hash: str,
    now: str,
    suppress_events: bool,
    db_path: Path,
) -> dict[str, Any]:
    """Внутренняя запись снимка: сравнение с предыдущим состоянием и дельта-события."""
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
            skip_result: dict[str, Any] = {
                "asset": asset,
                "snapshot_id": prev_row["id"],
                "source_tool": tool,
                "changed": False,
                "baseline_created": False,
                "events": [],
            }
            if normalized.get("degraded_scan"):
                skip_result["degraded"] = True
            return skip_result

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
            try:
                prev_payload = json.loads(prev_row["payload_json"])
            except (TypeError, ValueError):
                prev_payload = {}

            # Batch 20A (P1.2): baseline для diff — последний НЕ-degraded снимок
            # пары (asset_id, source_tool). Иначе цепочка
            # полный [80, 443] -> partial [80] -> полный [80, 443] сравнивалась
            # с partial-снимком и порождала ложный port_opened: 443 (и аналогично
            # new_asset для subfinder/httpx). data_hash-проверка выше при этом
            # остаётся против САМОГО последнего снимка — полный снимок после
            # partial по-прежнему записывается и обновляет актуальный срез.
            if bool(prev_payload.get("degraded_scan")) or bool(prev_payload.get("degraded")):
                recent_rows = conn.execute(
                    """
                    SELECT payload_json
                    FROM snapshots
                    WHERE asset_id = ? AND source_tool = ? AND id != ?
                    ORDER BY id DESC LIMIT 30
                    """,
                    (asset["id"], tool, snapshot_id),
                ).fetchall()
                for row in recent_rows:
                    try:
                        candidate = json.loads(row["payload_json"])
                    except (TypeError, ValueError):
                        continue
                    if not candidate.get("degraded_scan") and not candidate.get("degraded"):
                        prev_payload = candidate
                        break
                # Если полных снимков среди последних не было — fallback:
                # сравниваем с последним (как раньше).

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
    db_path: Path | None = None,
) -> list[dict[str, Any]]:
    db_path = db_path if db_path is not None else DB_PATH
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
            """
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
            WHERE """
            + " AND ".join(clauses)
            + """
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
    db_path: Path | None = None,
) -> int:
    if not target and not event_ids:
        raise ValueError("acknowledge_events requires target or event_ids")

    db_path = db_path if db_path is not None else DB_PATH
    init_db(db_path)
    with _connect(db_path) as conn:
        if event_ids:
            clean_ids = [int(i) for i in event_ids]
            placeholders = ",".join("?" for _ in clean_ids)
            cur = conn.execute(
                "UPDATE events SET acknowledged = 1 WHERE id IN (" + placeholders + ")",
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


# ============================================================
# Asset Report Export (Batch 15 / PR-4)
# ============================================================

EXPORT_EVENTS_LIMIT_MAX = 200
EXPORT_SNAPSHOT_DATA_KEYS = 12

# PR-12: markdown/json — существующее поведение (100% обратно совместимо);
# html/xlsx — standalone-файлы через wrappers.exporters (stdlib-only).
VALID_EXPORT_FORMATS = {"markdown", "json", "html", "xlsx"}


def _latest_snapshots_per_tool(asset_id: int, db_path: Path | None = None) -> list[dict[str, Any]]:
    """Последний снапшот каждого source_tool (свежие сверху по created_at)."""
    db_path = db_path if db_path is not None else DB_PATH
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT s.id, s.source_tool, s.created_at, s.payload_json
            FROM snapshots s
            JOIN (
                SELECT source_tool, MAX(id) AS latest_id
                FROM snapshots
                WHERE asset_id = ?
                GROUP BY source_tool
            ) latest ON latest.latest_id = s.id
            ORDER BY s.created_at DESC
            """,
            (asset_id,),
        ).fetchall()

    results: list[dict[str, Any]] = []
    for r in rows:
        try:
            payload = json.loads(r["payload_json"])
        except Exception:
            payload = {}
        results.append(
            {
                "snapshot_id": r["id"],
                "source_tool": r["source_tool"],
                "taken_at": r["created_at"],
                "data": redact_obj(payload if isinstance(payload, dict) else {"value": payload}),
            }
        )
    return results


def export_asset_report(
    target: str | int,
    fmt: str = "markdown",
    events_limit: int = 50,
    include_acknowledged: bool = True,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Сводный артефакт по активу: карточка, последние снапшоты по каждому
    source_tool и журнал событий (Markdown или структурированный JSON).

    - target: числовой asset_id или точное значение (нормализуются регистр
      и хвостовая точка).
    - events_limit клампится в 1..200.
    - Формат по умолчанию — компактный готовый Markdown (report_markdown),
      прогнанный через redact_text/redact_obj (без утечки секретов).
    - db_path=None резолвится в DB_PATH на момент вызова (удобно для тестов
      с monkeypatch storage.DB_PATH).
    """
    db_path = Path(db_path) if db_path is not None else DB_PATH
    fmt = str(fmt or "markdown").strip().lower()
    if fmt not in VALID_EXPORT_FORMATS:
        raise ValueError(f"Unsupported format '{fmt}'. Allowed: {sorted(VALID_EXPORT_FORMATS)}")

    events_limit = max(1, min(int(events_limit), EXPORT_EVENTS_LIMIT_MAX))
    init_db(db_path)

    # --- 1. Резолв актива -------------------------------------------------
    asset_row = None
    with _connect(db_path) as conn:
        if isinstance(target, int) or (isinstance(target, str) and str(target).strip().isdigit()):
            asset_row = conn.execute("SELECT * FROM assets WHERE id = ?", (int(target),)).fetchone()
        else:
            norm_target = str(target or "").strip().lower().rstrip(".")
            if not norm_target:
                return {"status": "error", "error": "Export target cannot be empty"}
            asset_row = conn.execute("SELECT * FROM assets WHERE target = ?", (norm_target,)).fetchone()

    if asset_row is None:
        return {
            "status": "error",
            "error": f"Asset '{target}' not found",
        }

    asset = dict(asset_row)
    asset_card = {
        "id": asset["id"],
        "value": asset["target"],
        "asset_type": asset["asset_type"],
        "ownership": asset["ownership"],
        "lifecycle": asset["lifecycle"],
        "notes": asset.get("notes") or "",
        "first_seen": asset.get("first_seen"),
        "last_seen": asset.get("last_seen"),
    }

    # --- 2. Последние снапшоты по каждому source_tool ----------------------
    snapshots = _latest_snapshots_per_tool(asset["id"], db_path)

    # --- 3. Журнал событий --------------------------------------------------
    with _connect(db_path) as conn:
        if include_acknowledged:
            events_rows = conn.execute(
                """
                SELECT id, event_type, severity, summary, created_at, acknowledged
                FROM events WHERE asset_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (asset["id"], events_limit),
            ).fetchall()
        else:
            events_rows = conn.execute(
                """
                SELECT id, event_type, severity, summary, created_at, acknowledged
                FROM events WHERE asset_id = ? AND acknowledged = 0
                ORDER BY id DESC LIMIT ?
                """,
                (asset["id"], events_limit),
            ).fetchall()

        totals = conn.execute(
            """
            SELECT COUNT(*) AS total,
                   SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END) AS unacknowledged
            FROM events WHERE asset_id = ?
            """,
            (asset["id"],),
        ).fetchone()

    events = [
        {
            "id": r["id"],
            "event_type": r["event_type"],
            "severity": r["severity"],
            "summary": r["summary"],
            "created_at": r["created_at"],
            "acknowledged": bool(r["acknowledged"]),
        }
        for r in events_rows
    ]
    event_counts = {
        "unacknowledged": int(totals["unacknowledged"] or 0),
        "total": int(totals["total"] or 0),
    }

    report_body = {
        "generated_at": _now_iso(),
        "asset": asset_card,
        "latest_snapshots": snapshots,
        "events": events,
        "event_counts": event_counts,
        "events_limit": events_limit,
        "include_acknowledged": bool(include_acknowledged),
    }

    if fmt == "json":
        report: Any = redact_obj(report_body)
        return {
            "status": "success",
            "action": "export",
            "format": "json",
            "report": report,
        }

    # PR-12: standalone html/xlsx — тот же редактированный отчёт, записанный
    # в каталог отчётов; граф и методология собираются best-effort внутри
    # wrappers.exporters (недоступная БД графа/логи не роняют экспорт).
    if fmt in {"html", "xlsx"}:
        from . import exporters

        file_result = exporters.export_file_report(redact_obj(report_body), fmt)
        file_result["action"] = "export"
        return file_result

    # --- Markdown: компактно и без переполнения контекста MCP --------------
    lines: list[str] = [f"# Asset Report: {asset_card['value']}", ""]
    lines.append(
        f"- **type:** {asset_card['asset_type']} | **ownership:** {asset_card['ownership']} | "
        f"**lifecycle:** {asset_card['lifecycle']}"
    )
    lines.append(f"- **asset_id:** {asset_card['id']}")
    if asset_card["notes"]:
        lines.append(f"- **notes:** {str(asset_card['notes'])[:200]}")
    lines.append(f"- **first_seen:** {asset_card['first_seen']}")
    lines.append(f"- **last_seen:** {asset_card['last_seen']}")

    lines.append("")
    lines.append("## Latest snapshots")
    if snapshots:
        for snap in snapshots:
            lines.append(f"### {snap['source_tool']} (snapshot_id={snap['snapshot_id']}, taken_at={snap['taken_at']})")
            data = snap.get("data") or {}
            shown = 0
            for key, val in data.items():
                if shown >= EXPORT_SNAPSHOT_DATA_KEYS:
                    lines.append(f"- ... {len(data) - shown} more field(s) omitted")
                    break
                lines.append(f"- {key}: {_clip_md_value(val)}")
                shown += 1
            lines.append("")
    else:
        lines.append("_No snapshots recorded._")
        lines.append("")

    lines.append(
        f"## Events (showing {len(events)}; unacknowledged={event_counts['unacknowledged']}, "
        f"total={event_counts['total']})"
    )
    if events:
        for ev in events:
            ack = "ack" if ev["acknowledged"] else "unack"
            lines.append(
                f"- [{ev['created_at']}] #{ev['id']} {ev['severity']}/{ev['event_type']} ({ack}): {ev['summary'][:200]}"
            )
    else:
        lines.append("_No events._")

    report_markdown = redact_text("\n".join(lines))
    return {
        "status": "success",
        "action": "export",
        "format": "markdown",
        "report_markdown": report_markdown,
        "report": redact_obj(report_body),
    }


def _clip_md_value(val: Any) -> str:
    """Компакное текстовое представление значения для Markdown-секции."""
    text = json.dumps(val, ensure_ascii=False, sort_keys=True)
    if len(text) > 300:
        return text[:300] + "..."
    return text
