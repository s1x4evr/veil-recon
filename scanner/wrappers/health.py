#!/usr/bin/env python3
"""Batch 19 / PR-8: компактный read-only health-срез хранилищ и квот.

Собирает operational-сводку без записи на диск (кроме best-effort чтения):
  * assets.db (+ -wal/-shm): размеры, число активов/снапшотов/неподтверждённых
    событий, занятость api_cache (активные/просроченные), время последнего
    обслуживания;
  * fact_graph.db (+ -wal/-shm): размеры, число узлов/рёбер/прогонов, время
    последнего обслуживания графа;
  * остатки квот из quotas.json (read-only, дневные/месячные лимиты);
  * каталог JOBS_DIR: активные/терминальные/зависшие job-файлы;
  * каталог скриншотов browser (best-effort): объём и число файлов;
  * сводка scope-профиля PR-9 (wrappers.scope.scope_summary, best-effort);
  * предупреждения — каждая секция деградирует независимо, функция не падает.

Используется из tools/asset_manage.py как action="health" и компактный блок
"health" в ответе action="maintain" (без нового @mcp.tool()).
"""

from __future__ import annotations

import json
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path

from wrappers import common, quotas, scope, storage
from storage import fact_graph

# Активные статусы job-файлов (аналог api.jobs.ACTIVE_JOB_STATUSES; дубль
# строкой намерен — health не должен тянуть import api.jobs -> executor).
ACTIVE_STATUSES = ("queued", "starting", "running")

# Джоб-файл в статусе queued/starting/running старше этого окна считаем
# зависшим (шторм воркера/рестарт контейнера во время скана).
STALE_JOB_SECONDS = 2 * 3600


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _epoch_to_iso(ts) -> str | None:
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _mtime_iso(path: Path) -> str | None:
    try:
        return datetime.fromtimestamp(path.stat().st_mtime, timezone.utc).isoformat()
    except OSError:
        return None


def _db_file_block(path: Path) -> dict:
    """Размеры main/-wal/-shm и mtime файла БД; exists=False если файла нет."""
    block: dict = {"path": str(path), "exists": path.is_file()}
    for key, suffix in (("size_bytes", ""), ("wal_bytes", "-wal"), ("shm_bytes", "-shm")):
        candidate = Path(str(path) + suffix) if suffix else path
        try:
            block[key] = candidate.stat().st_size if candidate.is_file() else (0 if suffix else None)
        except OSError:
            block[key] = None
    block["last_modified"] = _mtime_iso(path) if block["exists"] else None
    return block


def _row_to_int(row) -> int | None:
    """Безопасное извлечение одного COUNT(*)-значения (None при любой ошибке)."""
    try:
        return int(row[0])
    except (IndexError, TypeError, ValueError):
        return None


def _row_or_none(fn):
    """Выполнить read-only запрос; отсутствующая таблица/ошибка схемы → None.

    fn — thunk с статическим literal-запросом внутри; значения только через ?.
    """
    try:
        return _row_to_int(fn().fetchone())
    except sqlite3.Error:
        return None


def _text_or_none(fn):
    """Аналог _row_or_none для TEXT-значений (Batch 20B P2.2)."""
    try:
        row = fn().fetchone()
    except sqlite3.Error:
        return None
    try:
        return row[0] if row is not None else None
    except (IndexError, TypeError):
        return None


def _maintenance_ts_from_conn(conn: sqlite3.Connection, meta_key: str):
    """Batch 20B (P2.2): last_maintenance из УЖЕ открытого mode=ro соединения.

    Раньше звался storage._last_maintenance_ts() / fact_graph._last_graph_maintenance_ts(),
    которые открывали повторное RW-соединение с PRAGMA journal_mode=WAL —
    health нарушал собственную read-only-гарантию (на read-only volume —
    падал/создавал -wal). Запрос статический, значение только через ?.
    """
    raw = _text_or_none(lambda: conn.execute("SELECT value FROM maintenance_meta WHERE key = ?", (meta_key,)))
    try:
        return float(raw) if raw is not None else None
    except (TypeError, ValueError):
        return None


def _assets_db_block(db_path: Path) -> dict:
    block = _db_file_block(Path(db_path))
    block.update(
        {
            "assets": None,
            "snapshots": None,
            "unacknowledged_events": None,
            "api_cache_active": None,
            "api_cache_expired": None,
            "last_maintenance": None,
        }
    )
    if not block["exists"]:
        return block
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        block["error"] = f"open failed: {exc}"
        return block
    try:
        now_ts = datetime.now(timezone.utc).timestamp()
        # Все запросы — статические literal-строки, значения только через ?.
        block["assets"] = _row_or_none(lambda: conn.execute("SELECT COUNT(*) FROM assets"))
        block["snapshots"] = _row_or_none(lambda: conn.execute("SELECT COUNT(*) FROM snapshots"))
        block["unacknowledged_events"] = _row_or_none(
            lambda: conn.execute("SELECT COUNT(*) FROM events WHERE acknowledged = 0")
        )
        block["api_cache_active"] = _row_or_none(
            lambda: conn.execute("SELECT COUNT(*) FROM api_cache WHERE expires_at > ?", (now_ts,))
        )
        block["api_cache_expired"] = _row_or_none(
            lambda: conn.execute("SELECT COUNT(*) FROM api_cache WHERE expires_at <= ?", (now_ts,))
        )
        block["last_maintenance"] = _epoch_to_iso(_maintenance_ts_from_conn(conn, storage.MAINTENANCE_META_KEY))
    finally:
        conn.close()
    return block


def _graph_db_block() -> dict:
    try:
        db_path = fact_graph._db_path()
    except Exception:  # noqa: BLE001 — health не должен падать
        db_path = Path(fact_graph.DEFAULT_DB_PATH)
    block = _db_file_block(db_path)
    block.update(
        {
            "entities": None,
            "relations": None,
            "scan_runs": None,
            "last_maintenance": None,
        }
    )
    if not block["exists"]:
        return block
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
    except sqlite3.Error as exc:
        block["error"] = f"open failed: {exc}"
        return block
    try:
        block["entities"] = _row_or_none(lambda: conn.execute("SELECT COUNT(*) FROM entities"))
        block["relations"] = _row_or_none(lambda: conn.execute("SELECT COUNT(*) FROM relations"))
        block["scan_runs"] = _row_or_none(lambda: conn.execute("SELECT COUNT(*) FROM scan_runs"))
        block["last_maintenance"] = _epoch_to_iso(
            _maintenance_ts_from_conn(conn, fact_graph.GRAPH_MAINTENANCE_META_KEY)
        )
    finally:
        conn.close()
    return block


def _quotas_block() -> dict:
    quota_path = Path(quotas.QUOTA_FILE)
    block: dict = {"path": str(quota_path), "available": quota_path.is_file(), "services": {}}
    if not block["available"]:
        return block
    try:
        raw = json.loads(quota_path.read_text(encoding="utf-8") or "{}")
    except (OSError, json.JSONDecodeError) as exc:
        block["available"] = False
        block["error"] = f"read failed: {exc}"
        return block
    now_dt = datetime.now(timezone.utc)
    if not isinstance(raw, dict):
        raw = {}
    for service, cfg in quotas.SERVICE_CONFIGS.items():
        rec = raw.get(service)
        rec = rec if isinstance(rec, dict) else {}
        spent, _last_reset, _was_reset = quotas._evaluate_period_state(rec, cfg, now_dt)
        block["services"][service] = {
            "spent": spent,
            "remaining": max(0, int(cfg["limit"]) - spent),
            "limit": cfg["limit"],
            "period": cfg["period"],
        }
    return block


def _jobs_block(jobs_dir: Path) -> dict:
    block: dict = {
        "dir": str(jobs_dir),
        "exists": jobs_dir.is_dir(),
        "total": 0,
        "active": 0,
        "terminal": 0,
        "stale": 0,
        "unreadable": 0,
    }
    if not block["exists"]:
        return block
    now_ts = time.time()
    stale_cutoff = now_ts - STALE_JOB_SECONDS
    for job_file in sorted(jobs_dir.glob("*.json")):
        block["total"] += 1
        try:
            meta = json.loads(job_file.read_text(encoding="utf-8"))
            status = str(meta.get("status", "")) if isinstance(meta, dict) else ""
        except (OSError, json.JSONDecodeError, ValueError):
            block["unreadable"] += 1
            continue
        if status in ACTIVE_STATUSES:
            block["active"] += 1
            try:
                if job_file.stat().st_mtime < stale_cutoff:
                    block["stale"] += 1
            except OSError:
                pass
        elif status:
            block["terminal"] += 1
    return block


def _screenshots_dir() -> Path:
    try:
        from tools import browser

        return Path(browser.SCREENSHOT_DIR)
    except Exception:  # noqa: BLE001 — browser может быть недоступен вне контейнера
        scanner_root = Path(__file__).resolve().parents[1]
        data_root = Path(os.getenv("SCANNER_DATA_DIR", str(scanner_root)))
        return Path(os.getenv("SCREENSHOT_DIR", str(data_root.parent / "uploads" / "screenshots")))


def _screenshots_block() -> dict:
    root = _screenshots_dir()
    block: dict = {"dir": str(root), "exists": root.is_dir(), "files": 0, "total_bytes": 0}
    if not block["exists"]:
        return block
    for entry in root.rglob("*"):
        try:
            if entry.is_file():
                block["files"] += 1
                block["total_bytes"] += entry.stat().st_size
        except OSError:
            continue
    return block


def collect_storage_health() -> dict:
    """Read-only сводка состояния хранилищ, квот и рабочих каталогов.

    Все секции best-effort: отсутствие файла/каталога/таблицы даёт
    null/0-поля, а не исключение. Ничего не создаёт и не изменяет на диске.
    """
    warnings: list[str] = []
    assets_block = _assets_db_block(storage.DB_PATH)
    if assets_block.get("error"):
        warnings.append(f"assets_db: {assets_block['error']}")
    graph_block = _graph_db_block()
    if graph_block.get("error"):
        warnings.append(f"fact_graph_db: {graph_block['error']}")
    return {
        "status": "success",
        "generated_at": _now_iso(),
        "assets_db": assets_block,
        "fact_graph_db": graph_block,
        "quotas": _quotas_block(),
        "jobs": _jobs_block(common.BASE_DIR / "jobs"),
        "screenshots": _screenshots_block(),
        "scope": scope.scope_summary(),
        "warnings": warnings,
    }
