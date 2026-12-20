#!/usr/bin/env python3
"""SQLite-backed single-use confirmation manager for sensitive scanner operations."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from typing import Any

from .common import BASE_DIR

CONFIRMATION_TTL_SECONDS = 300  # 5 minutes
DB_PATH = BASE_DIR / "assets.db"


class ConfirmationManager:
    """Persistent thread/process-safe store for single-use confirmation tokens."""

    def __init__(self, ttl: int = CONFIRMATION_TTL_SECONDS, db_path: Path = DB_PATH):
        self.ttl = ttl
        self.db_path = db_path

    @staticmethod
    def _now() -> float:
        return datetime.now(timezone.utc).timestamp()

    @staticmethod
    def _compute_hash(tool: str, payload: dict[str, Any]) -> str:
        clean_payload = {k: v for k, v in payload.items() if v is not None}
        canonical = json.dumps(
            {"tool": tool, "payload": clean_payload},
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS confirmations (
                token TEXT PRIMARY KEY,
                action_hash TEXT NOT NULL,
                tool TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        return conn

    def request_token(self, tool: str, details: dict[str, Any]) -> str:
        """Create or return an active confirmation token for the exact action."""
        current_time = self._now()
        action_hash = self._compute_hash(tool, details)

        with self._connect() as conn:
            conn.execute("DELETE FROM confirmations WHERE expires_at <= ?", (current_time,))

            existing = conn.execute(
                """
                SELECT token FROM confirmations
                WHERE tool = ? AND action_hash = ? AND expires_at > ?
                LIMIT 1
                """,
                (tool, action_hash, current_time),
            ).fetchone()

            if existing is not None:
                return str(existing["token"])

            token = f"CNF-{secrets.token_hex(16).upper()}"
            conn.execute(
                """
                INSERT INTO confirmations (token, action_hash, tool, details_json, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    token,
                    action_hash,
                    tool,
                    json.dumps(details, ensure_ascii=False),
                    current_time,
                    current_time + self.ttl,
                ),
            )
            return token

    def verify_and_consume(self, tool: str, token: str, details: dict[str, Any]) -> bool:
        """Verify token against action details and immediately consume it."""
        clean_token = str(token).strip().upper()
        if not clean_token:
            return False

        current_time = self._now()
        action_hash = self._compute_hash(tool, details)

        with self._connect() as conn:
            conn.execute("DELETE FROM confirmations WHERE expires_at <= ?", (current_time,))

            # Batch 20B (P2.6): атомарный SELECT+DELETE одним запросом.
            # Раньше было SELECT -> DELETE по токену: гонка двух параллельных
            # verify() позволяла оба раза получить True (двойное потребление
            # одноразового токена подтверждения).
            cur = conn.execute(
                """
                DELETE FROM confirmations
                WHERE token = ? AND tool = ? AND action_hash = ? AND expires_at > ?
                """,
                (clean_token, tool, action_hash, current_time),
            )
            return cur.rowcount == 1


confirmation_manager = ConfirmationManager()
