#!/usr/bin/env python3
"""Batch 8: append-only JSONL-аудит каждого вызова MCP-инструмента.

Пишем в каталог логов scanner'а (`SCANNER_DATA_DIR/logs`, в контейнере
/opt/data/scanner/logs — его создаёт start-scanner.sh от uid scanner, поэтому
PermissionError здесь не возникает; на случай внешнего переопределения каталог
создаётся best-effort). Ошибка записи НИКОГДА не роняет инструмент — только
предупреждение в stderr.

Поля записи: ts_utc (ISO-8601), tool, args_summary (обезличенное и усечённое),
status (ok/error/confirmation_required), duration_ms, job_id, error_code.
Перед записью запись проходит через wrappers.redaction (CNF-токены,
Bearer/Cookie, API-ключи провайдеров → [REDACTED]).
"""

from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from wrappers.redaction import redact_obj, redact_text

BASE_DIR = Path(os.environ.get("SCANNER_DATA_DIR", str(Path(__file__).resolve().parents[1])))

AUDIT_LOG = Path(
    os.environ.get(
        "SCANNER_MCP_AUDIT_LOG",
        str(BASE_DIR / "logs" / "mcp_audit.jsonl"),
    )
)

AUDIT_MAX_BYTES = 32 * 1024 * 1024  # ротация в .1, как и у wrappers/common.audit

# Обезличивание/усечение аргументов: только короткая сводка, не полный вызов.
MAX_ARGS = 12
MAX_ARG_CHARS = 96
MAX_SUMMARY_CHARS = 512


def summarize_args(args) -> str:
    """Короткая сводка аргументов вызова: усечение + redaction."""
    if not isinstance(args, (list, tuple)):
        return ""
    parts: list[str] = []
    for arg in list(args)[:MAX_ARGS]:
        text = str(arg)
        if len(text) > MAX_ARG_CHARS:
            text = text[:MAX_ARG_CHARS] + "…"
        parts.append(text)
    if len(args) > MAX_ARGS:
        parts.append(f"+{len(args) - MAX_ARGS} more")
    summary = " ".join(parts)
    if len(summary) > MAX_SUMMARY_CHARS:
        summary = summary[:MAX_SUMMARY_CHARS] + "…"
    return redact_text(summary)


def _rotate_if_needed() -> None:
    try:
        if AUDIT_LOG.exists() and AUDIT_LOG.stat().st_size > AUDIT_MAX_BYTES:
            backup = AUDIT_LOG.with_suffix(AUDIT_LOG.suffix + ".1")
            if backup.exists():
                backup.unlink()
            AUDIT_LOG.rename(backup)
    except OSError:
        pass


def audit_call(entry: dict) -> None:
    """Append-only запись одного MCP-вызова. Никогда не бросает исключений."""
    record = {
        "ts_utc": datetime.now(timezone.utc).isoformat(),
        **entry,
    }
    try:
        record = redact_obj(record)
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        _rotate_if_needed()
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
    except Exception as exc:
        # Аудит не имеет права ронять основной инструмент — только warning.
        print(
            f"[scanner-mcp] WARN: MCP audit log write failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
