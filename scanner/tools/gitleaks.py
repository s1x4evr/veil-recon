#!/usr/bin/env python3
"""Safe gitleaks wrapper for secret detection with automatic redaction."""

from __future__ import annotations

import json
import os
import shutil
from subprocess import run
import tempfile

from wrappers.archive import is_supported_archive, safe_unpack_context
from wrappers.validation import ValidationError, validate_path_within

DEFAULT_TIMEOUT = 90
ALLOWED_TARGET_DIRS = ["/opt/data/uploads", "/opt/data/scanner/repos", "/opt/scanner"]


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: gitleaks <target_directory>")

    target_path = validate_path_within(str(args[0]), ALLOWED_TARGET_DIRS)

    if not os.path.exists(target_path):
        raise ValidationError(f"Path not found: {target_path}")

    return [target_path]


def _is_git_repo(path: str) -> bool:
    """Best-effort detection of a git work tree at the scan root."""
    marker = os.path.join(path, ".git")
    return os.path.isdir(marker) or os.path.isfile(marker)


def _build_command(
    binary: str,
    scan_mode: str,
    target_path: str,
    report_path: str,
) -> list[str]:
    """gitleaks 8.30.1: цель — позиционный аргумент (`git`/`dir`).

    `detect` скрыт из `-h` и на не-git цели печатает «0 commits scanned /
    no leaks found» с rc=0 — ложный негатив, поэтому режим выбирается по `.git`.
    """
    return [
        binary,
        "git" if scan_mode == "git" else "dir",
        target_path,
        "--report-format",
        "json",
        "--report-path",
        report_path,
        "--redact",
        "--no-banner",
        "--log-level",
        "error",
    ]


def _run_scan(
    binary: str,
    scan_mode: str,
    target_path: str,
    report_path: str,
    timeout: int,
) -> tuple[int, str]:
    result = run(
        _build_command(binary, scan_mode, target_path, report_path),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return result.returncode, (result.stderr or "")


# Git-режим молча даёт пустой отчёт, если репозиторий принадлежит другому uid
# ("dubious ownership") или это не git вообще: gitleaks при этом выходит с кодом 0.
# Такой скан нельзя выдавать за «секретов нет» — нужен пересчёт рабочего дерева.
_GIT_FAILURE_MARKERS = (
    "dubious ownership",
    "not a git repository",
    "fatal: detected",
    "err [git]",
)


def _git_scan_failed(stderr: str) -> bool:
    low = (stderr or "").lower()
    return any(marker in low for marker in _GIT_FAILURE_MARKERS)


def _load_findings(report_path: str) -> list[dict]:
    """Parse the JSON report and strip every raw secret material."""
    findings: list[dict] = []

    if not os.path.isfile(report_path) or os.path.getsize(report_path) == 0:
        return findings

    try:
        with open(report_path, "r", encoding="utf-8") as f:
            raw_findings = json.load(f)
    except (OSError, json.JSONDecodeError):
        return findings

    if not isinstance(raw_findings, list):
        return findings

    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        item.pop("Secret", None)
        # Defensive: если --redact не применился — сырое совпадение наружу не уходит.
        if item.get("Match") not in (None, "", "REDACTED"):
            item["Match"] = "REDACTED"
        findings.append(item)

    return findings


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_path = args[0]
    binary = shutil.which("gitleaks") or "/opt/tools/bin/gitleaks"

    # PR-11: если цель — поддерживаемый архив, безопасно распаковываем его и
    # сканируем извлечённый каталог (dir-режим); временный каталог удаляется
    # гарантированно в finally safe_unpack_context.
    if os.path.isfile(target_path) and is_supported_archive(target_path):
        with safe_unpack_context(target_path) as unpacked_dir:
            return _scan(binary, str(unpacked_dir), timeout, source=target_path)

    return _scan(binary, target_path, timeout, source=target_path)


def _scan(
    binary: str,
    scan_path: str,
    timeout: int,
    *,
    source: str,
) -> dict:
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as report_file:
        report_path = report_file.name

    scan_mode = "git" if _is_git_repo(scan_path) else "dir"
    fallback_reason: str | None = None

    try:
        returncode, stderr = _run_scan(binary, scan_mode, scan_path, report_path, timeout)

        if scan_mode == "git" and (returncode not in (0, 1) or _git_scan_failed(stderr)):
            fallback_reason = (
                "git-mode scan failed (repository ownership or not a git work tree); "
                "rescanned the working tree with dir-mode"
            )
            scan_mode = "dir"
            returncode, stderr = _run_scan(binary, scan_mode, scan_path, report_path, timeout)

        # Код 1 у gitleaks означает «находки есть» — это штатный результат, не ошибка.
        if returncode not in (0, 1):
            return {
                "status": "error",
                "source": source,
                "scan_mode": scan_mode,
                "returncode": returncode,
                "error": (f"gitleaks failed: {stderr.strip()[:300]}"),
            }

        findings = _load_findings(report_path)

        if returncode == 1 and not findings:
            return {
                "status": "error",
                "source": source,
                "scan_mode": scan_mode,
                "returncode": returncode,
                "error": ("gitleaks exited with leaks but the JSON report is empty or unreadable"),
            }

        payload = {
            "status": "success",
            "source": source,
            "scan_mode": scan_mode,
            "leaks_found": bool(findings),
            "findings_count": len(findings),
            "findings": findings,
            "returncode": returncode,
            "stderr": stderr.strip()[:500],
        }
        if fallback_reason:
            payload["fallback_reason"] = fallback_reason
        return payload
    finally:
        if os.path.isfile(report_path):
            os.remove(report_path)
