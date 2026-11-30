#!/usr/bin/env python3
"""Safe gitleaks wrapper for secret detection with automatic redaction."""

from __future__ import annotations

import json
import os
import shutil
from subprocess import run
import tempfile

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


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    target_path = args[0]
    binary = shutil.which("gitleaks") or "/opt/tools/bin/gitleaks"

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as report_file:
        report_path = report_file.name

    command = [
        binary,
        "detect",
        "--source", target_path,
        "--report-format", "json",
        "--report-path", report_path,
        "--redact",
        "--no-banner",
    ]

    try:
        result = run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        findings = []
        if os.path.isfile(report_path) and os.path.getsize(report_path) > 0:
            try:
                with open(report_path, "r", encoding="utf-8") as f:
                    raw_findings = json.load(f)
                if isinstance(raw_findings, list):
                    for item in raw_findings:
                        if isinstance(item, dict):
                            item.pop("Secret", None)
                            findings.append(item)
            except json.JSONDecodeError:
                pass

        return {
            "source": target_path,
            "findings_count": len(findings),
            "findings": findings,
            "returncode": result.returncode,
            "stderr": result.stderr,
        }
    finally:
        if os.path.isfile(report_path):
            os.remove(report_path)