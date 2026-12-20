#!/usr/bin/env python3
"""Safe exiftool wrapper for file metadata extraction."""

from __future__ import annotations

import json
import os
import shutil
from subprocess import run

from wrappers.validation import ValidationError, validate_path_within

DEFAULT_TIMEOUT = 20
ALLOWED_BASE_DIRS = ["/opt/data/uploads", "/opt/data/scanner", "/opt/tools"]


def validate(args: list) -> list:
    if not isinstance(args, list) or len(args) != 1:
        raise ValidationError("Usage: exiftool <file_path>")

    file_path = validate_path_within(str(args[0]), ALLOWED_BASE_DIRS)

    if not os.path.isfile(file_path):
        raise ValidationError(f"File not found: {file_path}")

    return [file_path]


def execute(args: list, timeout: int = DEFAULT_TIMEOUT) -> dict:
    file_path = args[0]
    binary = shutil.which("exiftool") or "/usr/bin/exiftool"

    command = [
        binary,
        "-json",
        "-charset", "UTF8",
        file_path,
    ]

    result = run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )

    metadata = []
    if result.stdout.strip():
        try:
            metadata = json.loads(result.stdout)
        except json.JSONDecodeError:
            pass

    return {
        "file": file_path,
        "metadata": metadata[0] if metadata else {},
        "returncode": result.returncode,
        "stderr": result.stderr,
    }