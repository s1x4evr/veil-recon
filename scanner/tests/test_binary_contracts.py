#!/usr/bin/env python3
"""Контрактные тесты бинарников scanner-образа: CLI-флаги и офлайн JSON-парсеры.

Назначение — ловить поломки CLI-контрактов и формата вывода при сборке
образа-кандидата (`docker build -t scanner-candidate:test scanner/`):

* CLI-флаги сверяются с теми, что РЕАЛЬНО передают `scanner/tools/*.py`
  (источник правды — обёртки, а не список из ТЗ): например, katana-обёртка
  использует `-jsonl` + `-disable-update-check` (не `-duc`), а gitleaks-обёртка
  идёт режимами `dir`/`git` (подкоманда `detect` в 8.30.1 скрыта из `-h`
  и на не-git цели даёт ложный негатив — см. tools/gitleaks.py).
* Офлайн-прогон парсеров (gitleaks --redact, exiftool -j) выполняется
  реальными бинарниками во временных каталогах — без сети.

Поведение вне контейнера (WSL2/CI): если бинарник отсутствует и в PATH,
и в /opt/tools/bin/<tool>, тест делает pytest.skip — локальный pytest
остаётся зелёным (как в test_security_gates.py). Внутри Docker-образа
/opt/tools/bin/* присутствуют и тесты выполняются полностью.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

TOOLBOX = "/opt/tools/bin"
RUN_TIMEOUT = 30  # сек; --help/-h у всех тулзов отвечает мгновенно

# Флаги, которые реально передают scanner/tools/*.py (сверено по обёрткам):
#   httpx.py, dnsx.py, naabu.py, katana.py, subfinder.py, nuclei_audit.py,
#   gobuster.py, ffuf.py, gitleaks.py, testssl.py.
HELP_CONTRACTS: dict[str, list[str]] = {
    "httpx": ["-json", "-silent", "-duc"],
    "dnsx": ["-json", "-silent", "-duc", "-retry"],
    "naabu": ["-json", "-silent", "-duc"],
    # katana-обёртка: -silent -jsonl -depth -crawl-duration -concurrency
    # -rate-limit -timeout -no-color -disable-update-check -e -H -u.
    "katana": ["-json", "-jsonl", "-silent", "-duc", "-depth", "-no-color", "-disable-update-check"],
    "subfinder": ["-silent", "-duc"],
    "nuclei": ["-json-export", "-silent", "-duc", "-ni", "-t", "-sni"],
    # gobuster v3: подкоманды dir/dns/vhost доступны из `gobuster -h`.
    "gobuster": ["dir", "dns", "vhost"],
    "ffuf": ["-u", "-w", "-o", "-of"],
    # gitleaks 8.30.1: обёртка использует dir/git (detect скрыт из -h);
    # флаги --report-format/--report-path/--redact/--no-banner/--log-level.
    "gitleaks": ["dir", "git", "--report-format", "--report-path", "--redact", "--no-banner", "--log-level"],
    "testssl": ["--jsonfile", "--ip", "--openssl", "--openssl-timeout", "--warnings"],
}

# Базовый smoke: достаточно любого успешного --help/-h/--version.
SMOKE_TOOLS = ["wafw00f", "jarm", "usql", "exiftool", "tshark", "findomain"]

SMOKE_PROBES = (["--help"], ["-h"], ["--version"], ["-V"], ["version"])


def resolve_binary(tool: str) -> str | None:
    """Путь к бинарнику: /opt/tools/bin/<tool> приоритетнее PATH.

    None — если бинарник не найден (тест должен сделать skip) или найден
    одноимённый, но заведомо чужой (pip-пакет `httpx` в WSL2/CI).
    """
    candidate = Path(TOOLBOX) / tool
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which(tool)
    if not found:
        return None
    # pip `httpx` (Python-клиент) имеет то же имя, что PD httpx, но другой CLI:
    # его `-h` не печатает usage, а падает с "Option '-h' requires ...".
    # У PD httpx `-h` всегда rc=0 + usage. Нештатный ответ => это не PD httpx.
    if tool == "httpx":
        try:
            probe = _run([found, "-h"])
            text = ((probe.stdout or "") + (probe.stderr or "")).lower()
            if probe.returncode != 0 or "usage" not in text:
                return None
        except (subprocess.TimeoutExpired, OSError):
            return None
    return found


def _run(cmd: list[str], timeout: int = RUN_TIMEOUT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


# Per-tool флаг справки: у testssl.sh `-h` — не help, а флаг host-scan
# (падает с "Fatal error: URI missing"), ему нужен именно `--help`.
HELP_FLAG: dict[str, str] = {"testssl": "--help"}


def _help_text(binary: str, tool: str = "") -> tuple[int, str]:
    proc = _run([binary, HELP_FLAG.get(tool, "-h")])
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


@pytest.mark.parametrize("tool", sorted(HELP_CONTRACTS))
def test_cli_flags_contract(tool: str) -> None:
    """Каждый флаг, реально передаваемый tools/*.py, обязан быть в выводе `-h`."""
    binary = resolve_binary(tool)
    if binary is None:
        pytest.skip(f"{tool} binary is unavailable in this environment")

    help_flag = HELP_FLAG.get(tool, "-h")
    rc, text = _help_text(binary, tool)
    assert rc == 0, f"{tool} {help_flag} exited {rc}:\n{text[-500:]}"
    missing = [flag for flag in HELP_CONTRACTS[tool] if flag not in text]
    assert not missing, f"{tool} {help_flag} no longer advertises flags used by scanner/tools: {missing}"


@pytest.mark.parametrize("tool", SMOKE_TOOLS)
def test_smoke_help_or_version(tool: str) -> None:
    """Базовый smoke: --help/-h/--version отвечает без падения с ошибкой."""
    binary = resolve_binary(tool)
    if binary is None:
        pytest.skip(f"{tool} binary is unavailable in this environment")

    failures: list[str] = []
    for probe in SMOKE_PROBES:
        try:
            proc = _run([binary, *probe])
        except (subprocess.TimeoutExpired, OSError) as exc:
            failures.append(f"{' '.join(probe)}: {exc}")
            continue
        text = ((proc.stdout or "") + (proc.stderr or "")).lower()
        if proc.returncode == 0 or "usage" in text or "version" in text:
            return  # любой успешный проба — контракт smoke выполнен
        failures.append(f"{' '.join(probe)}: rc={proc.returncode} {text[-200:]}")
    pytest.fail(f"{tool}: no probe succeeded: {failures}")


def test_gitleaks_offline_detect_and_redact(tmp_path: Path) -> None:
    """Реальный gitleaks с флагами из tools/gitleaks.py: JSON валиден, секрет --redact."""
    binary = resolve_binary("gitleaks")
    if binary is None:
        pytest.skip("gitleaks binary is unavailable in this environment")

    # Не-git дерево -> dir-режим (см. tools/gitleaks.py::_build_command).
    tree = tmp_path / "plain"
    tree.mkdir()
    fake_pat = "ghp_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"  # фейковый PAT
    (tree / "settings.py").write_text(f'GITHUB_TOKEN = "{fake_pat}"\n', encoding="utf-8")

    report = tmp_path / "report.json"
    cmd = [
        binary,
        "dir",
        str(tree),
        "--report-format",
        "json",
        "--report-path",
        str(report),
        "--redact",
        "--no-banner",
        "--log-level",
        "error",
    ]
    proc = _run(cmd, timeout=120)
    # rc=1 означает «найдены секреты» — это ожидаемо для тестового токена.
    assert proc.returncode in (0, 1), f"gitleaks rc={proc.returncode}: {proc.stderr[-300:]}"
    assert report.is_file(), f"gitleaks report not created: {proc.stderr[-300:]}"

    raw_text = report.read_text(encoding="utf-8", errors="replace")
    findings = json.loads(raw_text)
    assert isinstance(findings, list) and findings, "expected at least one finding"
    assert fake_pat not in raw_text, "--redact failed: raw secret leaked into report"


def test_exiftool_offline_json(tmp_path: Path) -> None:
    """Реальный `exiftool -json` (флаги из tools/exiftool.py) -> валидный JSON-список."""
    binary = resolve_binary("exiftool")
    if binary is None:
        pytest.skip("exiftool binary is unavailable in this environment")

    # Минимальный валидный PNG 1x1.
    png = base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
    )
    sample = tmp_path / "sample.png"
    sample.write_bytes(png)

    proc = _run([binary, "-json", "-charset", "UTF8", str(sample)])
    assert proc.returncode == 0, f"exiftool rc={proc.returncode}: {proc.stderr[-300:]}"
    metadata = json.loads(proc.stdout)
    assert isinstance(metadata, list) and metadata, "expected non-empty JSON list"
    assert metadata[0].get("SourceFile"), "metadata item lacks SourceFile"
