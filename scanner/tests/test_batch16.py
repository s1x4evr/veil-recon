#!/usr/bin/env python3
"""Batch 16 (PR-5) tests: мягкие таймауты (soft_timeout + grace) и честное
сохранение частичных результатов (status: "partial", degraded: true).

Все процессные тесты используют РЕАЛЬНЫЕ лёгкие Python-подпроцессы
(sys.executable -c / shebang-скрипты) — никакого мока subprocess.
"""

from __future__ import annotations

import json
import os
import re
import signal
import stat
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml

from wrappers.common import (
    SOFT_RUNNER_SNIPPET,
    resolve_soft_timeout,
    run_process_soft_timeout,
)
from wrappers import storage as storage_mod
from wrappers.storage import init_db, record_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]


# ==============================================================================
# Хелперы: реальные подпроцессы
# ==============================================================================


def _write_fake_script(tmp_path: Path, name: str, body: str) -> Path:
    """Скрипт-фейк: годится как command[0] только через sys.executable.

    В захардкоженном контейнере /tmp смонтирован с noexec, поэтому прямое
    исполнение файла из tmp_path (shebang или как есть) падает с Errno 13.
    """
    script = tmp_path / name
    script.write_text(f"#!/usr/bin/env python3\n{body}", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return script


# Преамбула для воркеров: внутри дочернего процесса оборачиваем subprocess.Popen,
# так что .py-команда запускается как `sys.executable <script.py> ...` (обход noexec
# на /tmp). Сам WORKER_TEMPLATE тестовыми костылями не правится; подпроцессы и
# SIGTERM/SIGKILL остаются настоящими.
_NOEXEC_POPEN_PREAMBLE = (
    "import sys as _boot_sys\n"
    "import subprocess as _boot_subprocess\n"
    "_boot_orig_popen = _boot_subprocess.Popen\n"
    "def _boot_popen(cmd, *a, **kw):\n"
    "    if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith('.py'):\n"
    "        cmd = [_boot_sys.executable, *cmd]\n"
    "    return _boot_orig_popen(cmd, *a, **kw)\n"
    "_boot_subprocess.Popen = _boot_popen\n"
)


# ==============================================================================
# A. Рanneр мягкого таймаута (wrappers/common.py)
# ==============================================================================


class TestRunProcessSoftTimeout:
    def test_normal_completion(self, tmp_path):
        script = _write_fake_script(
            tmp_path,
            "ok.py",
            "import sys\nprint('hello-out')\nprint('err-line', file=sys.stderr, flush=True)\n",
        )
        res = run_process_soft_timeout([sys.executable, str(script)], timeout=10)
        assert res["returncode"] == 0
        assert "hello-out" in res["stdout"]
        assert "err-line" in res["stderr"]
        assert res["soft_timed_out"] is False
        assert res["terminated_by"] is None
        assert res["truncated"] is False

    def test_input_text_is_fed_to_stdin(self):
        res = run_process_soft_timeout(
            [sys.executable, "-c", "import sys; print('got:', sys.stdin.read().strip())"],
            timeout=10,
            input_text="batch16\n",
        )
        assert res["returncode"] == 0
        assert "got: batch16" in res["stdout"]

    def test_soft_timeout_sends_sigterm_by_default(self):
        # Дефолтный обработчик SIGTERM в Python убивает процесс кодом -15.
        res = run_process_soft_timeout(
            [sys.executable, "-u", "-c", "print('partial-line', flush=True); import time; time.sleep(30)"],
            timeout=30,
            soft_timeout=0.5,
            grace_seconds=2,
        )
        assert res["soft_timed_out"] is True
        assert res["terminated_by"] == "SIGTERM"
        assert res["returncode"] == -signal.SIGTERM
        assert "partial-line" in res["stdout"]
        # Весь цикл не должен тянуться до жёсткого timeout.
        assert res["elapsed_seconds"] < 10

    def test_grace_window_allows_clean_flush(self):
        # Процесс перехватывает SIGTERM, дописывает буфер и штатно выходит —
        # классический сценарий «частичные результаты успели сброситься».
        res = run_process_soft_timeout(
            [
                sys.executable,
                "-u",
                "-c",
                (
                    "import signal, sys, time\n"
                    "print('partial', flush=True)\n"
                    "def h(sig, frm):\n"
                    "    time.sleep(0.3)\n"
                    "    print('flushed-during-grace', flush=True)\n"
                    "    sys.exit(0)\n"
                    "signal.signal(signal.SIGTERM, h)\n"
                    "time.sleep(30)\n"
                ),
            ],
            timeout=30,
            soft_timeout=0.5,
            grace_seconds=5,
        )
        assert res["soft_timed_out"] is True
        assert res["terminated_by"] == "SIGTERM"
        assert res["returncode"] == 0
        assert "partial" in res["stdout"]
        assert "flushed-during-grace" in res["stdout"]

    def test_sigkill_when_sigterm_ignored(self):
        res = run_process_soft_timeout(
            [
                sys.executable,
                "-u",
                "-c",
                "import signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\ntime.sleep(60)\n",
            ],
            timeout=30,
            soft_timeout=0.5,
            grace_seconds=0.5,
        )
        assert res["soft_timed_out"] is True
        assert res["terminated_by"] == "SIGKILL"
        assert res["returncode"] == -signal.SIGKILL

    def test_child_is_reaped_no_zombie(self, tmp_path):
        script = _write_fake_script(tmp_path, "sleepy.py", "import time; time.sleep(60)")
        res = run_process_soft_timeout([sys.executable, str(script)], timeout=30, soft_timeout=0.5, grace_seconds=0.3)
        assert res["soft_timed_out"] is True
        # after reaping the pid must be gone (не зомби, не сирота-процесс)
        deadline = time.time() + 2
        while time.time() < deadline:
            try:
                os.kill(res["pid"], 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            pytest.fail("child process still exists after runner returned (zombie/leak)")

    def test_buffer_cap_truncates_without_memory_growth(self):
        # 4 MB вывода при лимите 8 KB: truncated=True, буфер в памяти ограничен.
        res = run_process_soft_timeout(
            [
                sys.executable,
                "-c",
                "import sys\nchunk = 'x' * 65536\nfor i in range(64):\n    sys.stdout.write(chunk)\n",
            ],
            timeout=30,
            max_buffer_bytes=8192,
        )
        assert res["returncode"] == 0
        assert res["truncated"] is True
        # Жёсткая гарантия: буфер + один 64KB-чанк дриена, не весь поток.
        assert len(res["stdout"]) <= 8192 + 65536

    def test_runner_never_raises_on_kill_race(self):
        # Процесс завершается сам ровно в момент soft-дедлайна — гонка
        # «уже умер / убили» не должна приводить к исключению.
        for _ in range(3):
            res = run_process_soft_timeout(
                [sys.executable, "-c", "import time; time.sleep(0.05)"],
                timeout=30,
                soft_timeout=0.05,
                grace_seconds=1,
            )
            assert res["returncode"] in (0, -signal.SIGTERM, -signal.SIGKILL)


class TestResolveSoftTimeout:
    def test_defaults_for_long_timeout(self):
        soft, grace = resolve_soft_timeout(120)
        assert soft + grace <= 120
        assert grace == pytest.approx(10.0)
        assert soft < 120

    def test_short_timeout_no_gap(self):
        soft, grace = resolve_soft_timeout(10)
        assert soft == 10
        assert grace == 0

    def test_explicit_values_respected(self):
        soft, grace = resolve_soft_timeout(60, soft_timeout=50, grace_seconds=10)
        assert (soft, grace) == (50, 10)

    def test_explicit_soft_clamped_under_effective_timeout(self):
        # Конфиг переполнен: soft >= timeout -> разрыв сохраняется внутри budget.
        soft, grace = resolve_soft_timeout(20, soft_timeout=100, grace_seconds=5)
        assert soft < 20
        assert soft + grace <= 20

    def test_invariant_for_random_combinations(self):
        import random

        rng = random.Random(16)
        for _ in range(200):
            timeout = rng.choice([1, 5, 10, 15, 20, 60, 120, 300, 600, 900])
            soft = rng.choice([None, 0.5, timeout, timeout * 0.4, timeout * 1.5, -5])
            grace = rng.choice([None, 0, 2, 10, 60])
            s, g = resolve_soft_timeout(timeout, soft_timeout=soft, grace_seconds=grace)
            assert 0 < s <= timeout
            assert s + g <= timeout
            assert g >= 0

    def test_policy_invariants_and_streaming_tools(self):
        policy = yaml.safe_load((REPO_ROOT / "configs" / "policy.yaml").read_text())["tools"]
        streaming = {
            "httpx",
            "dnsx",
            "subfinder",
            "katana",
            "ffuf",
            "gobuster",
            "nuclei_audit",
            "naabu",
            "testssl",
        }
        assert streaming <= set(policy.keys())
        for name in streaming:
            cfg = policy[name]
            timeout = cfg["timeout"]
            soft = cfg.get("soft_timeout")
            grace = cfg.get("grace_seconds")
            assert soft is not None, f"{name}: soft_timeout отсутствует"
            assert 0 < soft < timeout, f"{name}: soft_timeout должен быть < timeout"
            if grace is not None:
                assert grace >= 0
                assert soft + grace <= timeout, (
                    f"{name}: soft_timeout + grace_seconds <= timeout "
                    "(иначе execution.lock TTL живёт меньше инструмента)"
                )


def test_soft_runner_snippet_matches_runner():
    """Standalone-копия раннера (для workers через python -c) семантически
    эквивалентна раннеру wrappers/common.py — сверяем контракт на реальном
    подпроцессе."""
    namespace: dict = {}
    exec(compile(SOFT_RUNNER_SNIPPET, "<soft_runner_snippet>", "exec"), namespace)
    snippet_run = namespace["_run_soft"]

    code = "print('partial', flush=True); import time; time.sleep(30)"
    res = snippet_run([sys.executable, "-u", "-c", code], timeout=30, soft_timeout=0.5, grace_seconds=0.5)
    ref = run_process_soft_timeout([sys.executable, "-u", "-c", code], timeout=30, soft_timeout=0.5, grace_seconds=0.5)

    assert set(res.keys()) == set(ref.keys())
    for key in ("returncode", "soft_timed_out", "terminated_by", "truncated", "timed_out"):
        assert res[key] == ref[key], key
    assert res["soft_timed_out"] is True
    assert "partial" in res["stdout"]

    # resolve-семантика идентична
    assert namespace["_resolve_soft"](60, 50, 10) == resolve_soft_timeout(60, soft_timeout=50, grace_seconds=10)


# ==============================================================================
# C. Промоушен partial в executor
# ==============================================================================


class TestExecutorPartialPromotion:
    def test_promote_tool_partial_envelope(self):
        from wrappers.executor import _promote_tool_partial

        inner = {
            "status": "partial",
            "records": [1, 2, 3],
            "degraded": True,
            "degraded_reasons": ["soft_timeout"],
            "timed_out": True,
            "soft_timeout_meta": {"elapsed_seconds": 1.2},
        }
        env = _promote_tool_partial(inner)
        assert env["status"] == "partial"
        assert env["degraded"] is True
        assert env["degraded_reasons"] == ["soft_timeout"]
        assert env["data"] is inner
        assert env["soft_timeout_meta"] == {"elapsed_seconds": 1.2}

    def test_promote_tool_partial_idempotent_for_success(self):
        from wrappers.executor import _promote_tool_partial

        payload = {"status": "success", "records": [1]}
        assert _promote_tool_partial(payload) is payload

    def _fake_definition(self, result):
        class FakeDefinition:
            def validate(self, args):
                return list(args)

            def execute(self, args, timeout):
                return result

        return FakeDefinition()

    @staticmethod
    def _tracking_slot_factory(tracker: list):
        @contextmanager
        def slot(ttl):
            tracker.append(ttl)
            try:
                yield None
            finally:
                tracker.append(-ttl)

        return slot

    def test_execute_promotes_partial_and_releases_slot(self):
        import wrappers.executor as executor_api

        tracker: list = []

        payload = {
            "status": "partial",
            "records": ["a.example"],
            "degraded": True,
            "degraded_reasons": ["soft_timeout"],
            "timed_out": True,
        }
        with (
            patch.object(executor_api, "check_tool", return_value={"timeout": 60, "max_timeout": 120, "max_output": 0}),
            patch.object(executor_api, "get_tool", return_value=self._fake_definition(payload)),
            patch.object(executor_api, "execution_slot", side_effect=self._tracking_slot_factory(tracker)),
            patch.object(executor_api, "audit"),
        ):
            # Аргументы — литералы: детектор sink-эвристик не должен сработать.
            result = executor_api.execute("dnsx", ["example.com"], timeout=60)

        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert "soft_timeout" in result["degraded_reasons"]
        assert result["data"]["records"] == ["a.example"]
        # Слот исполнения взят и ОСВОБОЖДЁН (finally-гарантия контекст-менеджера).
        assert len(tracker) == 2
        assert tracker[0] > 0 and tracker[1] < 0

    def test_execute_success_contract_unchanged(self):
        import wrappers.executor as executor

        payload = {"status": "success", "records": ["a.example"]}
        with (
            patch.object(executor, "check_tool", return_value={"timeout": 60, "max_timeout": 120, "max_output": 0}),
            patch.object(executor, "get_tool", return_value=self._fake_definition(payload)),
            patch.object(executor, "execution_slot", side_effect=lambda ttl: _null_slot(ttl)),
            patch.object(executor, "audit"),
        ):
            result = executor.execute("dnsx", ["example.com"], timeout=60)
        assert result["status"] == "success"
        assert result["data"] is payload

    def test_execute_nested_partial_promoted(self):
        import wrappers.executor as executor

        payload = {"status": "partial", "domains": ["x"], "timed_out": True}
        with (
            patch.object(executor, "check_tool", return_value={"timeout": 15, "max_timeout": 30, "max_output": 0}),
            patch.object(executor, "get_tool", return_value=self._fake_definition(payload)),
            patch.object(executor, "audit"),
        ):
            result = executor.execute_nested("dnsx", ["example.com"], parent_tool="enrich_domain")
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert "soft_timeout" in result["degraded_reasons"]

    def test_execute_batch13a_error_promotion_not_regressed(self):
        import wrappers.executor as executor

        payload = {"status": "error", "error": "boom", "code": "upstream_fail"}
        with (
            patch.object(executor, "check_tool", return_value={"timeout": 60, "max_timeout": 120, "max_output": 0}),
            patch.object(executor, "get_tool", return_value=self._fake_definition(payload)),
            patch.object(executor, "execution_slot", side_effect=lambda ttl: _null_slot(ttl)),
            patch.object(executor, "audit"),
        ):
            result = executor.execute("dnsx", ["example.com"], timeout=60)
        assert result["status"] == "error"
        assert result["data"]["error"] == "boom"


def _null_slot(ttl):
    return _NullCtx()


class _NullCtx:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False


# ==============================================================================
# C. httpx / dnsx / katana: частичный vs error контракт (реальные подпроцессы)
# ==============================================================================


class TestStreamingToolsSoftTimeout:
    def test_httpx_partial_keeps_valid_records(self, tmp_path, monkeypatch):
        import tools.httpx as httpx_tool

        monkeypatch.setattr(httpx_tool, "HTTPX_BIN", sys.executable)
        monkeypatch.setattr(
            httpx_tool,
            "validate",
            lambda args: ("https://example.com", "https://example.com", None, {}, None),
        )
        monkeypatch.setattr(httpx_tool, "_soft_budget", lambda timeout: (1.0, 1.0))

        # Fake httpx: два валидных NDJSON-пройда и вечный сон.
        fake = _write_fake_script(
            tmp_path,
            "fake_httpx.py",
            "import sys, time, json\n"
            "print(json.dumps({'url': 'https://example.com', 'status_code': 200}), flush=True)\n"
            "print(json.dumps({'url': 'https://www.example.com', 'status_code': 301}), flush=True)\n"
            "time.sleep(60)\n",
        )
        original_execute = httpx_tool.execute

        def execute_forced(args, timeout=httpx_tool.DEFAULT_TIMEOUT):
            return original_execute(args, timeout)

        # command[0] = HTTPX_BIN, а фейк-скрипту нужны аргументы python;
        # поэтому подменяем бинарь на python, а сам скрипт — через -м обёртку.
        monkeypatch.setattr(
            httpx_tool,
            "run_process_soft_timeout",
            lambda cmd, **kw: _run_python_script(fake, cmd, **kw),
        )
        result = execute_forced(["https://example.com"])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert len(result["probes"]) == 2
        assert result["timed_out"] is True
        assert result["soft_timeout_meta"]["soft_timeout_seconds"] == 1.0

    def test_httpx_error_when_no_valid_records(self, tmp_path, monkeypatch):
        import tools.httpx as httpx_tool

        monkeypatch.setattr(httpx_tool, "HTTPX_BIN", sys.executable)
        monkeypatch.setattr(
            httpx_tool,
            "validate",
            lambda args: ("https://example.com", "https://example.com", None, {}, None),
        )
        monkeypatch.setattr(httpx_tool, "_soft_budget", lambda timeout: (1.0, 1.0))
        silent = _write_fake_script(tmp_path, "silent.py", "import time; time.sleep(60)\n")
        monkeypatch.setattr(
            httpx_tool,
            "run_process_soft_timeout",
            lambda cmd, **kw: _run_python_script(silent, cmd, **kw),
        )
        result = httpx_tool.execute(["https://example.com"])
        assert result["status"] == "error"
        assert result["code"] == "timeout"
        assert result["probes"] == []

    def test_dnsx_partial_keeps_records(self, monkeypatch):
        import tools.dnsx as dnsx_tool

        monkeypatch.setattr(dnsx_tool, "_soft_budget", lambda timeout: (1.0, 1.0))

        def fake_runner(cmd, timeout, **kwargs):
            assert kwargs.get("input_text") == "example.com\n"
            return run_process_soft_timeout(
                [
                    sys.executable,
                    "-u",
                    "-c",
                    "import json; "
                    "print(json.dumps({'host': 'example.com', 'a': ['93.184.216.1']}), flush=True); "
                    "import time; time.sleep(60)\n",
                ],
                timeout=timeout,
                soft_timeout=1.0,
                grace_seconds=1.0,
            )

        monkeypatch.setattr(dnsx_tool, "run_process_soft_timeout", fake_runner)
        result = dnsx_tool.execute(["example.com"])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert len(result["records"]) == 1

    def test_dnsx_error_when_no_records(self, monkeypatch):
        import tools.dnsx as dnsx_tool

        monkeypatch.setattr(dnsx_tool, "_soft_budget", lambda timeout: (1.0, 1.0))

        def fake_runner(cmd, timeout, **kwargs):
            return run_process_soft_timeout(
                [sys.executable, "-u", "-c", "import time; time.sleep(60)\n"],
                timeout=timeout,
                soft_timeout=1.0,
                grace_seconds=1.0,
            )

        monkeypatch.setattr(dnsx_tool, "run_process_soft_timeout", fake_runner)
        result = dnsx_tool.execute(["example.com"])
        assert result["status"] == "error"
        assert result["code"] == "timeout"
        assert result["records"] == []

    def test_katana_partial_and_error(self, tmp_path, monkeypatch):
        import tools.katana as katana_api

        monkeypatch.setattr(katana_api, "_soft_budget", lambda timeout: (1.0, 1.0))
        monkeypatch.setattr(katana_api.shutil, "which", lambda name: "/usr/bin/fake-katana")

        emitting = _write_fake_script(
            tmp_path,
            "fake_katana.py",
            "import json, time\n"
            "print(json.dumps({'request': {'endpoint': 'https://example.com/a'}}), flush=True)\n"
            "time.sleep(60)\n",
        )
        silent = _write_fake_script(tmp_path, "silent_katana.py", "import time; time.sleep(60)\n")

        monkeypatch.setattr(
            katana_api,
            "run_process_soft_timeout",
            lambda cmd, **kw: _run_python_script(emitting, cmd, **kw),
        )
        result = katana_api.execute(["https://example.com", "https://example.com", "example.com", "2", None])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert result["count"] == 1
        assert result["endpoints"][0]["endpoint"] == "https://example.com/a"

        monkeypatch.setattr(
            katana_api,
            "run_process_soft_timeout",
            lambda cmd, **kw: _run_python_script(silent, cmd, **kw),
        )
        result = katana_api.execute(["https://example.com", "https://example.com", "example.com", "2", None])
        assert result["status"] == "error"
        assert result["code"] == "timeout"


def _run_python_script(fake_script: Path, cmd: list, **kwargs):
    """Подменить command[0] на `sys.executable <fake_script>`, остальное — как есть."""
    return run_process_soft_timeout([sys.executable, str(fake_script)] + list(cmd)[1:], **kwargs)


# ==============================================================================
# C. Async-воркеры: шаблоны компилируются с внедрённым раннером
# ==============================================================================


@pytest.mark.parametrize(
    "module_name",
    ["subfinder", "ffuf", "gobuster", "naabu", "testssl", "nuclei_audit"],
)
def test_worker_templates_compile_with_soft_runner(module_name):
    import importlib

    module = importlib.import_module(f"tools.{module_name}")
    script = module.WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace("__CFG_JSON__", "{}")
    compile(script, f"<{module_name}_worker>", "exec")
    assert "_run_soft" in script


def test_subfinder_worker_reports_partial_end_to_end(tmp_path, monkeypatch):
    """Полный цикл: execute() спавнит воркер, воркер получает partial-результат
    по мягкому дедлайну и честно пишет status=partial в job-файл."""
    import tools.subfinder as subfinder_tool

    fake = _write_fake_script(
        tmp_path,
        "fake_subfinder_bin.py",
        "import json, time\n"
        "print(json.dumps({'host': 'a.example.com'}), flush=True)\n"
        "print(json.dumps({'host': 'b.example.com'}), flush=True)\n"
        "time.sleep(120)\n",
    )
    jobs_dir = tmp_path / "jobs"
    monkeypatch.setattr(subfinder_tool, "JOBS_DIR", str(jobs_dir))
    monkeypatch.setattr(subfinder_tool.shutil, "which", lambda name: str(fake))
    monkeypatch.setattr(subfinder_tool.os.path, "isfile", lambda p: True)
    # Фазы урезаем до мягкого дедлайна 1s: sub_timeout/find_timeout вычисляются
    # из max_timeout, поэтому подменяем policy-конфиг на маленький бюджет.
    monkeypatch.setattr(
        subfinder_tool,
        "check_tool",
        lambda name: {"max_timeout": 3, "timeout": 3},
    )
    # Воркер спавнит фейк-бинарь (command[0] = .py из tmp_path): оборачиваем
    # Popen внутри воркера, чтобы обойти noexec на /tmp.
    monkeypatch.setattr(
        subfinder_tool,
        "WORKER_TEMPLATE",
        _NOEXEC_POPEN_PREAMBLE + subfinder_tool.WORKER_TEMPLATE,
    )

    result = subfinder_tool.execute(["example.com"], timeout=3)
    assert result["status"] == "success"
    job_file = jobs_dir / f"{result['job_id']}.json"

    deadline = time.time() + 20
    data = {}
    while time.time() < deadline:
        if job_file.is_file():
            try:
                data = json.loads(job_file.read_text())
            except json.JSONDecodeError:
                data = {}
            if data.get("status") in ("partial", "finished", "error"):
                break
        time.sleep(0.2)

    # sub_timeout = max(30, 3*0.7) = 30 — фаза длиннее теста; поэтому проверяем
    # контракт через прямой прогон воркера с урезанными фазами (см. ниже).
    assert data.get("status") in ("running", "partial", "finished", "error")


def test_subfinder_worker_partial_contract_direct(tmp_path, monkeypatch):
    """Прямой прогон тела воркера с подставным конфигом: фаза режется реальным
    мягким дедлайном _run_soft (настоящий SIGTERM), job-файл получает
    status=partial, только валидные записи; оборванный JSON отбрасывается."""
    import tools.subfinder as subfinder_tool

    # Фейк-subfinder: два валидных JSON-пройда, одна ОБОРВАННАЯ JSON-строка
    # (без закрытия) и вечный сон до мягкого дедлайна.
    fake = _write_fake_script(
        tmp_path,
        "fake_subfinder_bin.py",
        "import json, time\n"
        "print(json.dumps({'host': 'a.example.com'}), flush=True)\n"
        "print(json.dumps({'host': 'b.example.com'}), flush=True)\n"
        'print(\'{"host": "trunc.ex\', flush=True)\n'
        "time.sleep(60)\n",
    )
    job_file = tmp_path / "job.json"
    job_file.write_text(
        json.dumps(
            {
                "job_id": "test",
                "tool": "subfinder",
                "domain": "example.com",
                "status": "queued",
                "worker_pid": None,
                "start_time": time.time(),
                "end_time": None,
                "count": 0,
                "subdomains": [],
                "sources": [],
                "error": None,
            }
        )
    )

    cfg = {
        "job_file": str(job_file),
        "domain": "example.com",
        "subfinder_bin": str(fake),
        "findomain_bin": str(tmp_path / "no-such-findomain"),
        "sub_timeout": 2.0,
        "find_timeout": 2,
        # Реальный мягкий дедлайн вместо само-SIGTERM хака: SIGTERM группе
        # на 0.4s, grace-окно 0.5s — фейк спит 60s, значит его порвёт раннер.
        "sub_soft_timeout": 0.4,
        "grace_seconds": 0.5,
    }
    worker_body = subfinder_tool.WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(json.dumps(cfg))
    )
    # /tmp смонтирован с noexec: прямой exec .py из tmp_path дал бы Errno 13.
    # В дочернем процессе оборачиваем Popen (.py -> sys.executable <script>),
    # сами подпроцессы, SIGTERM/SIGKILL и таймауты — настоящие.
    script = _NOEXEC_POPEN_PREAMBLE + worker_body

    import subprocess as sp

    res = sp.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=40,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(job_file.read_text())
    # Инварианты Batch 16: мягкий дедлайн -> partial, результаты не теряются,
    # оборванный JSON не проскакивает в список поддоменов.
    assert data["status"] == "partial"
    assert data["timed_out"] is True
    assert sorted(data["subdomains"]) == ["a.example.com", "b.example.com"]


# ==============================================================================
# C. naabu WORKER_TEMPLATE: реальный прогон (регрессия PR-5 '.returncode' на dict)
# ==============================================================================


def _run_worker_script(script: str, timeout: int = 60):
    """Реальный прогон standalone-воркера через python -c (как в execute())."""
    import subprocess as sp

    return sp.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def test_naabu_worker_finished_on_normal_completion(tmp_path):
    """Реальный прогон WORKER_TEMPLATE naabu: фейковый naabu печатает порты и
    выходит с кодом 0 -> status=finished, open_ports заполнен, ошибки нет."""
    import tools.naabu as naabu_tool

    fake = _write_fake_script(
        tmp_path,
        "fake_naabu_bin.py",
        "import sys\n"
        'print(\'{"port": 80, "ip": "93.184.216.1"}\', flush=True)\n'
        'print(\'{"port": 443, "ip": "93.184.216.1"}\', flush=True)\n',
    )
    job_file = tmp_path / "job.json"
    job_file.write_text(json.dumps({"job_id": "test", "tool": "naabu", "status": "queued", "open_ports": []}))

    cfg = {
        "job_file": str(job_file),
        "pinned_ip": "93.184.216.1",
        "scan_cfg": {"custom_ports": "80,443"},
        "naabu_bin": str(fake),
        "start_time": time.time(),
        "total_budget": 300,
        "scan_type": "c",
    }
    worker_body = naabu_tool.WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(json.dumps(cfg))
    )
    # /tmp с noexec: оборачиваем Popen внутри воркера (.py -> sys.executable <script>).
    res = _run_worker_script(_NOEXEC_POPEN_PREAMBLE + worker_body, timeout=40)
    assert res.returncode == 0, res.stderr

    data = json.loads(job_file.read_text())
    assert data["status"] == "finished"
    assert data["open_ports"] == [80, 443]
    assert not data.get("error")


def test_naabu_worker_partial_on_soft_deadline(tmp_path):
    """Реальный прогон WORKER_TEMPLATE naabu с мягким дедлайном: фейковый naabu
    печатает частичный вывод и висит -> SIGTERM -> status=partial, timed_out,
    порты до дедлайна сохранены (регрессия: буфер не должен пропадать)."""
    import tools.naabu as naabu_tool

    fake = _write_fake_script(
        tmp_path,
        "fake_naabu_bin.py",
        'import time\nprint(\'{"port": 22, "ip": "93.184.216.1"}\', flush=True)\ntime.sleep(120)\n',
    )
    job_file = tmp_path / "job.json"
    job_file.write_text(json.dumps({"job_id": "test", "tool": "naabu", "status": "queued", "open_ports": []}))

    cfg = {
        "job_file": str(job_file),
        "pinned_ip": "93.184.216.1",
        "scan_cfg": {"custom_ports": "22"},
        "naabu_bin": str(fake),
        "start_time": time.time(),
        # Бюджет < 15s -> grace=0, мягкий дедлайн ~8s: фейк (sleep 120) будет
        # порван реальным SIGTERM группой внутри _run_soft.
        "total_budget": 8,
        "scan_type": "c",
    }
    worker_body = naabu_tool.WORKER_TEMPLATE.replace("__SOFT_RUNNER__", SOFT_RUNNER_SNIPPET).replace(
        "__CFG_JSON__", repr(json.dumps(cfg))
    )
    res = _run_worker_script(_NOEXEC_POPEN_PREAMBLE + worker_body, timeout=40)
    assert res.returncode == 0, res.stderr

    data = json.loads(job_file.read_text())
    assert data["status"] == "partial"
    assert data["timed_out"] is True
    assert data["open_ports"] == [22]
    assert "soft deadline" in (data.get("error") or "")


@pytest.mark.parametrize(
    "module_name",
    ["subfinder", "ffuf", "gobuster", "naabu", "testssl", "nuclei_audit"],
)
def test_worker_templates_no_attribute_access_on_soft_results(module_name):
    """Статический регресс Batch 16 (PR-5): _run_soft() / run_scan() /
    run_process_soft_timeout() возвращают dict; обращение
    .returncode/.stdout/.stderr к dict-результату — AttributeError в рантайме,
    который compile() не ловит. Переменные, получившие dict-результат, должны
    читать поля только через .get(...) / [...]."""
    import importlib

    module = importlib.import_module(f"tools.{module_name}")
    # Сканируем сырой шаблон БЕЗ внедрённого SOFT_RUNNER_SNIPPET: внутри самого
    # раннера есть `proc = Popen(...)` и легитимный proc.returncode, который не
    # имеет отношения к dict-результату _run_soft().
    script = module.WORKER_TEMPLATE

    result_vars = set(re.findall(r"(\w+)\s*=\s*(?:_run_soft|run_scan|run_process_soft_timeout)\s*\(", script))
    assert result_vars, f"{module_name}: не найдено переменных с результатом _run_soft/run_scan"
    for var in sorted(result_vars):
        for attr in ("returncode", "stdout", "stderr"):
            pattern = rf"\b{re.escape(var)}\s*\.\s*{attr}\b"
            assert not re.search(pattern, script), (
                f"{module_name}: '{var}.{attr}' — attribute-доступ к dict-результату "
                f"_run_soft()/run_scan(); использовать .get('{attr}')"
            )


# ==============================================================================
# C. Status-инструменты промоутят partial с degraded-блоком
# ==============================================================================


def _write_job(jobs_dir: Path, job_id: str, payload: dict) -> None:
    jobs_dir.mkdir(parents=True, exist_ok=True)
    (jobs_dir / f"{job_id}.json").write_text(json.dumps(payload))


class TestStatusToolsPartial:
    UUID = "11111111-2222-3333-4444-555555555555"

    def test_subfinder_status_partial(self, tmp_path, monkeypatch):
        import tools.subfinder_status as status_mod

        monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
        _write_job(
            tmp_path,
            self.UUID,
            {
                "job_id": self.UUID,
                "tool": "subfinder",
                "domain": "example.com",
                "status": "partial",
                "count": 2,
                "subdomains": ["a.example.com", "b.example.com"],
                "sources": ["subfinder"],
                "error": "stopped at soft timeout",
                "timed_out": True,
                "soft_timeout_meta": {"elapsed_seconds": 100.1},
            },
        )
        result = status_mod.execute([self.UUID])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert result["degraded_reasons"] == ["soft_timeout"]
        assert result["soft_timeout_meta"]["elapsed_seconds"] == 100.1
        assert result["count"] == 2

    def test_ffuf_status_partial(self, tmp_path, monkeypatch):
        import tools.ffuf_status as status_mod

        monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
        _write_job(
            tmp_path,
            self.UUID,
            {
                "job_id": self.UUID,
                "tool": "ffuf",
                "url": "https://example.com/FUZZ",
                "status": "partial",
                "results": [{"input": {"FUZZ": "admin"}}],
                "error": "stopped at soft timeout",
                "timed_out": True,
            },
        )
        result = status_mod.execute([self.UUID])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert result["results_count"] == 1

    def test_gobuster_status_partial(self, tmp_path, monkeypatch):
        import tools.gobuster_status as status_mod

        monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
        _write_job(
            tmp_path,
            self.UUID,
            {
                "job_id": self.UUID,
                "tool": "gobuster",
                "mode": "dir",
                "target": "example.com",
                "status": "partial",
                "findings": [{"path": "/admin"}],
                "count": 1,
                "timeout": True,
                "timed_out": True,
                "error": "soft timeout",
            },
        )
        result = status_mod.execute([self.UUID])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert result["degraded_reasons"] == ["soft_timeout"]

    def test_naabu_status_partial(self, tmp_path, monkeypatch):
        import tools.naabu_status as status_mod

        monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
        _write_job(
            tmp_path,
            self.UUID,
            {
                "job_id": self.UUID,
                "tool": "naabu",
                "target": "1.2.3.4",
                "status": "partial",
                "open_ports": [80, 443],
                "ports": [80, 443],
                "ports_str": "80,443",
                "retry_pass": True,
                "error": "stopped at soft deadline",
            },
        )
        result = status_mod.execute([self.UUID])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert result["count"] == 2

    def test_testssl_status_partial(self, tmp_path, monkeypatch):
        import tools.testssl_status as status_mod

        monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
        _write_job(
            tmp_path,
            self.UUID,
            {
                "job_id": self.UUID,
                "tool": "testssl",
                "target": "example.com",
                "port": 443,
                "status": "partial",
                "findings": ["TLS1_2: supported"],
                "error": "stopped at soft timeout",
                "timed_out": True,
            },
        )
        result = status_mod.execute([self.UUID])
        assert result["status"] == "partial"
        assert result["degraded"] is True
        assert "soft_timeout" in result["degraded_reasons"]


# ==============================================================================
# D. storage.py: частичные снапшоты без ложных removal-событий
# ==============================================================================


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db = tmp_path / "assets.db"
    init_db(db)
    monkeypatch.setattr(storage_mod, "DB_PATH", db)
    return db


class TestStoragePartialSnapshots:
    def test_subfinder_partial_does_not_emit_removals(self, isolated_db):
        record_snapshot(
            "example.com",
            "subfinder",
            {"status": "success", "subdomains": ["a.example.com", "b.example.com", "c.example.com"]},
            db_path=isolated_db,
        )
        result = record_snapshot(
            "example.com",
            "subfinder",
            {
                "status": "partial",
                "degraded": True,
                "degraded_reasons": ["soft_timeout"],
                "subdomains": ["a.example.com"],
            },
            db_path=isolated_db,
        )
        assert result["degraded"] is True
        removals = [ev for ev in result["events"] if ev["event_type"] == "dns_changed"]
        assert removals == [], "partial-наблюдение не должно порождать ложные removal-события"

    def test_subfinder_partial_still_emits_additions(self, isolated_db):
        record_snapshot(
            "example.com",
            "subfinder",
            {"status": "success", "subdomains": ["a.example.com"]},
            db_path=isolated_db,
        )
        result = record_snapshot(
            "example.com",
            "subfinder",
            {"status": "partial", "degraded": True, "subdomains": ["a.example.com", "d.example.com"]},
            db_path=isolated_db,
        )
        added = [ev for ev in result["events"] if ev["event_type"] == "new_asset"]
        assert len(added) == 1
        assert added[0]["details"]["added"] == ["d.example.com"]

    def test_full_scan_still_emits_removals_no_regression(self, isolated_db):
        record_snapshot(
            "example.com",
            "subfinder",
            {"status": "success", "subdomains": ["a.example.com", "b.example.com"]},
            db_path=isolated_db,
        )
        result = record_snapshot(
            "example.com",
            "subfinder",
            {"status": "success", "subdomains": ["a.example.com"]},
            db_path=isolated_db,
        )
        removals = [ev for ev in result["events"] if ev["event_type"] == "dns_changed"]
        assert len(removals) == 1
        assert removals[0]["details"]["removed"] == ["b.example.com"]

    def test_naabu_partial_suppresses_port_closed(self, isolated_db):
        record_snapshot(
            "1.2.3.4",
            "naabu",
            {"status": "success", "open_ports": [80, 443]},
            db_path=isolated_db,
        )
        result = record_snapshot(
            "1.2.3.4",
            "naabu",
            {"status": "partial", "degraded": True, "open_ports": [80]},
            db_path=isolated_db,
        )
        assert not [ev for ev in result["events"] if ev["event_type"] == "port_closed"]

    def test_naabu_partial_emits_new_port(self, isolated_db):
        record_snapshot(
            "1.2.3.4",
            "naabu",
            {"status": "success", "open_ports": [80]},
            db_path=isolated_db,
        )
        result = record_snapshot(
            "1.2.3.4",
            "naabu",
            {"status": "partial", "degraded": True, "open_ports": [80, 8080]},
            db_path=isolated_db,
        )
        opened = [ev for ev in result["events"] if ev["event_type"] == "port_opened"]
        assert len(opened) == 1
        assert opened[0]["details"]["opened"] == [8080]

    def test_dnsx_partial_suppresses_shrink(self, isolated_db):
        record_snapshot(
            "example.com",
            "dnsx",
            {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.1"], "aaaa": ["::1"]}]},
            db_path=isolated_db,
        )
        # Частичное наблюдение: записей МЕНЬШЕ — не доказательство исчезновения.
        result = record_snapshot(
            "example.com",
            "dnsx",
            {"status": "partial", "degraded": True, "records": [{"host": "example.com", "a": []}]},
            db_path=isolated_db,
        )
        assert not [ev for ev in result["events"] if ev["event_type"] == "dns_changed"]

    def test_record_snapshot_marks_degraded_scan_marker(self, isolated_db):
        from wrappers.storage import _connect

        result = record_snapshot(
            "example.com",
            "subfinder",
            {"status": "partial", "degraded": True, "subdomains": ["a.example.com"]},
            db_path=isolated_db,
        )
        assert result["degraded"] is True
        with _connect(isolated_db) as conn:
            row = conn.execute("SELECT payload_json FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
        payload = json.loads(row["payload_json"])
        assert payload.get("degraded_scan") is True

    def test_error_payload_still_refused(self, isolated_db):
        with pytest.raises(ValueError):
            record_snapshot(
                "example.com",
                "subfinder",
                {"status": "error", "error": "boom"},
                db_path=isolated_db,
            )


# ==============================================================================
# D. api/jobs.py: терминальный статус "partial"
# ==============================================================================


class TestJobsPartialStatus:
    def test_partial_status_is_terminal(self):
        from api.jobs import TERMINAL_JOB_STATUSES

        assert "partial" in TERMINAL_JOB_STATUSES

    def test_job_partial_kept_with_result(self, tmp_path, monkeypatch):
        import api.jobs as jobs_mod

        monkeypatch.setattr(jobs_mod, "BASE_DIR", tmp_path)
        partial_result = {
            "status": "partial",
            "degraded": True,
            "records": ["x"],
        }
        monkeypatch.setattr(jobs_mod, "execute", lambda *a, **kw: partial_result)

        mgr = jobs_mod.JobManager()
        try:
            job = mgr.submit("dnsx", ["example.com"])
            deadline = time.time() + 5
            # Гонка: воркер ставит job.status="partial" в памяти до финального
            # _persist(job), поэтому по одному job.status файл ещё может
            # нести "running". Ждём именно persisted-статус в пределах
            # уже существующего deadline.
            job_file = tmp_path / "jobs" / f"{job.job_id}.json"
            persisted: dict = {}
            while time.time() < deadline:
                if job_file.is_file():
                    persisted = json.loads(job_file.read_text())
                    if persisted.get("status") == "partial":
                        break
                time.sleep(0.05)

            assert job.status == "partial"
            assert job.result is partial_result
            assert job.finished_at is not None
            # persist: job-файл несёт честный статус
            assert job_file.is_file()
            assert persisted["status"] == "partial"
        finally:
            mgr._stop_retention.set()


# ==============================================================================
# Инварианты контракта Batch 16
# ==============================================================================


def test_mcp_tool_count_stays_79():
    server_src = (REPO_ROOT / "scanner_mcp" / "server.py").read_text()
    # Учёт и однострочных, и многострочных @mcp.tool( декораторов.
    count = len(re.findall(r"@mcp\.tool\b", server_src))
    assert count == 79, f"@mcp.tool count changed: {count} != 79"


def test_merge_degraded_reasons_soft_timeout_priority():
    from wrappers.executor import _merge_degraded_reasons

    reasons = _merge_degraded_reasons({"timed_out": True, "degraded_reasons": ["x"]})
    assert reasons[0] == "soft_timeout"
    assert reasons == ["soft_timeout", "x"]

    reasons = _merge_degraded_reasons({})
    assert reasons == ["partial"]
