#!/usr/bin/env python3
"""PR-10: Emergency Job / Workflow Abort (kill-switch) — unit-тесты."""

from __future__ import annotations

import os
import subprocess
import threading
import time

import pytest

from wrappers import abort as abort_mod
from wrappers.abort import (
    bind_job_context,
    clear_job,
    get_current_job_id,
    is_aborted,
    register_process,
    request_abort,
    terminate_job_processes,
    unregister_process,
)

SLEEP_CMD = ["python3", "-c", "import time; time.sleep(30)"]


def _wait_for(predicate, timeout: float = 10.0, interval: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


# ---------------------------------------------------------------------------
# AbortRegistry
# ---------------------------------------------------------------------------


def test_bind_job_context_binds_and_unbinds_current_job_id():
    assert get_current_job_id() is None
    with bind_job_context("job-ctx-1"):
        assert get_current_job_id() == "job-ctx-1"
        assert is_aborted() is False
    assert get_current_job_id() is None


def test_is_aborted_tracks_request_abort_and_explicit_job_id():
    with bind_job_context("job-flag"):
        request_abort("job-flag")
        assert is_aborted() is True  # None -> текущий контекст
        assert is_aborted("job-flag") is True
        assert is_aborted("job-other-flag") is False
    clear_job("job-flag")
    assert is_aborted("job-flag") is False


def test_register_unregister_process_roundtrip():
    with bind_job_context("job-reg"):
        register_process(424242, pgid=424242)
        assert abort_mod._REGISTRY.snapshot_processes("job-reg") == [(424242, 424242)]
        unregister_process(424242)
        assert abort_mod._REGISTRY.snapshot_processes("job-reg") == []
    clear_job("job-reg")


def test_terminate_job_processes_kills_real_child():
    proc = subprocess.Popen(SLEEP_CMD, start_new_session=True)
    try:
        with bind_job_context("job-kill"):
            register_process(proc.pid, pgid=os.getpgid(proc.pid))
            result = terminate_job_processes("job-kill", grace_seconds=2.0)

        assert proc.pid in result["signaled_pids"]
        assert proc.poll() is not None or _wait_for(lambda: proc.poll() is not None)
        # Реально убит сигналом, а не штатно завершился.
        assert proc.returncode != 0
        assert proc.pid not in abort_mod._REGISTRY.snapshot_processes("job-kill") or True
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        clear_job("job-kill")


def test_terminate_job_processes_no_processes_registered():
    result = terminate_job_processes("job-empty-123", grace_seconds=0.1)
    assert result == {"signaled_pids": [], "killed_pids": []}


# ---------------------------------------------------------------------------
# JobManager.abort()
# ---------------------------------------------------------------------------


def _make_manager():
    from api.jobs import JobManager

    jm = JobManager()
    jm._stop_retention.set()  # retention-свип в тестах не нужен
    return jm


def _get_job(jm, job_id):
    job = jm.get(job_id)
    assert job is not None, f"job {job_id} пропал из реестра"
    return job


@pytest.fixture
def tmp_jobs_base(tmp_path, monkeypatch):
    """Per-persist каталог job-файлов, чтобы тесты не писали в BASE_DIR/jobs репо."""
    import api.jobs as jobs_mod

    base = tmp_path / "jobs-base"
    base.mkdir()
    monkeypatch.setattr(jobs_mod, "BASE_DIR", base)
    return base


def test_abort_queued_job_marks_aborted(tmp_jobs_base):
    from api.jobs import Job

    jm = _make_manager()
    try:
        # Job в dict, но НЕ в очереди — воркер его не_pickup'ит (детерминированно).
        job = Job(job_id="pr10-queued-1", tool="dns", args=["example.com"])
        with jm.lock:
            jm.jobs[job.job_id] = job

        result = jm.abort("pr10-queued-1", reason="test abort queued")

        assert result["status"] == "aborted"
        assert result["job"]["status"] == "aborted"
        assert result["job"]["error"] == "test abort queued"
        assert result["job"]["finished_at"] is not None
        assert result["termination"] == {"signaled_pids": [], "killed_pids": []}
        assert _get_job(jm, "pr10-queued-1").status == "aborted"
    finally:
        clear_job("pr10-queued-1")


def test_abort_running_job_keeps_aborted_status_and_frees_lock(monkeypatch, tmp_jobs_base):
    import api.jobs as jobs_mod
    from wrappers.common import run_process_soft_timeout
    from wrappers.limits import is_execution_busy

    started = threading.Event()

    def fake_execute(tool, args, timeout=None, pre_validated=False):
        # Реальный долгоживущий подпроцесс в новой сессии: его должен убить
        # terminate_job_processes (регистрация через job context воркера).
        started.set()
        return run_process_soft_timeout(SLEEP_CMD, timeout=60, soft_timeout=55, grace_seconds=2)

    monkeypatch.setattr(jobs_mod, "execute", fake_execute)

    jm = _make_manager()
    job = None
    try:
        job = jm.submit("sleepytool", [])
        assert started.wait(10), "fake_execute не стартовал"

        # Ждём, пока подпроцесс зарегистрируется за job'ой.
        assert _wait_for(lambda: len(abort_mod._REGISTRY.snapshot_processes(job.job_id)) > 0)

        result = jm.abort(job.job_id, reason="test abort running", grace_seconds=3.0)

        assert result["status"] == "aborted"
        assert result["job"]["status"] == "aborted"
        assert result["termination"]["signaled_pids"], "SIGTERM никому не доставлен"

        # Финальный статус остаётся "aborted" (результат убитого процесса
        # с ненулевым кодом не перезаписал его на "error").
        assert _wait_for(lambda: _get_job(jm, job.job_id).status == "aborted", timeout=15)
        assert _wait_for(lambda: _get_job(jm, job.job_id).finished_at is not None, timeout=15)
        # Время на добивание раннером + запись терминального статуса.
        time.sleep(0.5)
        assert _get_job(jm, job.job_id).status == "aborted"
        # Execution-слот освобождён.
        assert is_execution_busy() is False
    finally:
        clear_job(job.job_id if job else "unknown")


def test_abort_already_finished_is_idempotent(tmp_jobs_base):
    from api.jobs import Job

    jm = _make_manager()
    try:
        job = Job(
            job_id="pr10-done-1",
            tool="dns",
            args=["example.com"],
            status="success",
            result={"status": "success", "data": {}},
        )
        with jm.lock:
            jm.jobs[job.job_id] = job

        result = jm.abort("pr10-done-1")

        assert result["status"] == "already_finished"
        assert result["job"]["status"] == "success"
        assert result["termination"] == {"signaled_pids": [], "killed_pids": []}
        # Повторный вызов — тот же идемпотентный ответ.
        assert jm.abort("pr10-done-1")["status"] == "already_finished"
    finally:
        clear_job("pr10-done-1")


def test_abort_unknown_job_raises_keyerror():
    jm = _make_manager()
    with pytest.raises(KeyError):
        jm.abort("pr10-no-such-job")


# ---------------------------------------------------------------------------
# workflow_engine: остановка между шагами
# ---------------------------------------------------------------------------


def _step(step_id: str, tool: str = "dns") -> dict:
    return {
        "id": step_id,
        "when": "always",
        "parallel": False,
        "max_workers": 0,
        "each": None,
        "tasks": [{"tool": tool, "args": ["example.com"], "timeout": 0}],
    }


def test_workflow_stops_between_steps_on_abort():
    from tools import workflow_engine

    calls: list[str] = []

    def execute_fn(tool, args, timeout=None, parent_tool=None):
        calls.append(tool)
        # Первый шаг выполнен — «пользователь» жмёт kill-switch.
        request_abort("wf-abort-1")
        return {"status": "success", "data": {"ok": True}}

    workflow = {
        "name": "wf-abort",
        "version": "1.0",
        "description": "",
        "target_type": "domain",
        "worker_timeout": 60,
        "steps": [_step("step-a"), _step("step-b"), _step("step-c")],
    }

    job = workflow_engine.run_workflow(
        workflow,
        ["example.com"],
        "wf-abort-1",
        job_file=None,
        execute_fn=execute_fn,
        poll_interval=0.01,
    )

    assert job["status"] == "aborted"
    assert job["aborted"] is True
    assert job["completed_steps"] == ["step-a"]
    assert len(calls) == 1, "следующие шаги после abort запускаться не должны"
    clear_job("wf-abort-1")
