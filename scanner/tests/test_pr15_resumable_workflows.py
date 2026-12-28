#!/usr/bin/env python3
"""PR-15: Resumable Workflows — возобновление прерванного воркфлоу.

Проверяются:
  * resume после aborted: завершённые success/skipped-шаги не выполняются
    повторно, состояние (when/each-контекст) восстановлено, метаданные
    resumed_from/resumed_steps на месте;
  * resume после partial/error: упавший шаг перезапускается;
  * отказ в возобновлении для finished/running, отсутствующих и невалидных job_id;
  * workflow_run.validate в режимах --resume / resume и обратная совместимость
    обычного запуска.

Мокается только execute_nested-транспорт и сон (как в test_workflow.py).
"""

from __future__ import annotations

import json
import sys
import threading
import time
import uuid
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import workflow_engine  # noqa: E402
from tools.workflow_engine import (  # noqa: E402
    RESUMABLE_JOB_STATUSES,
    ValidationError,
    run_workflow,
    validate_resumable_job,
)
from wrappers.abort import request_abort  # noqa: E402


# ============================================================
# Хелперы
# ============================================================


class FakeExecutor:
    """Подстановка execute_nested: записывает вызовы, отдаёт заданные ответы."""

    def __init__(self, responses: dict | None = None, default: dict | None = None, on_call=None):
        self.calls: list[tuple[str, list, int]] = []
        self._lock = threading.Lock()
        self.responses = responses or {}
        self.default = default or {"status": "success"}
        self.on_call = on_call

    def __call__(self, tool, args, timeout=None, parent_tool=None, **kwargs):
        with self._lock:
            self.calls.append((tool, list(args), int(timeout or 0)))
            n_calls_for_tool = len([c for c in self.calls if c[0] == tool])
        if self.on_call:
            self.on_call(tool)
        if tool in self.responses:
            resp = self.responses[tool]
            if callable(resp):
                return resp(n_calls_for_tool)
            return resp
        return dict(self.default)


class FakeClock:
    def __init__(self):
        self.slept: list[float] = []

    def __call__(self, seconds):
        self.slept.append(seconds)
        time.sleep(0)


def make_workflow() -> dict:
    """Мини-воркфлоу: recon (always) → probe (when: alive) → triage (always)."""
    return {
        "name": "pr15_mini",
        "version": "1.0",
        "description": "",
        "target_type": "domain",
        "worker_timeout": 60,
        "steps": [
            {
                "id": "step-1",
                "when": "always",
                "parallel": False,
                "max_workers": 0,
                "each": None,
                "tasks": [{"tool": "dnsx", "args": ["{target}"], "timeout": 0}],
            },
            {
                "id": "step-2",
                "when": "alive",
                "parallel": False,
                "max_workers": 0,
                "each": None,
                "tasks": [{"tool": "httpx", "args": ["{target}"], "timeout": 0}],
            },
            {
                "id": "step-3",
                "when": "always",
                "parallel": False,
                "max_workers": 0,
                "each": None,
                "tasks": [{"tool": "enrich_domain", "args": ["{target}"], "timeout": 0}],
            },
        ],
    }


def dnsx_success(tool: str) -> None:  # no-op hook placeholder
    pass


# ============================================================
# validate_resumable_job
# ============================================================


def test_resumable_statuses_constant():
    assert RESUMABLE_JOB_STATUSES == {"aborted", "error", "partial"}


def _base_job(**overrides) -> dict:
    job = {
        "job_id": "old-job",
        "tool": "workflow",
        "workflow": "pr15_mini",
        "targets": ["example.com"],
        "status": "aborted",
        "steps_results": {},
        "completed_steps": [],
    }
    job.update(overrides)
    return job


def test_validate_resumable_job_accepts_resumable_statuses():
    for status in ("aborted", "error", "partial"):
        assert validate_resumable_job(_base_job(status=status), "old-job")["status"] == status


def test_validate_resumable_job_rejects_missing():
    with pytest.raises(ValidationError, match="not found"):
        validate_resumable_job(None, "old-job")


def test_validate_resumable_job_rejects_non_workflow_job():
    with pytest.raises(ValidationError, match="not a workflow job"):
        validate_resumable_job(_base_job(tool="nmap"), "old-job")


@pytest.mark.parametrize("status", ["finished", "running", "queued", ""])
def test_validate_resumable_job_rejects_non_resumable_statuses(status):
    with pytest.raises(ValidationError, match="cannot be resumed"):
        validate_resumable_job(_base_job(status=status), "old-job")


def test_validate_resumable_job_requires_workflow_and_targets():
    with pytest.raises(ValidationError):
        validate_resumable_job(_base_job(workflow=""), "old-job")
    with pytest.raises(ValidationError):
        validate_resumable_job(_base_job(targets=[]), "old-job")


# ============================================================
# run_workflow: resume после aborted
# ============================================================


def test_resume_after_abort_skips_finished_step_and_restores_state(tmp_path):
    old_job_id = "old-job-aborted"
    new_job_id = str(uuid.uuid4())
    wf = make_workflow()

    # Первый прогон: step-1 успех, затем abort (срабатывает на межшаговой проверке).
    def aborter(tool: str) -> None:
        if tool == "dnsx":
            request_abort(old_job_id)

    first_executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
        },
        on_call=aborter,
    )
    aborted = run_workflow(
        wf,
        ["example.com"],
        job_id=old_job_id,
        job_file=tmp_path / "aborted.json",
        execute_fn=first_executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
    )
    assert aborted["status"] == "aborted"
    assert aborted["steps_results"]["step-1"]["status"] == "success"

    # Возобновление: новая job_id, шаг 1 НЕ повторяется, state восстановлен.
    resume_executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "enrich_domain": {"status": "success", "public_ips": ["93.184.216.34"]},
        }
    )
    resumed = run_workflow(
        wf,
        ["example.com"],
        job_id=new_job_id,
        job_file=tmp_path / "resumed.json",
        execute_fn=resume_executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
        resume_from=aborted,
    )

    assert resumed["status"] == "finished"
    assert resumed["degraded"] is False
    assert resumed["resumed_from"] == old_job_id
    assert resumed["resumed_steps"] == ["step-1"]
    assert resumed["completed_steps"] == ["step-1", "step-2", "step-3"]
    # Шаг 1 не вызывался повторно; шаг 2 (when: alive) и шаг 3 выполнены.
    tools_called = [c[0] for c in resume_executor.calls]
    assert "dnsx" not in tools_called
    assert "httpx" in tools_called
    assert "enrich_domain" in tools_called
    # Контекст восстановлен и дополнен: step-2 (when: alive) отработал — цель живая.
    assert resumed["summary"]["live_domains"] == ["example.com"]
    assert sorted(resumed["summary"]["unique_ips"]) == ["93.184.216.34"]
    # Файл новой джобы содержит те же метаданные.
    persisted = json.loads((tmp_path / "resumed.json").read_text())
    assert persisted["resumed_from"] == old_job_id
    assert persisted["resumed_steps"] == ["step-1"]


# ============================================================
# run_workflow: resume после partial / error
# ============================================================


def make_partial_workflow() -> dict:
    """recon (always) → probe (always, может упасть) → enrich (when: alive)."""
    wf = make_workflow()
    wf["steps"][1]["when"] = "always"
    wf["steps"][2]["when"] = "alive"
    return wf


def test_resume_after_partial_reruns_failed_step(tmp_path):
    wf = make_partial_workflow()

    # Первый прогон: step-1 успех, step-2 (httpx) падает → step-3 skipped (нет alive).
    first_executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": []},
            "httpx": {"status": "error", "error": "connect refused"},
        }
    )
    partial = run_workflow(
        wf,
        ["example.com"],
        job_id="old-job-partial",
        job_file=tmp_path / "partial.json",
        execute_fn=first_executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
    )
    assert partial["status"] in ("partial", "error")
    assert partial["steps_results"]["step-2"]["status"] == "error"

    # Возобновление: step-1 и step-3 (skipped в первом прогоне) переносятся,
    # step-2 (error) перезапускается и проходит.
    assert partial["steps_results"]["step-3"]["status"] == "skipped"
    resume_executor = FakeExecutor(
        responses={
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
        }
    )
    resumed = run_workflow(
        wf,
        ["example.com"],
        job_id=str(uuid.uuid4()),
        job_file=tmp_path / "resumed-partial.json",
        execute_fn=resume_executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
        resume_from=partial,
    )

    assert resumed["status"] == "finished"
    # skipped-шаг тоже переносится (контракт PR-15), повторному выполнению не подлежит.
    assert resumed["resumed_steps"] == ["step-1", "step-3"]
    assert resumed["steps_results"]["step-2"]["status"] == "success"
    assert resumed["steps_results"]["step-3"]["status"] == "skipped"
    tools_called = [c[0] for c in resume_executor.calls]
    assert "dnsx" not in tools_called
    assert tools_called.count("httpx") == 1
    # skipped-шаг не перезапускается, даже если restored-контекст изменился.
    assert "enrich_domain" not in tools_called


def test_resume_after_error_job_reruns_failed_step(tmp_path):
    wf = make_workflow()
    prev_job = _base_job(
        status="error",
        completed_steps=["step-1", "step-2"],
        steps_results={
            "step-1": {
                "id": "step-1",
                "status": "success",
                "when": "always",
                "results": [
                    {
                        "tool": "dnsx",
                        "item": "example.com",
                        "status": "success",
                        "result": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
                    }
                ],
            },
            "step-2": {"id": "step-2", "status": "error", "when": "alive", "results": []},
        },
    )
    executor = FakeExecutor(
        responses={
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "enrich_domain": {"status": "success", "public_ips": ["93.184.216.34"]},
        }
    )
    resumed = run_workflow(
        wf,
        ["example.com"],
        job_id=str(uuid.uuid4()),
        job_file=tmp_path / "resumed-error.json",
        execute_fn=executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
        resume_from=validate_resumable_job(prev_job, "old-job"),
    )
    assert resumed["status"] == "finished"
    assert resumed["resumed_from"] == "old-job"
    assert resumed["resumed_steps"] == ["step-1"]
    tools_called = [c[0] for c in executor.calls]
    assert "dnsx" not in tools_called
    assert "httpx" in tools_called


def test_run_workflow_without_resume_unchanged(tmp_path):
    """resume_from=None — поведение ровно как до PR-15 (нет resumed_* ключей)."""
    wf = make_workflow()
    executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "enrich_domain": {"status": "success", "public_ips": []},
        }
    )
    job = run_workflow(
        wf,
        ["example.com"],
        job_id="plain-job",
        job_file=tmp_path / "plain.json",
        execute_fn=executor,
        poll_interval=3.0,
        sleep_fn=FakeClock(),
    )
    assert job["status"] == "finished"
    assert "resumed_from" not in job
    assert "resumed_steps" not in job
    assert [c[0] for c in executor.calls] == ["dnsx", "httpx", "enrich_domain"]


# ============================================================
# workflow_run.validate: --resume / resume / обычный запуск
# ============================================================


@pytest.fixture
def jobs_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(workflow_engine, "JOBS_DIR", tmp_path)
    return tmp_path


def _write_prev_job(jobs_dir: Path, job_id: str, status: str = "aborted", workflow: str = "domain_triage") -> str:
    job = {
        "job_id": job_id,
        "tool": "workflow",
        "workflow": workflow,
        "target_type": "domain",
        "targets": ["example.com"],
        "status": status,
        "steps_results": {},
        "completed_steps": [],
    }
    (jobs_dir / f"{job_id}.json").write_text(json.dumps(job))
    return job_id


def test_workflow_run_validate_resume_flags(jobs_dir):
    from tools.workflow_run import validate

    job_id = str(uuid.uuid4())
    _write_prev_job(jobs_dir, job_id)

    for flag in ("--resume", "resume"):
        result = validate([flag, job_id])
        assert result == ["domain_triage", ["example.com"], job_id]


def test_workflow_run_validate_resume_rejects_bad_jobs(jobs_dir):
    from tools.workflow_run import validate

    # Невалидный job_id (path traversal / мусор).
    for bad in ("../../etc/passwd", "not-a-uuid", ""):
        with pytest.raises(ValidationError):
            validate(["--resume", bad])

    # Несуществующий job.
    with pytest.raises(ValidationError, match="not found"):
        validate(["--resume", str(uuid.uuid4())])

    # Джоба не resumable.
    finished_id = str(uuid.uuid4())
    _write_prev_job(jobs_dir, finished_id, status="finished")
    with pytest.raises(ValidationError, match="cannot be resumed"):
        validate(["resume", finished_id])


def test_workflow_run_validate_normal_launch_unbroken(jobs_dir):
    from tools.workflow_run import validate

    name, targets = validate(["domain_triage", "example.com"])
    assert name == "domain_triage"
    assert targets == ["example.com"]

    with pytest.raises(ValidationError):
        validate(["no_such_wf", "example.com"])
    with pytest.raises(ValidationError):
        validate(["domain_triage"])  # нет цели
