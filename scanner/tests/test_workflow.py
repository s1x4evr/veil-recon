#!/usr/bin/env python3
"""Юнит-тесты декларативных workflow-пайплайнов (tools/workflow_engine.py).

Мокается только execute_nested-транспорт и сон; валидация схем YAML,
when-условия, fan-out, деградация и polling асинхронных подзадач
проверяются на реальных configs/workflows/*.yaml.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools import workflow_engine  # noqa: E402
from tools.workflow_engine import (  # noqa: E402
    ValidationError,
    load_workflow,
    new_state,
    run_workflow,
    _condition_met,
    _refresh_state,
)


# ============================================================
# Фикстуры и хелперы
# ============================================================


class FakeExecutor:
    """Подстановка execute_nested: записывает вызовы, отдаёт заданные ответы."""

    def __init__(self, responses: dict | None = None, default: dict | None = None):
        self.calls: list[tuple[str, list, int]] = []
        self._lock = threading.Lock()
        self.responses = responses or {}
        self.default = default or {"status": "success"}

    def __call__(self, tool, args, timeout=None, parent_tool=None, **kwargs):
        # Потокобезопасность: parallel-стадии вызывают execute_fn из разных потоков.
        with self._lock:
            self.calls.append((tool, list(args), int(timeout or 0)))
            n_calls_for_tool = len([c for c in self.calls if c[0] == tool])
        if tool in self.responses:
            resp = self.responses[tool]
            if callable(resp):
                return resp(n_calls_for_tool)
            return resp
        return dict(self.default)


class FakeClock:
    """Детерминированный сон: шагает по poll_interval без реального ожидания."""

    def __init__(self):
        self.slept: list[float] = []

    def __call__(self, seconds):
        self.slept.append(seconds)
        time.sleep(0)  # Yield, без ожидания.


@pytest.fixture
def triage_workflow() -> dict:
    return load_workflow("domain_triage")


@pytest.fixture
def cluster_workflow() -> dict:
    return load_workflow("cluster_recheck")


def run_with(tmp_path, workflow, targets, executor, poll_interval=3.0):
    job_file = tmp_path / f"job-{workflow['name']}.json"
    return run_workflow(
        workflow,
        targets,
        job_id="test-job",
        job_file=job_file,
        execute_fn=executor,
        poll_interval=poll_interval,
        sleep_fn=FakeClock(),
    )


# ============================================================
# Загрузка и валидация YAML
# ============================================================


def test_all_shipped_workflows_load():
    names = workflow_engine.list_workflow_names()
    assert {"domain_triage", "cluster_recheck", "deep_web_audit"} <= set(names)
    for name in names:
        wf = load_workflow(name)
        assert wf["target_type"] in workflow_engine.VALID_TARGET_TYPES
        assert wf["steps"], f"{name}: no steps"


def test_unknown_workflow_raises():
    with pytest.raises(ValidationError):
        load_workflow("does_not_exist")


def test_bad_name_raises():
    with pytest.raises(ValidationError):
        load_workflow("../policy")
    with pytest.raises(ValidationError):
        load_workflow("")


def test_invalid_condition_rejected(tmp_path):
    data = {
        "target_type": "domain",
        "steps": [{"id": "s", "when": "maybe", "tasks": [{"tool": "dnsx", "args": ["{target}"]}]}],
    }
    with pytest.raises(ValidationError, match="unknown condition"):
        workflow_engine._validate_workflow(data, "bad_wf")


def test_unregistered_tool_in_step_rejected():
    data = {
        "target_type": "domain",
        "steps": [{"id": "s", "tasks": [{"tool": "rm_rf", "args": []}]}],
    }
    with pytest.raises(ValidationError, match="not registered"):
        workflow_engine._validate_workflow(data, "bad_wf")


def test_each_key_validated():
    data = {
        "target_type": "domain",
        "steps": [{"id": "s", "each": "secrets", "tasks": [{"tool": "dnsx", "args": []}]}],
    }
    with pytest.raises(ValidationError, match="'each'"):
        workflow_engine._validate_workflow(data, "bad_wf")


def test_duplicate_step_ids_rejected():
    data = {
        "target_type": "domain",
        "steps": [
            {"id": "a", "tasks": [{"tool": "dnsx", "args": []}]},
            {"id": "a", "tasks": [{"tool": "dnsx", "args": []}]},
        ],
    }
    with pytest.raises(ValidationError, match="duplicate"):
        workflow_engine._validate_workflow(data, "bad_wf")


# ============================================================
# Условия when
# ============================================================


def test_condition_matrix():
    empty = new_state(["example.com"])
    assert _condition_met("always", empty)
    assert not _condition_met("alive", empty)
    assert not _condition_met("has_live_domains", empty)
    assert not _condition_met("has_ips", empty)

    alive = new_state(["example.com"])
    alive["http_alive"]["example.com"] = True
    alive["live_domains"] = ["example.com"]
    assert _condition_met("alive", alive)
    assert _condition_met("has_live_domains", alive)


def test_refresh_state_extracts_live_ips_and_redirects():
    state = new_state(["example.com"])
    step = {
        "id": "recon",
        "status": "success",
        "results": [
            {
                "tool": "httpx",
                "item": "example.com",
                "status": "success",
                "result": {
                    "status": "success",
                    "probes": [{"url": "https://example.com", "location": "https://www.example.com"}],
                },
            },
            {
                "tool": "dnsx",
                "item": "example.com",
                "status": "success",
                "result": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            },
        ],
    }
    _refresh_state(state, step)
    assert state["http_alive"] == {"example.com": True}
    assert state["unique_ips"] == ["93.184.216.34"]
    assert state["live_domains"] == ["example.com"]
    assert state["redirects"] == [{"from": "example.com", "to": "https://www.example.com"}]


# ============================================================
# domain_triage: happy path
# ============================================================


def test_domain_triage_happy_path(tmp_path, triage_workflow):
    executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            "httpx": {"status": "success", "probes": [{"url": "https://example.com", "status_code": 200}]},
            "enrich_domain": {"status": "success", "public_ips": ["93.184.216.34"]},
            "wafw00f": {"status": "success", "waf": None},
            "html_artifacts": {"status": "success", "artifacts": []},
        }
    )
    job = run_with(tmp_path, triage_workflow, ["example.com"], executor)

    assert job["status"] == "finished"
    assert job["degraded"] is False
    assert job["summary"]["live_domains"] == ["example.com"]
    assert job["summary"]["dead_domains"] == []
    assert job["summary"]["unique_ips"] == ["93.184.216.34"]
    # Шаг enrich отработал, т.к. alive-условие выполнено.
    assert job["steps_results"]["enrich"]["status"] == "success"
    assert job["steps_results"]["enrich"].get("skipped_reason") is None
    tools_called = {c[0] for c in executor.calls}
    assert {"dnsx", "httpx", "enrich_domain", "wafw00f", "html_artifacts"} == tools_called


def test_domain_triage_dead_host_skips_enrich(tmp_path, triage_workflow):
    executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": []},
            "httpx": {"status": "success", "probes": []},
        }
    )
    job = run_with(tmp_path, triage_workflow, ["example.com"], executor)

    assert job["status"] == "finished"
    assert job["degraded"] is False
    assert job["steps_results"]["enrich"]["status"] == "skipped"
    assert "condition 'alive' not met" in job["steps_results"]["enrich"]["skipped_reason"]
    tools_called = {c[0] for c in executor.calls}
    assert "enrich_domain" not in tools_called
    assert "wafw00f" not in tools_called
    assert job["summary"]["live_domains"] == []
    assert job["summary"]["dead_domains"] == ["example.com"]


# ============================================================
# Деградация
# ============================================================


def test_failed_step_marks_degraded_but_continues(tmp_path, triage_workflow):
    def enrich_responder(n):
        return {"status": "error", "error": "enrich upstream unavailable"}

    executor = FakeExecutor(
        responses={
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "enrich_domain": enrich_responder,
            "wafw00f": {"status": "success", "waf": "cloudflare"},
            "html_artifacts": {"status": "success", "artifacts": []},
        }
    )
    job = run_with(tmp_path, triage_workflow, ["example.com"], executor)

    # Один шаг упал — пайплайн не умер, но degraded честно виден.
    assert job["status"] == "partial"
    assert job["degraded"] is True
    assert any("enrich" in reason for reason in job["degraded_reasons"])
    # Независимые ветки шага enrich отработали.
    assert "wafw00f" in {c[0] for c in executor.calls}
    assert "html_artifacts" in {c[0] for c in executor.calls}


def test_all_steps_error_marks_job_error(tmp_path):
    wf = {
        "name": "mini",
        "version": "1.0",
        "description": "",
        "target_type": "domain",
        "worker_timeout": 60,
        "steps": [
            {
                "id": "s",
                "when": "always",
                "parallel": False,
                "max_workers": 0,
                "each": None,
                "tasks": [{"tool": "dnsx", "args": ["{target}"], "timeout": 0}],
            }
        ],
    }
    executor = FakeExecutor(responses={"dnsx": {"status": "error", "error": "boom"}})
    job = run_with(tmp_path, wf, ["example.com"], executor)
    assert job["status"] == "error"
    assert job["degraded"] is True
    assert job["steps_results"]["s"]["status"] == "error"


def test_timeout_step_reported(tmp_path, triage_workflow):
    executor = FakeExecutor(
        responses={
            "dnsx": {"status": "timeout", "timed_out": True, "error": "timeout after 60s"},
            "httpx": {"status": "timeout", "timed_out": True, "error": "timeout after 60s"},
        }
    )
    job = run_with(tmp_path, triage_workflow, ["example.com"], executor)
    assert job["degraded"] is True
    assert job["steps_results"]["recon"]["status"] == "error"  # все задачи шага — timeout
    assert any("recon" in reason for reason in job["degraded_reasons"])
    assert any(r["status"] == "timeout" for r in job["steps_results"]["recon"]["results"])
    # recon упал → alive не выполнен → enrich пропущен (не запущен впустую).
    assert job["steps_results"]["enrich"]["status"] == "skipped"


# ============================================================
# cluster_recheck: fan-out each + списки целей
# ============================================================


def test_cluster_recheck_fanout_and_condition_chain(tmp_path, cluster_workflow):
    dnsx_by_call: dict = {}

    def dnsx_responder(n):
        dnsx_by_call[n] = True
        if len(dnsx_by_call) == 1:
            return {"status": "success", "records": [{"host": "b.example.com", "a": ["93.184.216.35"]}]}
        return {"status": "success", "records": [{"host": "a.example.com", "a": ["93.184.216.34"]}]}

    executor = FakeExecutor(
        responses={
            "httpx": {"status": "success", "probes": [{"url": "https://x"}]},
            "dnsx": dnsx_responder,
            "bulk_ip": {"status": "success", "results": {}},
        }
    )
    targets = ["a.example.com", "b.example.com", "8.8.8.8"]
    job = run_with(tmp_path, cluster_workflow, targets, executor)

    assert job["status"] == "finished"
    # httpx пробошёл по каждой цели, dnsx — по каждому живому домену, bulk_ip — по каждому IP.
    httpx_targets = sorted(c[1][0] for c in executor.calls if c[0] == "httpx")
    assert httpx_targets == ["8.8.8.8", "a.example.com", "b.example.com"]
    dnsx_count = len([c for c in executor.calls if c[0] == "dnsx"])
    assert dnsx_count == 2
    ip_targets = sorted(c[1][0] for c in executor.calls if c[0] == "bulk_ip")
    assert ip_targets == ["8.8.8.8", "93.184.216.34", "93.184.216.35"]
    assert sorted(job["summary"]["unique_ips"]) == ["8.8.8.8", "93.184.216.34", "93.184.216.35"]


def test_cluster_recheck_skips_ip_steps_when_no_live(tmp_path, cluster_workflow):
    executor = FakeExecutor(responses={"httpx": {"status": "success", "probes": []}})
    job = run_with(tmp_path, cluster_workflow, ["dead.example.com"], executor)
    assert job["status"] == "finished"
    assert job["steps_results"]["dns_pass"]["status"] == "skipped"
    assert job["steps_results"]["ip_triage"]["status"] == "skipped"
    assert job["summary"]["dead_domains"] == ["dead.example.com"]


def test_cluster_recheck_max_targets_enforced():
    assert workflow_engine.MAX_TARGETS == 50


# ============================================================
# Polling асинхронных подзадач (deep_web_audit)
# ============================================================


def test_deep_web_audit_polls_testssl_and_nuclei(tmp_path):
    wf = load_workflow("deep_web_audit")
    polls: list[str] = []

    def status_responder(tool):
        def responder(n):
            polls.append(tool)
            if tool == "testssl_status":
                if n == 1:
                    return {"status": "running"}
                return {"status": "finished", "findings": ["CBC cipher"]}
            if n <= 2:
                return {"status": "running"}
            return {"status": "partial", "error": "2 templates errored"}

        return responder

    executor = FakeExecutor(
        responses={
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "dnsx": {"status": "success", "records": [{"host": "example.com", "a": ["93.184.216.34"]}]},
            "testssl": {"status": "success", "job_id": "job-testssl", "message": "started"},
            "nuclei_audit": {"status": "accepted", "job_id": "job-nuclei"},
            "testssl_status": status_responder("testssl_status"),
            "nuclei_status": status_responder("nuclei_status"),
        }
    )
    job = run_with(tmp_path, wf, ["example.com"], executor)

    assert job["status"] == "partial"  # nuclei_partial → честная частичность
    assert job["degraded"] is True
    # testssl завершился finished → success; nuclei partial → шаг partial.
    testssl_res = job["steps_results"]["deep"]["results"]
    by_tool = {r["tool"]: r for r in testssl_res}
    assert by_tool["testssl"]["status"] == "success"
    assert by_tool["testssl"]["result"]["job_id"] == "job-testssl"
    assert by_tool["nuclei_audit"]["status"] == "partial"
    # Polling реально происходил: testssl 1 ретрай, nuclei 2.
    assert polls.count("testssl_status") == 2
    assert polls.count("nuclei_status") == 3
    # testssl получил ДОМЕН (SNI), не IP.
    assert ("testssl", ["example.com"], pytest.approx(900, abs=1)) in [
        (c[0], c[1], c[2]) for c in executor.calls if c[0] == "testssl"
    ]


def test_poll_timeout_when_worker_deadline_exhausted(tmp_path):
    wf = load_workflow("deep_web_audit")
    executor = FakeExecutor(
        responses={
            "httpx": {"status": "success", "probes": [{"url": "https://example.com"}]},
            "dnsx": {"status": "success", "records": []},
            "testssl": {"status": "started", "job_id": "job-1"},
            "nuclei_audit": {"status": "error", "error": "binary missing"},
            "testssl_status": {"status": "running"},
        }
    )

    # Бюджет воркфлоу — 1 секунда: polling testssl упрётся в дедлайн шага.
    wf["worker_timeout"] = 1

    class SlowClock(FakeClock):
        def __call__(self, seconds):
            self.slept.append(seconds)
            time.sleep(seconds)  # Реальные траты времени → дедлайн выдержится.

    start = time.monotonic()
    job = run_workflow(
        wf,
        ["example.com"],
        job_id="t",
        job_file=None,
        execute_fn=executor,
        poll_interval=3.0,
        sleep_fn=SlowClock(),
    )
    # Один реальный poll (3с) — меньше 1с бюджета? Нет: сначала sleep(3), потом
    # проверка дедлайна. Важно: воркфлоу завершился quickly-ограниченно и честно.
    assert time.monotonic() - start < 15
    assert job["status"] in ("partial", "error")
    assert job["degraded"] is True


def test_poll_interval_clamped_to_3_5_seconds():
    assert 3.0 <= workflow_engine._default_poll_interval() <= 5.0


# ============================================================
# Регрессии код-ревью
# ============================================================


def test_parallel_step_really_runs_concurrently(tmp_path):
    """parallel: true — две задачи одной стадии должны идти одновременно в разных потоках.

    Регрессия: futures собирались генератором, и future.result() блокировал
    цикл — стадия выполнялась последовательно и Barrier никогда бы не сработал.
    """
    barrier = threading.Barrier(2, timeout=2.0)

    def dnsx_responder(n):
        # Проходит дальше только если оба вызова оказались в памяти одновременно.
        barrier.wait()
        return {"status": "success", "records": []}

    wf = {
        "name": "mini_parallel",
        "version": "1.0",
        "description": "",
        "target_type": "domain",
        "worker_timeout": 60,
        "steps": [
            {
                "id": "s",
                "when": "always",
                "parallel": True,
                "max_workers": 0,
                "each": None,
                "tasks": [
                    {"tool": "dnsx", "args": ["a.example.com"], "timeout": 0},
                    {"tool": "dnsx", "args": ["b.example.com"], "timeout": 0},
                ],
            }
        ],
    }
    executor = FakeExecutor(responses={"dnsx": dnsx_responder})
    job = run_with(tmp_path, wf, ["example.com"], executor)

    assert len(executor.calls) == 2
    step = job["steps_results"]["s"]
    assert step["status"] == "success"
    assert all(r["status"] == "success" for r in step["results"])


def test_active_workflow_count_ignores_dead_worker_pids(tmp_path, monkeypatch):
    """Мёртвые сироты (running при мёртвом worker_pid) не блокируют новые запуски."""
    import os

    monkeypatch.setattr(workflow_engine, "JOBS_DIR", tmp_path)

    live_job = {
        "job_id": "aaaa-1",
        "tool": workflow_engine.PARENT_TOOL,
        "status": "running",
        "worker_pid": os.getpid(),
    }
    dead_job = {
        "job_id": "aaaa-2",
        "tool": workflow_engine.PARENT_TOOL,
        "status": "running",
        "worker_pid": 2**22,  # pid, которого заведомо нет
    }
    (tmp_path / "aaaa-1.json").write_text(json.dumps(live_job))
    (tmp_path / "aaaa-2.json").write_text(json.dumps(dead_job))

    assert workflow_engine.active_workflow_count() == 1


def test_sanitize_target_ipv6_with_port():
    """Регрессия: '[2001:db8::1]:443' схлопывался в '[2001:db8::1443'."""
    from tools.workflow_run import _sanitize_target

    assert _sanitize_target("[2001:db8::1]:443") == "2001:db8::1"
    assert _sanitize_target("[2001:db8::1]") == "2001:db8::1"


# ============================================================
# workflow_list / workflow_run / workflow_status
# ============================================================


def test_workflow_list_execute():
    from tools.workflow_list import execute, validate

    assert validate([]) == [""]
    result = execute(validate([]))
    assert result["status"] == "success"
    names = {w["name"] for w in result["workflows"]}
    assert {"domain_triage", "cluster_recheck", "deep_web_audit"} <= names
    for wf in result["workflows"]:
        assert wf["steps"] and all("tools" in s for s in wf["steps"])

    single = execute(validate(["cluster_recheck"]))
    assert single["workflow"]["name"] == "cluster_recheck"
    assert single["workflow"]["target_type"] == "target_list"


def test_workflow_run_validate_domain_and_list():
    from tools.workflow_run import validate

    # domain-воркфлоу: одна цель (валидация DNS здесь мок-независима для формы).
    name, targets = validate(["domain_triage", "example.com"])
    assert name == "domain_triage"
    assert isinstance(targets, list) and len(targets) == 1

    with pytest.raises(ValidationError):
        validate(["domain_triage", "a.example.com b.example.com"])
    with pytest.raises(ValidationError):
        validate(["no_such_wf", "example.com"])
    with pytest.raises(ValidationError):
        validate(["cluster_recheck"])  # нет цели


def test_workflow_run_rejects_private_and_over_limit(monkeypatch):
    from tools import workflow_run as wr

    # check_target блокирует приватные/loopback-диапазоны.
    with pytest.raises(Exception):
        wr.validate(["cluster_recheck", "127.0.0.1"])
    with pytest.raises(Exception):
        wr.validate(["cluster_recheck", ",".join(f"host{i}.example.com" for i in range(51))])


def test_workflow_status_missing_and_orphan(tmp_path, monkeypatch):
    from tools import workflow_status as ws

    monkeypatch.setattr(ws, "JOBS_DIR", tmp_path, raising=False)
    monkeypatch.setattr(workflow_engine, "JOBS_DIR", tmp_path)

    missing = ws.execute(["11111111-1111-4111-8111-111111111111"])
    assert missing["status"] == "error"
    assert "not found" in missing["error"]

    # Живой workflow-джоб (pid текущего процесса) — статус возвращается как есть.
    import os

    job = {
        "job_id": "22222222-2222-4222-8222-222222222222",
        "tool": "workflow",
        "status": "running",
        "current_step": "recon",
        "worker_pid": os.getpid(),
    }
    (tmp_path / "22222222-2222-4222-8222-222222222222.json").write_text(json.dumps(job))
    result = ws.execute(["22222222-2222-4222-8222-222222222222"])
    assert result["status"] == "running"

    # Сирота: running при мёртвом pid → честный error.
    dead_job = dict(job, status="running", worker_pid=2**22)  # pid, которого нет
    (tmp_path / "22222222-2222-4222-8222-222222222222.json").write_text(json.dumps(dead_job))
    orphan = ws.execute(["22222222-2222-4222-8222-222222222222"])
    assert orphan["status"] == "error"
    assert "died" in orphan["error"]


def test_workflow_status_rejects_non_workflow_job(tmp_path, monkeypatch):
    from tools import workflow_status as ws

    monkeypatch.setattr(workflow_engine, "JOBS_DIR", tmp_path)
    job = {"job_id": "33333333-3333-4333-8333-333333333333", "tool": "nmap", "status": "running"}
    job_file = tmp_path / "33333333-3333-4333-8333-333333333333.json"
    job_file.write_text(json.dumps(job))
    result = ws.execute(["33333333-3333-4333-8333-333333333333"])
    assert result["status"] == "error"
    assert "not a workflow job" in result["error"]
