#!/usr/bin/env python3
"""Batch 20B: P0.2 изоляция MCP (:8081) + оставшиеся P2/hardening-пункты.

Покрытие:
  P0.2  scanner_mcp/hosting.resolve_mcp_host + compose/start-scanner wiring;
  P2.1  graph_ingest: узел порта привязан к хосту "<host>:<port>";
  P2.2  health: last_maintenance читается из уже открытого RO-соединения,
        повторного RW-подключения (PRAGMA journal_mode=WAL) нет;
  P2.3  executor: _enforce_max_output и _maybe_graph_ingest выполняются ДО
        _promote_tool_partial;
  P2.4  pcap_triage: единый дедлайн на весь пайплайн;
  P2.5  ffuf/gobuster/naabu recovery -> честный "partial" + degraded;
        retention-sweep убирает *_testssl.json (JSON-массивы) и каталоги
        nuclei-projects; submit() сохраняет tuple из validate();
  P2.6  speedtest ValidationError, redaction CENSYS_API_SECRET,
        confirmation one-shot, jarm status "error";
  плюс: ровно 79 @mcp.tool() в scanner_mcp/server.py.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from queue import Queue
from threading import Lock
from types import SimpleNamespace

import pytest

from wrappers.validation import ValidationError

# =============================================================================
# P0.2 — MCP bind host по подсети hermes-scanner
# =============================================================================

_ADDR_OUTPUT = (
    "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n"
    "2: eth0    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0\\       valid_lft forever preferred_lft forever\n"
    "3: eth1    inet 172.30.0.5/24 brd 172.30.0.255 scope global eth1\\       valid_lft forever preferred_lft forever\n"
)


def test_batch20b_mcp_host_resolves_from_bind_subnet():
    from scanner_mcp.hosting import resolve_mcp_host

    assert resolve_mcp_host("172.18.0.0/16", addr_output=_ADDR_OUTPUT) == "172.18.0.2"
    # Интерфейс не в подсети -> безопасный fallback.
    assert resolve_mcp_host("10.99.0.0/16", addr_output=_ADDR_OUTPUT) == "0.0.0.0"
    # Мусор в SCANNER_MCP_BIND_SUBNET -> fallback, без исключения.
    assert resolve_mcp_host("not-a-subnet", addr_output=_ADDR_OUTPUT) == "0.0.0.0"


def test_batch20b_resolve_mcp_host_keeps_stdout_clean(capsys):
    """Блокер старта: start-scanner.sh перехватывает stdout resolve_mcp_host().

    Лог-диагностика в stdout слипалась бы с IP в SCANNER_MCP_HOST и роняла
    scanner_mcp.server при старте — всё диагностирование обязано идти в stderr.
    """
    from scanner_mcp.hosting import resolve_mcp_host

    # Успех.
    assert resolve_mcp_host("172.18.0.0/16", addr_output=_ADDR_OUTPUT) == "172.18.0.2"
    captured = capsys.readouterr()
    assert captured.out == "", "диагностика на успехе попала в stdout — сломает $() в start-scanner.sh"
    assert "MCP bind host" in captured.err

    # Fallback (нет интерфейса в подсети).
    assert resolve_mcp_host("10.99.0.0/16", addr_output=_ADDR_OUTPUT) == "0.0.0.0"
    captured = capsys.readouterr()
    assert captured.out == "", "диагностика на fallback попала в stdout"
    assert "WARN" in captured.err

    # Fallback (мусорная подсеть).
    assert resolve_mcp_host("not-a-subnet", addr_output=_ADDR_OUTPUT) == "0.0.0.0"
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "WARN" in captured.err


def test_batch20b_mcp_host_wiring_in_compose_and_start_script():
    import yaml

    root = Path(__file__).resolve().parents[1]
    compose = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    # В контейнере скрипт лежит в /usr/local/bin, на хосте — рядом с корнем репо.
    script_candidates = [root / "start-scanner.sh", Path("/usr/local/bin/start-scanner.sh")]
    script_path = next((p for p in script_candidates if p.is_file()), None)
    assert script_path is not None, f"start-scanner.sh не найден ни по одному пути: {script_candidates}"
    start_script = script_path.read_text(encoding="utf-8")

    raw_env = compose["services"]["scanner"]["environment"]
    if isinstance(raw_env, dict):
        env = dict(raw_env)
    else:
        env = dict(e.split("=", 1) for e in raw_env if "=" in e)
    assert env["SCANNER_MCP_HOST"] == "${SCANNER_MCP_HOST:-auto}"
    assert env["SCANNER_MCP_BIND_SUBNET"] == "${SCANNER_MCP_BIND_SUBNET:-172.18.0.0/16}"
    # Статический IP на hermes-scanner не задаём: compose отказался бы стартовать,
    # если сеть когда-нибудь создана без явного --subnet.
    assert "ipv4_address" not in compose["services"]["scanner"]["networks"]["hermes-scanner"]
    # start-scanner.sh резолвит host модулем (подсеть приходит через окружение).
    assert "python3 -m scanner_mcp.hosting" in start_script
    assert "SCANNER_MCP_HOST" in start_script
    # Live-инцидент Batch 20B: `python3 -c "...'...'..."` внутри одинарно-
    # кавыченного `bash -c '...'` разрывал строковый литерал, Python падал с
    # SyntaxError, `|| true` глотал ошибку — MCP уводило в fallback 0.0.0.0.
    assert "python3 -c" not in start_script, "вложенные кавычки python3 -c запрещены внутри setpriv bash -c"

    # Скрипт синтаксически валиден.
    import shutil as _shutil
    import subprocess as _subprocess

    bash = _shutil.which("bash")
    assert bash is not None, "bash недоступен для bash -n проверки"
    syntax = _subprocess.run([bash, "-n", str(script_path)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, f"bash -n start-scanner.sh провалился: {syntax.stderr}"


def test_batch20b_hosting_cli_module_prints_clean_ip():
    """python3 -m scanner_mcp.hosting: stdout — ровно одна строка IP/fallback.

    Именно так start-scanner.sh берёт значение для SCANNER_MCP_HOST, поэтому
    в stdout не должно быть ни логов, ни traceback'ов.
    """
    import ipaddress
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    env = dict(os.environ)
    env["PYTHONPATH"] = str(root)
    result = subprocess.run(
        [sys.executable, "-m", "scanner_mcp.hosting"],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
        env=env,
        cwd=str(root),
    )
    assert result.returncode == 0, f"CLI-вход модуля упал: {result.stderr}"
    assert "SyntaxError" not in result.stderr and "Traceback" not in result.stderr
    lines = result.stdout.strip().splitlines()
    assert len(lines) == 1, f"stdout содержит лишние строки: {result.stdout!r}"
    # Валидный IPv4: реальный адрес контейнера либо fallback 0.0.0.0.
    ipaddress.IPv4Address(lines[0])


# =============================================================================
# P2.1 — порт-узел привязан к хосту
# =============================================================================


@pytest.fixture()
def graph_db(tmp_path, monkeypatch):
    db_file = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(db_file))
    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)
    from storage import fact_graph

    fact_graph.init_db(db_file)
    return db_file


def test_batch20b_port_nodes_are_host_bound(graph_db):
    from storage import fact_graph
    from storage import graph_ingest

    summary = graph_ingest.ingest_tool_result(
        "naabu", {"status": "success", "target": "93.184.216.10", "open_ports": [80, 443]}
    )
    assert summary is not None and summary["relations"] == 2

    # Узлы "93.184.216.10:443" существуют, глобальный "443" — больше нет.
    assert fact_graph.query_graph("port", "93.184.216.10:443", db_path=graph_db)["root"] is not None
    assert fact_graph.query_graph("port", "93.184.216.10:80", db_path=graph_db)["root"] is not None
    assert fact_graph.query_graph("port", "443", db_path=graph_db)["root"] is None

    # httpx привязывает service/cert к "<host>:<port>", а не к голому порту.
    graph_ingest.ingest_tool_result(
        "httpx",
        {
            "status": "success",
            "target": "https://example.com",
            "probes": [
                {
                    "url": "https://example.com",
                    "input": "example.com",
                    "host": "example.com",
                    "port": 443,
                    "scheme": "https",
                    "status_code": 200,
                    "webserver": "nginx",
                    "tls_grab": {
                        "certificate": {
                            "cn": "example.com",
                            "issuer": {"O": "Test CA"},
                            "not_after": "2027-01-01T00:00:00Z",
                        }
                    },
                }
            ],
        },
    )
    port_edges = fact_graph.query_graph("port", "example.com:443", db_path=graph_db)
    rels = {(e["rel_type"], e["dst"]["value"]) for e in port_edges["edges"]}
    assert ("runs_service", "nginx") in rels
    assert any(rel_type == "serves_cert" for rel_type, _ in rels)


# =============================================================================
# P2.2 — health не открывает RW-соединение
# =============================================================================


def _boom(*args, **kwargs):  # pragma: no cover — вызов означает регрессию
    raise AssertionError("RW-соединение не должно открываться из health")


def test_batch20b_health_reads_maintenance_from_ro_conn(tmp_path, monkeypatch):
    from wrappers import health, storage
    from storage import fact_graph

    assets_db = tmp_path / "assets.db"
    storage.init_db(assets_db)
    storage._ensure_maintenance_meta(assets_db)
    storage._set_last_maintenance_ts(assets_db, time.time())

    graph_db = tmp_path / "fact_graph.db"
    fact_graph.init_db(graph_db)
    fact_graph._ensure_graph_maintenance_meta(graph_db)
    fact_graph._set_graph_maintenance_ts(graph_db, time.time())
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))

    # Любое RW-подключение из storage/fact_graph — регрессия read-only контракта.
    monkeypatch.setattr(storage, "_connect", _boom)
    monkeypatch.setattr(fact_graph, "_connect", _boom)

    assets_block = health._assets_db_block(assets_db)
    assert assets_block["last_maintenance"] is not None, "last_maintenance потерян"

    graph_block = health._graph_db_block()
    assert graph_block["last_maintenance"] is not None, "graph last_maintenance потерян"


# =============================================================================
# P2.3 — порядок пайплайна executor для partial
# =============================================================================


def test_batch20b_executor_partial_enforce_and_ingest_before_promote(tmp_path, monkeypatch):
    from wrappers import executor as executor_mod
    from contextlib import nullcontext

    graph_db = tmp_path / "fact_graph.db"
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(graph_db))
    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)
    # Изоляция аудита: без CAP_DAC_OVERRIDE запись в /opt/data/scanner/logs
    # даёт PermissionError (контейнер), а на хосте — мусор в scanner/logs/.
    from wrappers import common as common_mod

    (tmp_path / "logs").mkdir()
    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")
    from storage import fact_graph

    fact_graph.init_db(graph_db)

    records = [{"host": f"h{i}.example.com", "a": [f"93.184.216.{i % 250 + 1}"], "aaaa": []} for i in range(25)]

    def fake_execute(args=None, timeout=None):
        # returncode отсутствует: timed-out partial с ненулевым returncode в
        # graph_ingest не идёт намеренно; здесь проверяем порядок шагов executor'а.
        return {"status": "partial", "domain": "example.com", "records": records}

    monkeypatch.setattr(executor_mod, "check_tool", lambda tool: {"timeout": 60, "max_timeout": 60, "max_output": 500})
    monkeypatch.setattr(
        executor_mod,
        "get_tool",
        lambda name: SimpleNamespace(validate=lambda args: ["example.com"], execute=fake_execute),
    )
    monkeypatch.setattr(executor_mod, "execution_slot", lambda ttl=None: nullcontext())

    result = executor_mod.execute("dnsx", ["example.com"], timeout=30)

    # Промоушен partial — последним шагом (внешний контракт не сломан).
    assert result["status"] == "partial"
    assert result["degraded"] is True
    # enforce_max_output сработал ДО промоушена: длинные списки были видны
    # верхнему уровню и обрезаны (25 records -> 20).
    assert result["data"]["truncated"] is True
    assert len(result["data"]["records"]) == 20
    # graph_ingest получил данные ДО промоушена — частичный прогон в графе.
    assert "graph_ingested" in result["data"]
    with fact_graph._connect(graph_db) as conn:
        relations = conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
    assert relations == 20


# =============================================================================
# P2.4 — единый дедлайн pcap_triage
# =============================================================================


def test_batch20b_pcap_triage_single_deadline(monkeypatch):
    from tools import pcap_triage

    clock = [1000.0]
    calls: list[tuple[str, int]] = []

    def fake_run_tshark(binary, capture_path, timeout, args, stage=""):
        calls.append((stage, timeout))
        clock[0] += 4.0
        return "Protocol  Rate  Frames\n"

    monkeypatch.setattr(pcap_triage, "_run_tshark", fake_run_tshark)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/tshark")
    monkeypatch.setattr("os.path.exists", lambda path: True)
    monkeypatch.setattr("time.monotonic", lambda: clock[0])

    # Бюджет 10s: этапы тратят по 4s — пайплайн обязан остановиться на 4-м
    # этапе (10+4+4+4 > 10), а не прогнать все 7 по 10s каждый. Исчерпание
    # бюджета — TimeoutError (таймаут), а не ValidationError (400/validation_error).
    with pytest.raises(TimeoutError):
        pcap_triage.execute(["/tmp/fake.pcap"], timeout=10)

    stages = [stage for stage, _ in calls]
    assert len(calls) < 7, f"пайплайн не ограничен единым дедлайном: {stages}"
    assert stages == ["packet_count", "frame_count", "conversations"]
    timeouts = [t for _, t in calls]
    assert timeouts == [10, 6, 2], "бюджет этапов не уменьшается по остатку дедлайна"


# =============================================================================
# P2.5 — recovery worker'ов: честный partial + degraded
# =============================================================================

_DEAD_PID = 999999


def _write_job(tmp_path: Path, job: dict) -> None:
    (tmp_path / f"{job['job_id']}.json").write_text(json.dumps(job), encoding="utf-8")


def test_batch20b_ffuf_worker_recovery_is_partial(tmp_path, monkeypatch):
    from tools import ffuf_status

    monkeypatch.setattr(ffuf_status, "JOBS_DIR", str(tmp_path))
    _write_job(
        tmp_path,
        {
            "job_id": "jobffuf",
            "tool": "ffuf",
            "status": "running",
            "worker_pid": _DEAD_PID,
            "start_time": time.time() - 100,
            "url": "https://example.com",
        },
    )
    (tmp_path / "jobffuf_ffuf.json").write_text(
        json.dumps({"results": [{"url": "https://example.com/a"}, {"url": "https://example.com/b"}]}),
        encoding="utf-8",
    )

    result = ffuf_status.execute(["jobffuf"])
    assert result["status"] == "partial", "восстановление после смерти воркера не partial"
    assert result["degraded"] is True
    assert result["degraded_reasons"] == ["worker_exited"]
    assert result["results_count"] == 2

    saved = json.loads((tmp_path / "jobffuf.json").read_text(encoding="utf-8"))
    assert saved["status"] == "partial"


def test_batch20b_gobuster_worker_recovery_is_partial(tmp_path, monkeypatch):
    from tools import gobuster_status

    monkeypatch.setattr(gobuster_status, "JOBS_DIR", str(tmp_path))
    results_file = tmp_path / "res.txt"
    results_file.write_text(
        '{"path": "/admin", "status": 200}\n{"path": "/login", "status": 301}\n',
        encoding="utf-8",
    )
    _write_job(
        tmp_path,
        {
            "job_id": "jobgob",
            "tool": "gobuster",
            "mode": "dir",
            "target": "example.com",
            "status": "running",
            "worker_pid": _DEAD_PID,
            "start_time": time.time() - 100,
            "results_file": str(results_file),
        },
    )

    result = gobuster_status.execute(["jobgob"])
    assert result["status"] == "partial", "восстановление после смерти воркера не partial"
    assert result["degraded"] is True
    assert result["degraded_reasons"] == ["worker_exited"]
    assert result["count"] == 2

    saved = json.loads((tmp_path / "jobgob.json").read_text(encoding="utf-8"))
    assert saved["status"] == "partial"


def test_batch20b_naabu_worker_recovery_is_partial(tmp_path, monkeypatch):
    from tools import naabu_status

    monkeypatch.setattr(naabu_status, "JOBS_DIR", str(tmp_path))
    out_file = tmp_path / "naabu.json"
    out_file.write_text('{"port": 443, "ip": "1.2.3.4"}\n{"port": 80, "ip": "1.2.3.4"}\n', encoding="utf-8")
    _write_job(
        tmp_path,
        {
            "job_id": "jobnaabu",
            "tool": "naabu",
            "target": "1.2.3.4",
            "status": "running",
            "worker_pid": _DEAD_PID,
            "start_time": time.time() - 100,
            "out_file": str(out_file),
        },
    )

    result = naabu_status.execute(["jobnaabu"])
    assert result["status"] == "partial", "восстановление после смерти воркера не partial"
    assert result["degraded"] is True
    assert result["degraded_reasons"] == ["worker_exited"]
    assert result["open_ports"] == [80, 443]

    saved = json.loads((tmp_path / "jobnaabu.json").read_text(encoding="utf-8"))
    assert saved["status"] == "partial"


# =============================================================================
# P2.5 — retention sweep: testssl JSON-массивы и nuclei-projects
# =============================================================================


def _bare_manager(retention_seconds: int):
    from api.jobs import JobManager

    mgr = JobManager.__new__(JobManager)
    mgr.jobs = {}
    mgr.lock = Lock()
    mgr.retention_seconds = retention_seconds
    # capacity 2 — чтобы проверить оба submit в тесте tuple-аргументов.
    mgr.queue = Queue(maxsize=2)
    return mgr


def test_batch20b_sweep_cleans_testssl_arrays_and_nuclei_projects(tmp_path, monkeypatch):
    import api.jobs as jobs_mod

    monkeypatch.setattr(jobs_mod, "BASE_DIR", tmp_path)
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir()
    projects_dir = tmp_path / "nuclei-projects"
    projects_dir.mkdir()

    old = time.time() - 10000

    finished = jobs_dir / "oldfin.json"
    finished.write_text(json.dumps({"status": "finished", "end_time": old}), encoding="utf-8")
    (jobs_dir / "oldfin.out").write_text("x", encoding="utf-8")
    os.utime(finished, (old, old))
    os.utime(jobs_dir / "oldfin.out", (old, old))

    # testssl-результат — JSON-массив без поля status; раньше skip навсегда.
    testssl = jobs_dir / "deadbeef_testssl.json"
    testssl.write_text(json.dumps([{"scan_result": "ok"}]), encoding="utf-8")
    os.utime(testssl, (old, old))

    # Живой job даже со старым mtime не трогаем.
    active = jobs_dir / "alivejob.json"
    active.write_text(json.dumps({"status": "running"}), encoding="utf-8")
    os.utime(active, (old, old))

    stale_project = projects_dir / "aaaa-stale"
    stale_project.mkdir()
    os.utime(stale_project, (old, old))

    live_project = projects_dir / "bbb-live"
    live_project.mkdir()
    live_job = jobs_dir / "bbb-live.json"
    live_job.write_text(json.dumps({"status": "running"}), encoding="utf-8")
    os.utime(live_project, (old, old))
    os.utime(live_job, (old, old))

    mgr = _bare_manager(retention_seconds=3600)
    dropped = mgr._sweep_finished_jobs()

    assert not finished.exists() and not (jobs_dir / "oldfin.out").exists()
    assert not testssl.exists(), "*_testssl.json (JSON-массив) не чистится"
    assert active.exists(), "активный job удалён sweep'ом"
    assert not stale_project.exists(), "осиротевший nuclei-project каталог не удалён"
    assert live_project.exists(), "нужный nuclei-project удалён"
    # finished.json + oldfin.out + testssl-массив (+ осиротевший project-каталог).
    assert dropped >= 3


def test_batch20b_submit_preserves_tuple_args(tmp_path, monkeypatch):
    import api.jobs as jobs_mod

    monkeypatch.setattr(jobs_mod, "BASE_DIR", tmp_path)
    (tmp_path / "jobs").mkdir()

    mgr = _bare_manager(retention_seconds=3600)
    args = ("target.example.com", "1000", "5")
    job = mgr.submit("curl", args)
    assert isinstance(job.args, tuple), "submit() теряет tuple из validate()"
    assert job.args == args

    job_list = mgr.submit("curl", list(args))
    assert isinstance(job_list.args, list)


# =============================================================================
# P2.6 — мелкие hardening-пункты
# =============================================================================


def test_batch20b_speedtest_raises_validation_error():
    from tools import speedtest

    with pytest.raises(ValidationError):
        speedtest._parse_int("not-a-number", "download_bytes")
    with pytest.raises(ValidationError):
        speedtest._parse_int(10, "upload_bytes")  # меньше MIN_BYTES


def test_batch20b_redaction_masks_censys_api_secret(monkeypatch):
    from wrappers import redaction

    secret = "censys-secret-value-0123456789"
    monkeypatch.setenv("CENSYS_API_SECRET", secret)
    assert "CENSYS_API_SECRET" in redaction.PROVIDER_SECRET_ENV_VARS
    cleaned = redaction.redact_text(f"header Authorization: {secret}")
    assert secret not in cleaned
    assert "[REDACTED]" in cleaned


def test_batch20b_confirmation_token_single_use(tmp_path):
    from wrappers.confirmation import ConfirmationManager

    mgr = ConfirmationManager(db_path=tmp_path / "confirmations.db")
    details = {"tool": "nmap", "target": "example.com"}
    token = mgr.request_token("nmap", details)

    assert mgr.verify_and_consume("nmap", token, details) is True
    # Второй вызов с тем же токеном — уже нет (атомарный one-shot).
    assert mgr.verify_and_consume("nmap", token, details) is False


def test_batch20b_jarm_missing_tls_response_is_error(monkeypatch):
    from tools import jarm

    monkeypatch.setattr(jarm, "BIN_PATH", "/bin/true")  # rc=0, пустой вывод
    result = jarm.execute(["example.com", "93.184.216.10", 443])
    assert result["status"] == "error", "ожидается единый статус 'error', а не 'failed'"
    assert result.get("error")


# =============================================================================
# Инвариант: ровно 79 @mcp.tool()
# =============================================================================


def test_batch20b_mcp_tool_count_still_79():
    root = Path(__file__).resolve().parents[1]
    source = (root / "scanner_mcp" / "server.py").read_text(encoding="utf-8")
    assert len(re.findall(r"@mcp\.tool\b", source)) == 79
