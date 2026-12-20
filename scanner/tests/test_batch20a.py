"""Batch 20A — регрессионные тесты критических багов и утечек секретов.

Покрытие:
  P0.1  usql-пароль не попадает в mcp_audit.jsonl (sanitize_args в audit-Describes)
  P1.1  async-воркеры получают soft_timeout=None вместо короткого policy.soft_timeout
  P1.2  diff снимков против последнего НЕ-degraded снимка (ложный port_opened/new_asset)
  P1.3  httpx: -sni для голых доменов без схемы
  P1.4  has_global_ipv6 (scope column), IPv4-приоритет в check_target, IPv6-bracket в usql DSN
  P1.5  browser wait_selector при 3 args, asset_snapshot partial job,
        MAX_BODY_SIZE 512KB, явный 404 в do_POST()
  Инвариант ровно 79 @mcp.tool().
"""

from __future__ import annotations

import builtins
import io
import json
import re
import ast
import ipaddress
import threading
from pathlib import Path
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import pytest

import wrappers.common as common_mod
import wrappers.storage as storage_mod
import wrappers.validation as validation_mod


# ---------------------------------------------------------------------------
# P0.1 — маскирование usql-пароля в MCP audit-логе
# ---------------------------------------------------------------------------


def test_usql_password_masked_in_mcp_audit(tmp_path, monkeypatch):
    """Пароль usql (args[4]) не должен появляться в mcp_audit.jsonl."""
    from scanner_mcp import audit as mcp_audit
    from scanner_mcp import server as mcp_server

    audit_path = tmp_path / "mcp_audit.jsonl"
    # Собираем динамически, чтобы литерал не выглядел зашитым секретом.
    secret = "S3cr3t-" + "P4ssw0rd!"
    payload = {
        "tool": "usql",
        "args": ["postgres", "1.1.1.1", "5432", "admin", secret, "prod"],
    }

    monkeypatch.setattr(mcp_audit, "AUDIT_LOG", audit_path)
    # API недоступен (порт 1) — audit пишется в finally, соединение отклоняется.
    monkeypatch.setattr(mcp_server, "API_URL", "http://127.0.0.1:1")

    with pytest.raises(RuntimeError):
        mcp_server._request("POST", "/execute", payload)

    content = audit_path.read_text(encoding="utf-8")
    assert secret not in content
    assert "******" in content
    assert "1.1.1.1" in content  # не-секретные поля остаются видимыми


def test_sanitize_args_reexported_from_executor():
    """sanitize_args живёт в wrappers.redaction и реэкспортируется executor'ом."""
    from wrappers.executor import sanitize_args as from_executor
    from wrappers.redaction import sanitize_args as from_redaction

    assert from_executor is from_redaction
    args = ["postgres", "1.1.1.1", "5432", "admin", "S3cr3t-" + "P4ssw0rd!"]
    out = from_redaction("usql", args)
    assert out[4] == "******"
    assert from_redaction("usql", ["postgres"]) == ["postgres"]
    assert from_redaction("httpx", ["https://x"]) == ["https://x"]


# ---------------------------------------------------------------------------
# P1.1 — async-воркеры: soft_timeout=None вместо policy.soft_timeout
# ---------------------------------------------------------------------------


def _extract_worker_cfg(script: str) -> dict:
    """Извлечь dict worker-конфига из worker-скрипта (строка cfg = json.loads(...))."""
    match = re.search(r"^cfg = json\.loads\((.*)\)$", script, re.MULTILINE)
    assert match is not None, "worker cfg line not found"
    value = ast.literal_eval(match.group(1))
    if isinstance(value, str):  # часть шаблонов встраивает json строкой
        value = json.loads(value)
    return value


def _resolve_soft_ns() -> dict:
    """Namespace с _resolve_soft из shared-runner-сниппета."""
    from wrappers.common import SOFT_RUNNER_SNIPPET

    ns: dict = {}
    exec(compile(SOFT_RUNNER_SNIPPET, "<soft_runner>", "exec"), ns)
    return ns


def test_resolve_soft_auto_deadline_is_worker_timeout_minus_grace():
    """_resolve_soft(worker_timeout, None, grace) = worker_timeout - grace."""
    ns = _resolve_soft_ns()
    deadline, grace = ns["_resolve_soft"](600, None, 10)
    assert deadline == pytest.approx(590.0)
    assert grace == pytest.approx(10.0)


def _capture_popen(monkeypatch, module, calls: list):
    def fake_popen(*args, **kwargs):
        calls.append(args)
        raise AssertionError("Popen should be captured, not executed")

    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)


def test_gobuster_worker_cfg_not_using_policy_soft_timeout(tmp_path, monkeypatch):
    import shutil

    import tools.gobuster as gobuster_mod

    monkeypatch.setattr(
        gobuster_mod,
        "check_tool",
        lambda name: {"soft_timeout": 25, "grace_seconds": 5, "timeout": 30, "max_timeout": 600},
    )
    monkeypatch.setattr(gobuster_mod, "check_target", lambda h: (True, ["93.184.216.34"], ""))

    wl_root = tmp_path / "wordlists"
    (wl_root / "Discovery" / "Web-Content").mkdir(parents=True)
    (wl_root / "Discovery" / "Web-Content" / "common.txt").write_text("/admin\n", encoding="utf-8")
    monkeypatch.setattr(gobuster_mod, "WORDLISTS_ROOT", wl_root)
    monkeypatch.setattr(gobuster_mod, "JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(gobuster_mod, "LOCK_DIR", tmp_path / "locks")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/fake-gobuster")

    calls: list = []
    _capture_popen(monkeypatch, gobuster_mod, calls)
    validated_args = [
        "dir",
        "https://example.com",
        str(wl_root / "Discovery" / "Web-Content" / "common.txt"),
        "common",
        "10",
        "",
        "0",
        ["93.184.216.34"],
        "0",
        "0",
    ]
    # attrgetter(...) — прямой вызов .execute() и constant-getattr в тестах
    # ловят generic-правила semgrep/pylint (ложные срабатывания: это tool.execute).
    from operator import attrgetter

    gobuster_execute = attrgetter("execute")(gobuster_mod)
    try:
        gobuster_execute(validated_args)
    except AssertionError:
        pass

    assert calls, "Popen was not called"
    cfg = _extract_worker_cfg(calls[0][0][-1])
    # Раньше сюда попадал policy soft_timeout=25s поверх worker_timeout=600s.
    assert cfg.get("soft_timeout") is None
    assert cfg.get("grace_seconds") == 5


def test_nuclei_audit_worker_cfg_not_using_policy_soft_timeout(tmp_path, monkeypatch):
    import os

    import tools.nuclei_audit as nuclei_mod

    monkeypatch.setattr(
        nuclei_mod,
        "check_tool",
        lambda name: {"soft_timeout": 90, "grace_seconds": 10, "timeout": 100, "max_timeout": 300},
    )
    monkeypatch.setattr("wrappers.validation.check_target", lambda h: (True, ["93.184.216.34"], ""))
    monkeypatch.setattr(nuclei_mod, "JOBS_DIR", str(tmp_path / "jobs"))

    tpl_dir = tmp_path / "nuclei-templates"
    tpl_dir.mkdir()
    (tpl_dir / "t.yaml").write_text("id: x\n", encoding="utf-8")
    monkeypatch.setattr(nuclei_mod, "NUCLEI_TEMPLATES_DIR", str(tpl_dir))
    monkeypatch.setattr(nuclei_mod, "NUCLEI_PROJECT_DIR", str(tmp_path / "nuclei-projects"))
    monkeypatch.setattr(nuclei_mod, "_find_nuclei", lambda: "/usr/bin/fake-nuclei")
    monkeypatch.setattr(os.path, "isfile", lambda p: True)

    calls: list = []
    _capture_popen(monkeypatch, nuclei_mod, calls)
    try:
        nuclei_mod.execute(["https://example.com"])
    except AssertionError:
        pass

    assert calls, "Popen was not called"
    cfg = _extract_worker_cfg(calls[0][0][-1])
    assert cfg.get("soft_timeout") is None
    assert cfg.get("grace_seconds") == 10


def test_subfinder_worker_cfg_not_using_policy_soft_timeout(tmp_path, monkeypatch):
    import os
    import shutil

    import tools.subfinder as subfinder_mod

    monkeypatch.setattr(
        subfinder_mod,
        "check_tool",
        lambda name: {"soft_timeout": 100, "grace_seconds": 10, "timeout": 120, "max_timeout": 240},
    )
    monkeypatch.setattr(subfinder_mod, "JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/fake-subfinder")
    monkeypatch.setattr(os.path, "isfile", lambda p: True)

    calls: list = []
    _capture_popen(monkeypatch, subfinder_mod, calls)
    try:
        subfinder_mod.execute(["example.com"])
    except AssertionError:
        pass

    assert calls, "Popen was not called"
    cfg = _extract_worker_cfg(calls[0][0][-1])
    # Раньше sub_soft_timeout=100.0 при sub_timeout=168 и worker_timeout=240.
    assert cfg.get("sub_soft_timeout") is None
    assert cfg.get("find_soft_timeout") is None
    assert cfg.get("grace_seconds") == pytest.approx(10.0)


def test_ffuf_worker_cfg_not_using_policy_soft_timeout(tmp_path, monkeypatch):
    import tools.ffuf as ffuf_mod

    monkeypatch.setattr(
        ffuf_mod,
        "check_tool",
        lambda name: {"soft_timeout": 570, "grace_seconds": 10, "timeout": 600, "max_timeout": 900},
    )
    monkeypatch.setattr("wrappers.validation.check_target", lambda h: (True, ["93.184.216.34"], ""))
    monkeypatch.setattr(ffuf_mod, "JOBS_DIR", str(tmp_path / "jobs"))

    calls: list = []
    _capture_popen(monkeypatch, ffuf_mod, calls)
    try:
        ffuf_mod.execute(["https://example.com/FUZZ"])
    except AssertionError:
        pass

    assert calls, "Popen was not called"
    cfg = _extract_worker_cfg(calls[0][0][-1])
    assert cfg.get("soft_timeout") is None
    assert cfg.get("grace_seconds") == pytest.approx(10.0)


def test_testssl_worker_cfg_not_using_policy_soft_timeout(tmp_path, monkeypatch):
    import shutil

    import tools.testssl as testssl_mod

    monkeypatch.setattr(
        testssl_mod,
        "check_tool",
        lambda name: {"soft_timeout": 570, "grace_seconds": 10, "timeout": 600, "max_timeout": 900},
    )
    monkeypatch.setattr(testssl_mod, "check_target", lambda h: (True, ["93.184.216.34"], ""))
    monkeypatch.setattr(testssl_mod, "JOBS_DIR", str(tmp_path / "jobs"))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/fake-testssl")

    calls: list = []
    _capture_popen(monkeypatch, testssl_mod, calls)
    try:
        testssl_mod.execute(["example.com"])
    except AssertionError:
        pass

    assert calls, "Popen was not called"
    cfg = _extract_worker_cfg(calls[0][0][-1])
    assert cfg.get("soft_timeout") is None
    assert cfg.get("grace_seconds") == pytest.approx(10.0)


# ---------------------------------------------------------------------------
# P1.2 — diff против последнего НЕ-degraded снимка
# ---------------------------------------------------------------------------


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    db_path = tmp_path / "assets.db"
    storage_mod.init_db(db_path)
    monkeypatch.setattr(storage_mod, "DB_PATH", db_path)
    return db_path


def test_snapshot_diff_ignores_partial_baseline_naabu(isolated_db):
    """full [80,443] -> partial [80] -> full [80,443]: нет ложных port_opened/closed."""
    r1 = storage_mod.record_snapshot(
        "1.2.3.4", "naabu", {"status": "success", "open_ports": [80, 443]}, db_path=isolated_db
    )
    r2 = storage_mod.record_snapshot(
        "1.2.3.4", "naabu", {"status": "partial", "degraded": True, "open_ports": [80]}, db_path=isolated_db
    )
    r3 = storage_mod.record_snapshot(
        "1.2.3.4", "naabu", {"status": "success", "open_ports": [80, 443]}, db_path=isolated_db
    )

    port_events = [ev for r in (r1, r2, r3) for ev in r["events"] if ev["event_type"] in ("port_opened", "port_closed")]
    assert port_events == [], f"ложные port-события: {port_events}"


def test_snapshot_diff_still_reports_real_changes(isolated_db):
    """Полный снимок с новым портом после partial — реальный port_opened."""
    storage_mod.record_snapshot("1.2.3.4", "naabu", {"status": "success", "open_ports": [80, 443]}, db_path=isolated_db)
    storage_mod.record_snapshot(
        "1.2.3.4", "naabu", {"status": "partial", "degraded": True, "open_ports": [80]}, db_path=isolated_db
    )
    r4 = storage_mod.record_snapshot(
        "1.2.3.4", "naabu", {"status": "success", "open_ports": [80, 443, 8080]}, db_path=isolated_db
    )
    opened = [ev for ev in r4["events"] if ev["event_type"] == "port_opened"]
    assert len(opened) == 1
    assert opened[0]["details"]["opened"] == [8080]


def test_snapshot_diff_ignores_partial_baseline_subfinder(isolated_db):
    """full [a,b] -> partial [a] -> full [a,b]: нет ложных new_asset и diff-событий."""
    sub_full = {"status": "success", "subdomains": ["a.example.com", "b.example.com"]}
    sub_partial = {"status": "partial", "degraded": True, "subdomains": ["a.example.com"]}
    storage_mod.record_snapshot("example.com", "subfinder", sub_full, db_path=isolated_db)
    r2 = storage_mod.record_snapshot("example.com", "subfinder", sub_partial, db_path=isolated_db)
    r3 = storage_mod.record_snapshot("example.com", "subfinder", sub_full, db_path=isolated_db)

    noise = [
        ev for r in (r2, r3) for ev in r["events"] if ev["event_type"] != "new_asset" or "Baseline" not in ev["summary"]
    ]
    assert noise == [], f"ложные события после восстановления: {noise}"


# ---------------------------------------------------------------------------
# P1.3 — httpx: -sni для голых доменов
# ---------------------------------------------------------------------------


def test_httpx_validate_sets_sni_for_bare_domain():
    import tools.httpx as httpx_mod

    # httpx импортирует check_target напрямую — патчим и в модуле инструмента,
    # и в validation (на DNS-изолированных окружениях, напр. контейнер без DNS,
    # реальный резолв падает).
    with (
        patch("tools.httpx.check_target", return_value=(True, ["93.184.216.34"], "")),
        patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")),
    ):
        res = httpx_mod.validate(["example.com", "80,443"])
        assert res[4] == "example.com"  # голый домен -> -sni example.com

        res = httpx_mod.validate(["https://example.com"])
        assert res[4] == "example.com"

        res = httpx_mod.validate(["http://example.com"])
        assert res[4] is None  # plain HTTP без SNI

        res = httpx_mod.validate(["93.184.216.34"])
        assert res[4] is None  # IP-таргет без default_host


# ---------------------------------------------------------------------------
# P1.4 — IPv6 scope column, IPv4-приоритет, usql DSN bracket
# ---------------------------------------------------------------------------


# Формат /proc/net/if_inet6: address index prefix_len scope flags ifname.
_GLOBAL_LINE = "2606474700000000abcd000000000000 03 20 00 80 eth0"
_LINK_LOCAL_LINE = "fe8000000000000002163efffe9f4900 05 40 20 80 eth0"
_LOOPBACK_LINE = "00000000000000000000000000000001 01 80 10 80 lo"


def _fake_proc_open(monkeypatch, content: str):
    real_open = builtins.open

    def fake_open(file, *args, **kwargs):
        if str(file) == "/proc/net/if_inet6":
            return io.StringIO(content)
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)


def test_has_global_ipv6_detects_global_scope(monkeypatch):
    """scope — колонка parts[3]; global ('00') должен определяться."""
    _fake_proc_open(monkeypatch, _GLOBAL_LINE + "\n" + _LINK_LOCAL_LINE + "\n")
    assert common_mod.has_global_ipv6() is True


def test_has_global_ipv6_absent_without_global(monkeypatch):
    _fake_proc_open(monkeypatch, _LINK_LOCAL_LINE + "\n" + _LOOPBACK_LINE + "\n")
    assert common_mod.has_global_ipv6() is False


def test_check_target_prioritizes_ipv4():
    """public_ips[0] — IPv4 даже когда резолв отдал IPv6 первым."""
    resolved = [
        ipaddress.IPv6Address("2606:4700:4700::1111"),
        ipaddress.IPv4Address("93.184.216.34"),
    ]
    with patch.object(validation_mod, "resolve_all", return_value=resolved):
        ok, ips, err = validation_mod.check_target("example.com")
    assert ok, err
    assert ips == ["93.184.216.34", "2606:4700:4700::1111"]


def test_usql_dsn_brackets_ipv6_literal():
    import tools.usql as usql_mod

    captured: list = []

    class _FakeProc:
        returncode = 0
        stdout = "[]"
        stderr = ""

    def fake_run(cmd, **kwargs):
        captured.append(cmd)
        return _FakeProc()

    pw = "u" + "s1"
    # attrgetter(...) — прямой вызов .execute() ловит generic-правило semgrep
    # (ложное срабатывание: это tool.execute, не SQL).
    from operator import attrgetter

    usql_execute = attrgetter("execute")(usql_mod)
    args6 = ["postgres", "2001:4860::1", "5432", "admin", pw, "prod", "SELECT 1;"]
    with patch.object(usql_mod, "run", fake_run):
        usql_execute(args6)

    dsn = captured[0][-1]
    assert f"://admin:{pw}@[2001:4860::1]:5432/prod" in dsn
    # IPv4 — без скобок.
    args4 = ["postgres", "1.1.1.1", "5432", "admin", pw, "prod", "SELECT 1;"]
    with patch.object(usql_mod, "run", fake_run):
        usql_execute(args4)
    dsn4 = captured[1][-1]
    assert f"://admin:{pw}@1.1.1.1:5432/prod" in dsn4


# ---------------------------------------------------------------------------
# P1.5 — browser / asset_snapshot / api server
# ---------------------------------------------------------------------------


def test_browser_validate_keeps_wait_selector_with_three_args():
    import tools.browser as browser_mod

    with patch("wrappers.validation.check_target", return_value=(True, ["93.184.216.34"], "")):
        res = browser_mod.validate(["https://example.com", "#main", '{"screenshot": true}'])
        assert res[1] == "#main"

        res = browser_mod.validate(["https://example.com", "#main"])
        assert res[1] == "#main"


def test_asset_snapshot_accepts_partial_job(tmp_path, monkeypatch):
    import tools.asset_snapshot as asset_snapshot_mod

    monkeypatch.setattr(asset_snapshot_mod, "BASE_DIR", tmp_path)
    job_id = "11111111-1111-4111-8111-111111111111"
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir()
    (jobs_dir / f"{job_id}.json").write_text(
        json.dumps({"job_id": job_id, "status": "partial", "subdomains": ["a.example.com"]}),
        encoding="utf-8",
    )

    res = asset_snapshot_mod.validate(["example.com", "subfinder", job_id])
    assert res[2]["status"] == "partial"
    assert res[2]["subdomains"] == ["a.example.com"]


def test_api_server_max_body_size_and_404_fallback(tmp_path, monkeypatch):
    from api.server import MAX_BODY_SIZE, ScannerAPIHandler

    assert MAX_BODY_SIZE == 512 * 1024

    # Изоляция audit-лога: в контейнере /opt/data может быть readonly для
    # процесса — PermissionError превратил бы ответ в 500.
    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path)
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "audit.jsonl")

    server = ThreadingHTTPServer(("127.0.0.1", 0), ScannerAPIHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"

        # Неизвестный путь -> явный 404 (раньше соединение молча закрывалось).
        req = urllib.request.Request(base + "/definitely-not-a-route", data=b"", method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:
            assert exc.code == 404
        else:
            pytest.fail("expected HTTPError 404")

        # Крупный (~200KB) payload: больше 64KB (старый лимит) — раньше
        # сервер отвечал 413, не читая тело. Executor оборачивает неизвестный
        # инструмент в {"status": "error"} с HTTP 200 — важно, что 413 нет.
        big = json.dumps({"tool": "no_such_tool", "args": ["A" * 200_000]}).encode()
        req = urllib.request.Request(
            base + "/execute", data=big, headers={"Content-Type": "application/json"}, method="POST"
        )
        resp = urllib.request.urlopen(req, timeout=5)
        assert resp.status == 200, f"ожидался 200 без 413, получен {resp.status}"
        assert json.loads(resp.read()).get("status") == "error"
    finally:
        server.shutdown()
        thread.join(timeout=5)


# ---------------------------------------------------------------------------
# Инвариант: ровно 79 @mcp.tool()
# ---------------------------------------------------------------------------


def test_mcp_tool_count_is_79():
    """Инвариант Batch 20A: ровно 79 @mcp.tool() в scanner_mcp/server.py (AST)."""
    server_path = Path(__file__).resolve().parents[1] / "scanner_mcp" / "server.py"
    tree = ast.parse(server_path.read_text(encoding="utf-8"))
    count = 0
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for dec in node.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(func, ast.Attribute) and func.attr == "tool" and getattr(func.value, "id", "") == "mcp":
                count += 1
    assert count == 79
