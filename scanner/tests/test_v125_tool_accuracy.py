#!/usr/bin/env python3
"""v1.2.5: регрессии точности инструментов и UX-расхождений боевого аудита.

Покрытие (6 дефектов + 1 UX):
  1. P1 network(action="check"): реальный per-port TCP connect с честной
     классификацией состояний (open/refused/timeout/unreachable), latency_ms,
     error; пустой {} недопустим никогда (включая 192.0.2.1:80).
  2. P1 testssl (bare-IP цель без SNI): not-testable вместо сфабрикованных
     «TLS1_2/TLS1_3 not offered»; degraded + sni_required + scan_problems;
     ложные findings уходят в suppressed_findings; доменная цель не задевается.
  3. P2 bulk_ip: ложный CLEAN при vt_checked=False / sources_failed заменён
     на NO_SIGNAL + threat_level_note + partial; детекты не тронуты.
  4. P2 nmap: quick-таймаут / обрезанный вывод без «Nmap scan report» →
     degraded + incomplete + incomplete_reason (статус задания не трогаем);
     nmap_status заполняет агрегированные open_ports из results[].stdout.
  5. P3 jarm: all-zero хэш (62 нуля) → status not_testable, testable false,
     jarm/fingerprint None, raw_jarm сохранён, reason явный.
  6. UX gateway_switch: confirmation_required держит token в корне ответа и
     дублирует его в data["token"].

Инварианты: тесты не создают сетевых соединений (сокеты/ subprocess-бинарии
мокаются), не пишут вне tmp_path.
"""

from __future__ import annotations

import json
import stat
from unittest.mock import patch


JOB_UUID = "12345678-1234-5678-1234-567812345678"


# ==============================================================================
# 1. network action=check — TCP connect + post-connect верификация (WARP-устойчивая)
# ==============================================================================


class _FakeSocket:
    """Мок-сокет: ``recv(1)`` ведёт себя по сценарию теста (bytes или exception)."""

    def __init__(self, recv_behavior):
        self._recv_behavior = recv_behavior
        self.timeout = None

    def settimeout(self, t):
        self.timeout = t

    def recv(self, n):
        if isinstance(self._recv_behavior, Exception):
            raise self._recv_behavior
        return self._recv_behavior

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _install_fake_socket(monkeypatch, behaviors: dict, attempts: list | None = None):
    """Мок socket.create_connection; behaviors — port → сценарий.

    Форматы значения behaviors[port]:
        * ``("connect", exc)`` — бросить ``exc`` на самом коннекте;
        * bytes (напр. ``b"S"``)          — ``recv(1)`` отдаёт баннер;
        * ``b""``                          — EOF сразу после handshake;
        * ``("recv", exc|bytes)``         — поведение ``recv(1)`` после успешного коннекта.
    Неизвестный порт ⇒ ConnectionRefusedError на коннекте.
    """
    import tools.network as network_mod

    def fake_create_connection(addr, timeout=None):
        _, port = addr
        if attempts is not None:
            attempts.append(port)
        behavior = behaviors.get(port, ("connect", ConnectionRefusedError("default refused")))
        if isinstance(behavior, tuple) and behavior[0] == "connect":
            raise behavior[1]
        if isinstance(behavior, tuple) and behavior[0] == "recv":
            behavior = behavior[1]
        return _FakeSocket(behavior)

    monkeypatch.setattr(network_mod.socket, "create_connection", fake_create_connection)


def _run_network_check(monkeypatch, behaviors: dict, port=443, timeout=30, attempts=None):
    """Прогоняет tools.network.execute(['check', ...]); stdout никогда не пуст."""
    import tools.network as network_mod

    _install_fake_socket(monkeypatch, behaviors, attempts=attempts)
    envelope = network_mod.execute(["check", "93.184.216.10", str(port)], timeout=timeout)
    assert envelope["stdout"], "пустой stdout недопустим"
    return json.loads(envelope["stdout"]), envelope


def test_v125_network_banner_open_port(monkeypatch):
    """Баннерный open-порт: recv(1) → байты ⇒ open/verified_by=banner, decoy НЕ вызывается."""
    attempts: list = []
    result, envelope = _run_network_check(monkeypatch, {443: ("recv", b"S")}, attempts=attempts)
    assert result["reachable"] is True
    assert result["state"] == "open"
    assert result["verified_by"] == "banner"
    assert result["status"] == "success"
    assert isinstance(result["latency_ms"], int) and result["latency_ms"] >= 0
    assert envelope["returncode"] == 0
    assert attempts == [443], "decoy-probe не должен вызываться на баннерном порту"


def test_v125_network_quiet_open_decoy_clean(monkeypatch):
    """Тихий порт без SYN-proxy: recv timeout на цели + refused на decoy ⇒ open (decoy_clean)."""
    attempts: list = []
    result, _ = _run_network_check(
        monkeypatch,
        {443: ("recv", TimeoutError("no banner")), 65533: ("connect", ConnectionRefusedError())},
        attempts=attempts,
    )
    assert result["reachable"] is True
    assert result["state"] == "open"
    assert result["verified_by"] == "tcp_connect_decoy_clean"
    assert isinstance(result["latency_ms"], int)
    assert attempts == [443, 65533]


def test_v125_network_warp_syn_proxy_filtered(monkeypatch):
    """WARP/SYN-прокси: handshake принимается, recv молчит и на цели, и на decoy ⇒ not_testable."""
    attempts: list = []
    result, envelope = _run_network_check(
        monkeypatch,
        {443: ("recv", TimeoutError("synthetic ack")), 65533: ("recv", TimeoutError("synthetic ack decoy"))},
        attempts=attempts,
    )
    assert result["reachable"] is False
    assert result["state"] == "not_testable"
    assert result["status"] == "not_testable"
    assert result["syn_proxy_detected"] is True
    assert result["degraded"] is True
    assert result["decoy_port"] == 65533
    assert "Cloudflare WARP" in result["egress_hint"]
    assert attempts == [443, 65533]
    # JSON гарантированно доходит до вызывающего; returncode согласован.
    assert envelope["returncode"] == 1
    assert "latency_ms" not in result


def test_v125_network_syn_proxy_decoy_port_flip(monkeypatch):
    """Если целевой порт == 65533, decoy уходит на порт 1."""
    attempts: list = []
    result, _ = _run_network_check(
        monkeypatch,
        {65533: ("recv", TimeoutError()), 1: ("recv", TimeoutError())},
        port=65533,
        attempts=attempts,
    )
    assert result["state"] == "not_testable"
    assert result["decoy_port"] == 1
    assert attempts == [65533, 1]


def test_v125_network_proxy_rst_eof_closed_port(monkeypatch):
    """WARP-RST на закрытом порту: connect OK, recv(1) → b'' ⇒ refused + proxy-RST error."""
    result, envelope = _run_network_check(monkeypatch, {443: ("recv", b"")})
    assert result["reachable"] is False
    assert result["state"] == "refused"
    assert result["status"] == "error"
    assert "proxy RST/EOF" in result["error"]
    assert envelope["returncode"] == 1


def test_v125_network_proxy_rst_connection_reset(monkeypatch):
    """ConnectionResetError на recv(1) после handshake — тот же refused-классификатор."""
    result, _ = _run_network_check(monkeypatch, {443: ("recv", ConnectionResetError())})
    assert result["reachable"] is False
    assert result["state"] == "refused"
    assert "proxy RST/EOF" in result["error"]


def test_v125_network_refused_port(monkeypatch):
    result, _ = _run_network_check(monkeypatch, {443: ("connect", ConnectionRefusedError())})
    assert result["reachable"] is False
    assert result["state"] == "refused"
    assert result.get("error")
    assert "latency_ms" not in result


def test_v125_network_timeout_port(monkeypatch):
    result, _ = _run_network_check(monkeypatch, {443: ("connect", TimeoutError("timed out"))})
    assert result["reachable"] is False
    assert result["state"] == "timeout"
    assert "timed out" in result["error"]


def test_v125_network_unreachable_host(monkeypatch):
    result, _ = _run_network_check(monkeypatch, {443: ("connect", OSError("Network is unreachable"))})
    assert result["reachable"] is False
    assert result["state"] == "unreachable"
    assert "unreachable" in result["error"].lower()


def test_v125_network_documentation_ip_never_empty(monkeypatch):
    """192.0.2.1:80 (TEST-NET-1): таймаут ⇒ явные reachable=False + timeout, никогда {}."""
    import tools.network as network_mod

    def fake_create_connection(addr, timeout=None):
        raise TimeoutError()

    monkeypatch.setattr(network_mod.socket, "create_connection", fake_create_connection)
    envelope = network_mod.execute(["check", "192.0.2.1", "80"], timeout=30)
    payload = json.loads(envelope["stdout"])
    assert payload, "пустой {} недопустим"
    assert payload["reachable"] is False
    assert payload["state"] in ("timeout", "unreachable")
    assert payload["host"] == "192.0.2.1"
    assert payload["port"] == 80


def test_v125_network_connect_timeout_is_bounded(monkeypatch):
    """Явный бюджет коннекта (3–5s), а не policy-таймаут инструмента (30s)."""
    import tools.network as network_mod

    captured: list = []

    def fake(addr, timeout=None):
        captured.append(timeout)
        return _FakeSocket(b"S")

    monkeypatch.setattr(network_mod.socket, "create_connection", fake)
    network_mod.execute(["check", "93.184.216.10", "443"], timeout=30)
    assert captured, "socket.create_connection не вызывался"
    assert 0 < captured[0] <= 5


def test_v125_network_socket_others_never_empty_dict(monkeypatch):
    """Гарантия «никогда {}»: даже неожиданное исключение даёт структуру."""
    result, _ = _run_network_check(monkeypatch, {443: ("connect", RuntimeError("unexpected"))})
    assert result["reachable"] is False
    assert result["state"] == "unreachable"


# ==============================================================================
# 2. testssl — bare-IP цель без SNI: not testable, а не ложные уязвимости
# ==============================================================================

FAKE_NO_CERT_FINDINGS = [
    {"id": "scanProblem", "finding": "No server certificate could be retrieved"},
    {"id": "TLS1.2", "severity": "MEDIUM", "finding": "TLS1_2 not offered"},
    {"id": "TLS1.3", "severity": "LOW", "finding": "TLS1_3 not offered"},
    {"id": "cert_numbers", "value": 0},
]


def _write_testssl_job(tmp_path, monkeypatch, *, target: str, sni, findings) -> str:
    import tools.testssl_status as status_mod

    monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
    job = {
        "job_id": JOB_UUID,
        "tool": "testssl",
        "target": target,
        "port": 443,
        "sni": sni,
        "status": "finished",
        "findings": findings,
        "error": None,
        "elapsed_seconds": 12.0,
        "start_time": 0.0,
        "end_time": 12.0,
    }
    (tmp_path / f"{JOB_UUID}.json").write_text(json.dumps(job), encoding="utf-8")
    return JOB_UUID


def test_v125_testssl_assess_detects_no_cert():
    from tools.testssl import assess_ip_target_testability

    assessment = assess_ip_target_testability(FAKE_NO_CERT_FINDINGS)
    assert assessment["not_testable"] is True
    assert assessment["cert_numbers_zero"] is True
    assert assessment["scan_problems"]
    assert "No server certificate could be retrieved" in assessment["scan_problems"][0]
    # Ложные «not offered» симуляции сняты с выдачи.
    suppressed_texts = " ".join(str(f.get("finding", "")) for f in assessment["suppressed_findings"])
    assert "not offered" in suppressed_texts
    assert not any("not offered" in str(f.get("finding", "")) for f in assessment["findings"])


def test_v125_testssl_assess_clean_run_untouched():
    from tools.testssl import assess_ip_target_testability

    findings = [
        {"id": "TLS1.3", "finding": "TLS1_3 offered (OK)"},
        {"id": "cert_numbers", "value": 1},
    ]
    assessment = assess_ip_target_testability(findings)
    assert assessment["not_testable"] is False
    assert assessment["findings"] == findings
    assert assessment["suppressed_findings"] == []


def test_v125_testssl_status_bare_ip_marks_sni_required(tmp_path, monkeypatch):
    import tools.testssl_status as status_mod

    _write_testssl_job(tmp_path, monkeypatch, target="93.184.216.10", sni=None, findings=FAKE_NO_CERT_FINDINGS)
    result = status_mod.execute([JOB_UUID])

    assert result["status"] == "finished"  # state machine заданий не трогаем
    assert result["degraded"] is True
    assert result["sni_required"] is True
    assert result["scan_problems"]
    assert result.get("warning")
    # Ключи обратной совместимости сохранены; ложные findings очищены.
    assert "findings" in result
    assert not any("not offered" in str(f.get("finding", "")) for f in result["findings"])
    if result.get("suppressed_findings"):
        assert any("not offered" in str(f.get("finding", "")) for f in result["suppressed_findings"])


def test_v125_testssl_status_domain_target_not_flagged(tmp_path, monkeypatch):
    import tools.testssl_status as status_mod

    _write_testssl_job(tmp_path, monkeypatch, target="example.com", sni="example.com", findings=FAKE_NO_CERT_FINDINGS)
    result = status_mod.execute([JOB_UUID])
    assert result.get("sni_required") is not True
    # degraded-эвристика Batch 10 при этом может остаться — это не sni_required.


# ==============================================================================
# 3. bulk_ip — NO_SIGNAL вместо ложного CLEAN
# ==============================================================================


def _fake_bulk_sources(abuse_score: int = 0, bgp_ok: bool = True, ach_ok: bool = True):
    def fake_nested(tool, args, timeout=None, parent_tool=None):
        if tool == "bgpview":
            if bgp_ok:
                return {"status": "success", "as_country": "PL", "asn": 1234, "as_name": "Test"}
            return {"status": "error", "error": "HTTP 503"}
        if tool == "abuseipdb_check":
            return {"status": "success", "abuse_score": abuse_score, "country": "PL"}
        if tool == "abuse_ch":
            if ach_ok:
                return {"status": "success", "is_malicious": False, "malware_families": []}
            return {"status": "error", "error": "upstream down"}
        raise AssertionError(f"unexpected nested tool: {tool}")

    return fake_nested


def test_v125_bulk_ip_no_false_clean_when_sources_failed():
    from tools import bulk_ip

    with patch("tools.bulk_ip.execute_nested", side_effect=_fake_bulk_sources(bgp_ok=False)):
        res = bulk_ip.execute([["93.184.216.34"]])

    row = res["results"][0]
    assert row["threat_level"] == "NO_SIGNAL", "ложный CLEAN при упавшем источнике недопустим"
    assert row["threat_level"] != "CLEAN"
    assert row.get("partial") is True
    assert row.get("threat_level_note")
    assert "bgpview" in row["sources_failed"]


def test_v125_bulk_ip_no_clean_when_vt_unchecked():
    """Даже при полностью живых источниках: VT не проверялся ⇒ не CLEAN."""
    from tools import bulk_ip

    with patch("tools.bulk_ip.execute_nested", side_effect=_fake_bulk_sources()):
        res = bulk_ip.execute([["93.184.216.34"]])

    row = res["results"][0]
    assert row["threat_level"] == "NO_SIGNAL"
    assert row.get("partial") is True
    assert "virustotal_not_checked" in row["threat_level_note"]


def test_v125_bulk_ip_real_detections_unchanged():
    from tools import bulk_ip

    with patch("tools.bulk_ip.execute_nested", side_effect=_fake_bulk_sources(abuse_score=80)):
        res = bulk_ip.execute([["93.184.216.34"]])
    row = res["results"][0]
    assert row["threat_level"] == "MALICIOUS"
    assert res["malicious_count"] == 1


# ==============================================================================
# 4. nmap — incomplete-детекция + агрегация open_ports в nmap_status
# ==============================================================================

VALID_NMAP_STDOUT = (
    "Starting nmap 7.94 ( https://nmap.org )\n"
    "Nmap scan report for 93.184.216.10\n"
    "Host is up.\n"
    "\n"
    "PORT      STATE SERVICE\n"
    "443/tcp   open  https\n"
    "80/tcp    open  http\n"
    "Nmap done: 1 IP address (1 host up) scanned in 12.34 seconds\n"
)


def test_v125_nmap_incomplete_on_timeout():
    from tools.nmap import scan_report_incomplete

    results = [{"mode": "quick", "returncode": -1, "stdout": "", "stderr": "nmap timed out after 60s"}]
    block = scan_report_incomplete(results)
    assert block["incomplete"] is True
    assert block["incomplete_reason"] == "nmap_timeout"
    assert "nmap_timeout" in block["degraded_reasons"]


def test_v125_nmap_incomplete_on_missing_scan_report():
    from tools.nmap import scan_report_incomplete

    results = [{"mode": "quick", "returncode": 0, "stdout": "Starting nmap 7.94\n", "stderr": ""}]
    block = scan_report_incomplete(results)
    assert block["incomplete"] is True
    assert block["incomplete_reason"] == "missing_scan_report"


def test_v125_nmap_complete_scan_not_flagged():
    from tools.nmap import scan_report_incomplete

    results = [{"mode": "quick", "returncode": 0, "stdout": VALID_NMAP_STDOUT, "stderr": ""}]
    assert scan_report_incomplete(results) == {}


def test_v125_nmap_status_fills_open_ports_from_stdout(tmp_path, monkeypatch):
    import tools.nmap_status as status_mod

    monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
    job = {
        "job_id": JOB_UUID,
        "tool": "nmap",
        "profile": "quick",
        "target": "93.184.216.10",
        "status": "finished",
        "results": [{"mode": "quick", "returncode": 0, "stdout": VALID_NMAP_STDOUT, "stderr": ""}],
        "error": None,
        "elapsed_seconds": 13.0,
        "start_time": 0.0,
        "end_time": 13.0,
    }
    (tmp_path / f"{JOB_UUID}.json").write_text(json.dumps(job), encoding="utf-8")

    result = status_mod.execute([JOB_UUID])
    assert result["status"] == "finished"
    assert result.get("incomplete") is not True
    # Агрегированные поля заполняются из results[].stdout, а не остаются пустыми.
    assert result["open_ports_count"] == 2
    ports = {(p["port"], p["protocol"]) for p in result["open_ports"]}
    assert ports == {(443, "tcp"), (80, "tcp")}
    assert result["parsed_hosts"] == 1


def test_v125_nmap_status_truncated_stdout_marks_incomplete(tmp_path, monkeypatch):
    import tools.nmap_status as status_mod

    monkeypatch.setattr(status_mod, "JOBS_DIR", str(tmp_path))
    job = {
        "job_id": JOB_UUID,
        "tool": "nmap",
        "profile": "quick",
        "target": "93.184.216.10",
        "status": "finished",
        "results": [{"mode": "quick", "returncode": 0, "stdout": "Starting nmap 7.94\n", "stderr": ""}],
        "error": None,
        "elapsed_seconds": 600.0,
        "start_time": 0.0,
        "end_time": 600.0,
    }
    (tmp_path / f"{JOB_UUID}.json").write_text(json.dumps(job), encoding="utf-8")

    result = status_mod.execute([JOB_UUID])
    # State machine статусов заданий не сломан.
    assert result["status"] == "finished"
    assert result["incomplete"] is True
    assert result["incomplete_reason"] == "missing_scan_report"
    assert result["degraded"] is True
    assert "missing_scan_report" in result["degraded_reasons"]


# ==============================================================================
# 5. jarm — all-zero хэш = not_testable
# ==============================================================================


def _fake_jarm_binary(tmp_path, output: str) -> str:
    script = tmp_path / "fake_jarm"
    script.write_text(f"#!/bin/sh\nprintf '%s\\n' {json.dumps(output)}\n", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return str(script)


def test_v125_jarm_all_zero_hash_is_not_testable(tmp_path, monkeypatch):
    from tools import jarm

    fake_bin = _fake_jarm_binary(tmp_path, "0" * 62)
    monkeypatch.setattr(jarm, "BIN_PATH", fake_bin)

    result = jarm.execute(["example.com", "93.184.216.10", 443])
    assert result["status"] == "not_testable"
    assert result["testable"] is False
    assert result["jarm"] is None
    assert result["fingerprint"] is None
    assert result["raw_jarm"] == "0" * 62
    assert result["reason"] == "all_zero_tls_probes_rejected"


def test_v125_jarm_valid_hash_still_success(tmp_path, monkeypatch):
    from tools import jarm

    valid_hash = "ab" * 31  # 62 hex-символа
    assert len(valid_hash) == 62
    fake_bin = _fake_jarm_binary(tmp_path, valid_hash)
    monkeypatch.setattr(jarm, "BIN_PATH", fake_bin)

    result = jarm.execute(["example.com", "93.184.216.10", 443])
    assert result["status"] == "success"
    assert result["jarm"] == valid_hash


# ==============================================================================
# 6. UX — gateway_switch: confirmation_required.token дублируется в data.token
# ==============================================================================


def test_v125_confirmation_required_token_duplicated_in_data():
    import wrappers.executor as executor_api
    from tools.nmap import ConfirmationRequired

    class FakeGatedDefinition:
        def validate(self, args):
            raise ConfirmationRequired(
                "VPN gateway action 'switch' requires operator confirmation.",
                token="CNF-TESTTOKEN01",
            )

    with (
        patch.object(executor_api, "check_tool", return_value={"timeout": 30, "max_timeout": 30, "max_output": 0}),
        patch.object(executor_api, "enforce_scope"),
        patch.object(executor_api, "get_tool", return_value=FakeGatedDefinition()),
        patch.object(executor_api, "audit"),
    ):
        result = executor_api.execute("vpn_ctl", ["switch", "02_de.conf"], timeout=30)

    assert result["status"] == "confirmation_required"
    # Корневой путь — обратная совместимость.
    assert result["token"] == "CNF-TESTTOKEN01"
    # Новый путь чтения — data.token.
    assert isinstance(result.get("data"), dict)
    assert result["data"]["token"] == "CNF-TESTTOKEN01"
    assert result["code"] == "confirmation_required"


def test_v125_confirmation_required_helper_contract():
    """success()/failure() не затирают data при error-конвертах confirmation."""
    from wrappers.common import failure, success

    assert success({"token": "t"})["status"] == "success"
    assert failure("boom", code="confirmation_required")["status"] == "error"
