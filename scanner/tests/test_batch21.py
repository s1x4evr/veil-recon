#!/usr/bin/env python3
"""Batch 21: исправление 6 проблем качества данных (живой 3-слойный бенчмарк).

Покрытие:
  21.1  nuclei_status._extract_finding сохраняет matcher_name и
        extracted_results (http-missing-security-headers, tls-version,
        ssl-issuer, tech-detect);
  21.2  testssl WORKER_TEMPLATE без --fast/--connect-timeout, системный
        --openssl при наличии, --openssl-timeout/--ip сохранены;
  21.3  httpx: ложный tls.mismatched при IP-пиннинге+valid SNI снимается
        (ip_pinning_sni_verified=True), реальное несовпадение сохраняется;
        errors содержат контекст url/порта упавшего пройда;
  21.4  service_fingerprint сохраняет tunnel и cpes из nmap XML;
  21.5  все 7 *_status MCP-тулов: единая сигнатура (job_id, args);
  21.6  whois: отказ реестра -> status="error" (не success со всеми null);
        graph_ingest._map_naabu: пустой список портов -> ([], []);
  плюс: ровно 79 @mcp.tool() в scanner_mcp/server.py.

Инварианты: 79 @mcp.tool(); SSRF/VPN-гейты не ослабляются; тесты не создают
сетевых соединений и не пишут вне tmp_path.
"""

from __future__ import annotations

import ast
import inspect
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

# =============================================================================
# 21.1 — nuclei_status: matcher_name + extracted_results
# =============================================================================


def _finding(item: dict) -> dict:
    """_extract_finding для dict-входа всегда возвращает dict (type narrowing)."""
    from tools import nuclei_status

    res = nuclei_status._extract_finding(item)
    assert res is not None
    return res


def test_21_1_extract_finding_keeps_matcher_name_and_extracted_results():
    # http-missing-security-headers: имена заголовков в extracted-results.
    headers_item = {
        "template-id": "http-missing-security-headers",
        "info": {"name": "Missing Security Headers", "severity": "medium", "description": ""},
        "type": "http",
        "matched-at": "https://target.example.com",
        "matcher-name": "strict-transport-security",
        "extracted-results": ["strict-transport-security", "content-security-policy"],
    }
    res = _finding(headers_item)
    assert res["matcher_name"] == "strict-transport-security"
    assert res["extracted_results"] == ["strict-transport-security", "content-security-policy"]

    # tls-version: какая именно версия.
    tls_item = {
        "template-id": "tls-version",
        "info": {"name": "TLS Version Detection", "severity": "info"},
        "type": "ssl",
        "matcher-name": "tls12",
        "extracted-results": ["tls12"],
    }
    tls_res = _finding(tls_item)
    assert tls_res["matcher_name"] == "tls12"
    assert tls_res["extracted_results"] == ["tls12"]

    # ssl-issuer: издатель в extracted-results.
    issuer_item = {
        "template-id": "ssl-issuer",
        "info": {"name": "SSL Issuer", "severity": "info"},
        "type": "ssl",
        "extracted-results": ["Google Trust Services"],
    }
    issuer_res = _finding(issuer_item)
    assert issuer_res["matcher_name"] is None
    assert issuer_res["extracted_results"] == ["Google Trust Services"]

    # tech-detect: technology name.
    tech_item = {
        "template-id": "tech-detect",
        "info": {"name": "Tech Detection", "severity": "info"},
        "type": "http",
        "matcher-name": "nginx",
        "extracted-results": ["nginx"],
    }
    tech_res = _finding(tech_item)
    assert tech_res["matcher_name"] == "nginx"
    assert tech_res["extracted_results"] == ["nginx"]


def test_21_1_extract_finding_defaults_and_caps():
    # Нет новых полей — единообразные дефолты.
    bare = _finding({"template-id": "x", "info": {}})
    assert bare["matcher_name"] is None
    assert bare["extracted_results"] == []

    # extracted-results не список -> [].
    bad = _finding({"template-id": "x", "extracted-results": "not-a-list"})
    assert bad["extracted_results"] == []

    # Разумный потолок: обрезаем до 20 элементов.
    long_item = _finding({"template-id": "x", "extracted-results": [f"san-{i}" for i in range(50)]})
    assert len(long_item["extracted_results"]) == 20
    assert long_item["extracted_results"][0] == "san-0"

    # Underscore-варианты ключей тоже читаются.
    alt = _finding({"template-id": "x", "matcher_name": "m", "extracted_results": ["a"]})
    assert alt["matcher_name"] == "m"
    assert alt["extracted_results"] == ["a"]


# =============================================================================
# 21.2 — testssl: bash-сокеты (fd 5) и OpenSSL 3.0
# =============================================================================


def test_21_2_testssl_worker_template_drops_fast_and_connect_timeout():
    from tools import testssl

    tmpl = testssl.WORKER_TEMPLATE
    # Проверяем именно аргументы cmd (в кавычках); упоминания в комментариях
    # о причинах удаления допустимы.
    assert '"--fast"' not in tmpl
    assert '"--connect-timeout"' not in tmpl
    # Сохранённые опции и поведение IP-пиннинга (регрессия Batch 5 / TS-01).
    assert '"--openssl-timeout", "10"' in tmpl
    assert "--quiet" in tmpl
    assert "--warnings" in tmpl
    assert '"--jsonfile", report_json' in tmpl
    assert '"--ip", pinned_ip' in tmpl
    # Передача системного openssl в cmd.
    assert '"--openssl", openssl_bin' in tmpl


def test_21_2_testssl_execute_passes_system_openssl(tmp_path, monkeypatch):
    from tools import testssl

    monkeypatch.setattr(testssl, "JOBS_DIR", str(tmp_path))
    popen_calls: list[list] = []
    monkeypatch.setattr(testssl.subprocess, "Popen", lambda cmd, **kw: popen_calls.append(cmd))

    import shutil as _shutil

    real_which = _shutil.which
    fake_bins = {"testssl": "/opt/tools/bin/testssl", "hexdump": "/usr/bin/hexdump", "openssl": "/usr/bin/openssl"}
    monkeypatch.setattr(_shutil, "which", lambda name: fake_bins.get(name) or real_which(name))

    res = testssl.execute(["example.com", "93.184.216.34", 8443])
    assert res["status"] == "success"
    assert popen_calls, "worker script was not spawned"
    worker_script = popen_calls[0][2]
    # cfg внутри сгенерированного worker-скрипта содержит openssl_bin.
    assert '"openssl_bin": "/usr/bin/openssl"' in worker_script
    # И по-прежнему не содержит деприкейченных опций.
    assert '"--fast"' not in worker_script
    assert '"--connect-timeout"' not in worker_script
    assert '"--openssl-timeout"' in worker_script

    # Метаданные джобы не изменились (регрессия TS-01).
    meta = json.loads((tmp_path / f"{res['job_id']}.json").read_text(encoding="utf-8"))
    assert meta["endpoint"] == "example.com:8443"
    assert meta["sni"] == "example.com"


# =============================================================================
# 21.3 — httpx: ложный tls.mismatched при IP-пиннинге + URL в errors
# =============================================================================


def test_21_3_hostname_matches_cert_exact_and_wildcard():
    from tools.httpx import _hostname_matches_cert

    assert _hostname_matches_cert("target.example.com", {"subject_an": ["target.example.com"]}) is True
    # Case-insensitive.
    assert _hostname_matches_cert("TARGET.EXAMPLE.COM", {"subject_an": ["target.example.com"]}) is True
    # Одноуровневый wildcard.
    assert _hostname_matches_cert("target.example.com", {"subject_an": ["*.example.com"]}) is True
    # Двухуровневый хост НЕ покрывается одноуровневым wildcard.
    assert _hostname_matches_cert("a.target.example.com", {"subject_an": ["*.example.com"]}) is False
    # Только CN, SAN пуст.
    assert _hostname_matches_cert("target.example.com", {"subject_an": [], "subject_cn": "target.example.com"}) is True
    # Реальное несовпадение.
    assert _hostname_matches_cert("target.example.com", {"subject_an": ["other.com"], "subject_cn": "other.com"}) is False
    # Мусор на входе.
    assert _hostname_matches_cert("", {"subject_an": ["other.com"]}) is False
    assert _hostname_matches_cert("target.example.com", {}) is False


def _fake_httpx_run(stdout_lines: list[dict]):
    def fake_run(command, **kwargs):
        body = "\n".join(json.dumps(item) for item in stdout_lines)
        return {
            "stdout": body,
            "stderr": "",
            "returncode": 0,
            "soft_timed_out": False,
            "elapsed_seconds": 1.0,
            "terminated_by": None,
        }

    return fake_run


def test_21_3_httpx_ip_pinning_sni_verified_exact(monkeypatch):
    import tools.httpx as httpx_tool

    records = [
        {
            "url": "https://93.184.216.34:8443",
            "input": "93.184.216.34",
            "port": 8443,
            "tls": {"mismatched": True, "subject_an": ["target.example.com"], "subject_cn": "target.example.com"},
        },
        {"error": "i/o timeout", "url": "https://93.184.216.34:8080", "port": 8080},
    ]
    monkeypatch.setattr(httpx_tool, "run_process_soft_timeout", _fake_httpx_run(records))

    result = httpx_tool.execute(("target.example.com", "93.184.216.34", None, [], "target.example.com"))
    probe = result["probes"][0]
    assert probe["tls"]["mismatched"] is False
    assert probe["tls"]["ip_pinning_sni_verified"] is True
    # Контекст упавшего порта сохранился в errors.
    assert any("https://93.184.216.34:8080" in err for err in result["errors"])


def test_21_3_httpx_ip_pinning_sni_verified_wildcard_and_real_mismatch(monkeypatch):
    import tools.httpx as httpx_tool

    records = [
        {
            "url": "https://93.184.216.34:8443",
            "tls": {"mismatched": True, "subject_an": ["*.example.com"]},
        },
        {
            "url": "https://93.184.216.34:443",
            "tls": {"mismatched": True, "subject_an": ["other.com"], "subject_cn": "other.com"},
        },
        # Только порт, без url -> ":<port>: <error>".
        {"error": "connection refused", "port": 8443},
    ]
    monkeypatch.setattr(httpx_tool, "run_process_soft_timeout", _fake_httpx_run(records))

    result = httpx_tool.execute(("target.example.com", "93.184.216.34", None, [], "target.example.com"))

    wildcard_probe, mismatch_probe = result["probes"][0], result["probes"][1]
    assert wildcard_probe["tls"]["mismatched"] is False
    assert wildcard_probe["tls"]["ip_pinning_sni_verified"] is True
    # Реальное несовпадение не трогаем — ложных «спасений» не делаем.
    assert mismatch_probe["tls"]["mismatched"] is True
    assert "ip_pinning_sni_verified" not in mismatch_probe["tls"]
    assert any(err.startswith(":8443:") for err in result["errors"])


def test_21_3_httpx_mismatch_untouched_without_sni(monkeypatch):
    """Без sni_host (явный IP-таргет) mismatched остаётся как есть."""
    import tools.httpx as httpx_tool

    records = [{"url": "https://93.184.216.34", "tls": {"mismatched": True, "subject_an": ["93.184.216.34"]}}]
    monkeypatch.setattr(httpx_tool, "run_process_soft_timeout", _fake_httpx_run(records))

    result = httpx_tool.execute(("93.184.216.34", "93.184.216.34", None, [], None))
    assert result["probes"][0]["tls"]["mismatched"] is True


# =============================================================================
# 21.4 — service_fingerprint: tunnel + cpes
# =============================================================================

_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0" extrainfo=""
                 ostype="" method="probed" conf="10" tunnel="ssl">
          <cpe>cpe:/a:igor_sysoev:nginx</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="nginx" version="1.24.0"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed" reason="reset"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_21_4_service_fingerprint_parses_tunnel_and_cpes(monkeypatch):
    from tools import service_fingerprint

    proc = SimpleNamespace(returncode=0, stdout=_NMAP_XML, stderr="")
    monkeypatch.setattr(service_fingerprint.subprocess, "run", lambda *a, **k: proc)

    res = service_fingerprint.execute(["93.184.216.34", "93.184.216.34", "22,80,443"])
    assert res["status"] == "success"
    services = {svc["port"]: svc for svc in res["discovered_services"]}
    assert set(services) == {80, 443}

    ssl_svc = services[443]
    assert ssl_svc["product"] == "nginx"
    assert ssl_svc["tunnel"] == "ssl"
    assert ssl_svc["cpes"] == ["cpe:/a:igor_sysoev:nginx"]

    plain_svc = services[80]
    assert plain_svc["tunnel"] == ""
    assert plain_svc["cpes"] == []


# =============================================================================
# 21.5 — scanner_mcp/server.py: единая сигнатура всех 7 *_status
# =============================================================================

_STATUS_TOOLS = (
    "nmap_status",
    "subfinder_status",
    "naabu_status",
    "nuclei_status",
    "testssl_status",
    "ffuf_status",
    "gobuster_status",
)

_UUID = "11111111-1111-4111-8111-111111111111"


def test_21_5_all_status_tools_share_signature():
    from scanner_mcp import server as mcp_server

    for name in _STATUS_TOOLS:
        fn = getattr(mcp_server, name)
        params = list(inspect.signature(fn).parameters)
        assert params == ["job_id", "args"], f"{name}: unexpected signature {params}"


@pytest.mark.parametrize("tool_name", _STATUS_TOOLS)
def test_21_5_status_tools_accept_job_id_and_args(tool_name, monkeypatch):
    from scanner_mcp import server as mcp_server

    captured: dict = {}

    def fake_execute_tool(tool, args, timeout=mcp_server.API_TIMEOUT):
        captured["tool"] = tool
        captured["args"] = args
        captured["timeout"] = timeout
        return "{}"

    monkeypatch.setattr(mcp_server, "execute_tool", fake_execute_tool)
    fn = getattr(mcp_server, tool_name)

    # job_id=<uuid>
    assert fn(job_id=_UUID) == "{}"
    assert captured["args"] == [_UUID]
    assert captured["tool"] == tool_name

    # args=[<uuid>] (legacy)
    assert fn(args=[_UUID]) == "{}"
    assert captured["args"] == [_UUID]

    # timeout сохранился только у nuclei_status.
    if tool_name == "nuclei_status":
        assert captured["timeout"] == 100.0
    else:
        assert captured["timeout"] == mcp_server.API_TIMEOUT


@pytest.mark.parametrize("tool_name", _STATUS_TOOLS)
def test_21_5_status_tools_require_job_id(tool_name):
    from scanner_mcp import server as mcp_server

    with pytest.raises(ValueError):
        getattr(mcp_server, tool_name)()


def test_21_5_mcp_tool_count_is_79():
    """Инвариант Batch 21: ровно 79 @mcp.tool() в scanner_mcp/server.py (AST)."""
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


# =============================================================================
# 21.6 — whois: отказ реестра + graph_ingest: пустые порты
# =============================================================================


def test_21_6_whois_registry_rejection_is_error(monkeypatch):
    from tools import whois as whois_mod

    monkeypatch.setattr(
        whois_mod,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="Malformed request.\n", stderr=""),
    )
    # execute принимает уже провалидированный вид [target_type, target].
    res = whois_mod.execute(["domain", "example.ru"])
    assert res["status"] == "error"
    assert "Registry rejected WHOIS query" in res["error"]
    assert "apex domain" in res["error"]
    assert res["raw_output"] == "Malformed request."


def test_21_6_whois_normal_output_still_success(monkeypatch):
    """Регрессия: обычный whois-ответ не должен попадать под reject-эвристику."""
    from tools import whois as whois_mod

    raw = "registrar: TEST REGISTRAR\nnserver: ns1.test.ru.\nstate: REGISTERED, DELEGATED\n"
    monkeypatch.setattr(whois_mod, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=raw, stderr=""))
    res = whois_mod.execute(["domain", "example.ru"])
    assert res["status"] == "success"
    assert res["registrar"] == "TEST REGISTRAR"
    assert res["nameservers"] == ["ns1.test.ru"]


def test_21_6_whois_reject_marker_with_parsed_fields_stays_success(monkeypatch):
    """Маркер отказа в тексте, но распарсенные поля непусты -> success (не эскалируем)."""
    from tools import whois as whois_mod

    raw = "registrar: TEST REGISTRAR\nNote: invalid query for some field\n"
    monkeypatch.setattr(whois_mod, "run", lambda *a, **k: SimpleNamespace(returncode=0, stdout=raw, stderr=""))
    res = whois_mod.execute(["domain", "example.ru"])
    assert res["status"] == "success"


def test_21_6_map_naabu_start_response_writes_nothing():
    from storage.graph_ingest import _map_naabu

    # Ответ СТАРТА джобы: только job_id/target, open_ports ещё нет.
    start_response = {"job_id": _UUID, "target": "93.184.216.10", "status": "queued"}
    entities, relations = _map_naabu(start_response)
    assert entities == []
    assert relations == []

    # Пустой список портов (завершённый скан без открытых портов) — тоже ничего.
    entities, relations = _map_naabu({"status": "success", "target": "93.184.216.10", "open_ports": []})
    assert entities == []
    assert relations == []

    # Регрессия: реальные порты маппятся как раньше (host-bound узлы).
    entities, relations = _map_naabu({"status": "success", "target": "93.184.216.10", "open_ports": [80, 443]})
    assert len(relations) == 2
    assert {"kind": "port", "value": "93.184.216.10:443"} in entities


def test_21_6_ingest_naabu_start_response_is_noop(tmp_path, monkeypatch):
    """Сквозная проверка: ingestToolResult(стартовый ответ) -> None (без записи)."""
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(tmp_path / "graph.db"))
    monkeypatch.delenv("SCANNER_GRAPH_AUTO_INGEST", raising=False)
    from storage import fact_graph, graph_ingest

    fact_graph.init_db(tmp_path / "graph.db")
    summary = graph_ingest.ingest_tool_result("naabu", {"job_id": _UUID, "target": "93.184.216.10"})
    assert summary is None
    assert fact_graph.query_graph("domain", "93.184.216.10", db_path=tmp_path / "graph.db")["root"] is None
