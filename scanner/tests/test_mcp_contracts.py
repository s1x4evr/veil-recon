#!/usr/bin/env python3
"""Batch 17 (PR-6): сквозные контракт-тесты FastMCP <-> tools/*.validate() <-> policy.yaml <-> SKILL catalog.

Слои проверки:
  1. Интроспекция реальных схем FastMCP (76 инструментов) — через tool manager
     сервера, не regex-ом по исходнику.
  2. Сверка tools/registry.py (70) <-> configs/policy.yaml (70) <-> server.py (76):
     каждый реестровый инструмент обязан иметь запись политики и MCP-вызов;
     специальные MCP-инструменты (health/queue/gateway) — через явный whitelist.
  3. Round-trip: MCP-обёртка server.<tool>(...) -> захват реально сформированных
     (tool_name, args) -> НАСТОЯЩИЙ tools.<mod>.validate(args). Мокается только
     транспорт в API (call_scanner_api), DNS-резолв и файловые корни uploads;
     сами SSRF/path-валидаторы не ослабляются.
  4. Сверка имён 76 @mcp.tool() с каталогом скилла
     network-surface-recon/references/scanner-tool-catalog.md. Внутри Docker-
     контейнера /opt/scanner каталог hermes/ может отсутствовать — тот единственный
     тест аккуратно пропускается (тот же паттерн, что gitleaks/searxng в
     test_security_gates.py); на хосте/WSL2 он обязателен к выполнению.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import socket
from pathlib import Path
import re
import sys

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from tools.registry import TOOL_MODULES, get_tool  # noqa: E402


EXPECTED_MCP_TOOL_COUNT = 79

# Служебные MCP-инструменты, намеренно не входящие в TOOL_MODULES:
# scanner_health/job_status диспетчеризуются в _request (API),
# gateway_* — во внутренний модуль vpn_ctl (ключ policy.yaml есть, MCP-имени нет).
SPECIAL_MCP_TOOLS = {
    "scanner_health": "_request",
    "job_status": "_request",
    "gateway_status": "vpn_ctl",
    "gateway_profiles": "vpn_ctl",
    "gateway_switch": "vpn_ctl",
    "gateway_rotate": "vpn_ctl",
    "gateway_check": "vpn_ctl",
}

PUBLIC_IP = "93.184.216.34"

CATALOG_RELPATH = Path("hermes/data/skills/infrastructure/network-surface-recon/references/scanner-tool-catalog.md")


# ==============================================================================
# Фикстуры окружения: мок транспорта, мок DNS, фиктивные ключи провайдеров
# ==============================================================================


@pytest.fixture(autouse=True)
def fake_dns(monkeypatch):
    """Детерминированный DNS: реальные запросы в контейнере/CI недоступны.

    Мокится ТОЛЬКО socket.getaddrinfo (сам resolve_all/check_target/validate_*
    работают как есть), поэтому SSRF-гейт «hostname -> публичный IP» проходит
    настоящую логику: приватные/loopback-цели по-прежнему отклоняются валидатором.
    """

    def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        try:
            addr = ipaddress.ip_address(str(host))
        except ValueError:
            addr = None
        if addr is not None:
            if addr.version == 4:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (str(addr), 0))]
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (str(addr), 0, 0, 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC_IP, 0))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


@pytest.fixture()
def fake_provider_keys(monkeypatch):
    """Фиктивные ключи OSINT-провайдеров: validate() требует наличия env-ключей,
    реальных секретов в тестах нет и быть не должно."""
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-abuseipdb-key")
    monkeypatch.setenv("OTX_API_KEY", "test-otx-key")
    monkeypatch.setenv("CENSYS_API_TOKEN", "test-censys-token")
    monkeypatch.setenv("URLSCAN_API_KEY", "test-urlscan-key")
    monkeypatch.setenv("SKIP_VPN_TOKEN_CHECK", "1")


@pytest.fixture()
def mcp_capture(monkeypatch, fake_provider_keys):
    """Замена точки отправки server.py в API: перехват реально сформированных
    (tool_name, args) без изменения остального пути (обёртка -> execute_tool ->
    call_scanner_api). Возвращает список кортежей ('tool', [args])."""
    from scanner_mcp import server as mcp_server

    captured: list[tuple[str, list]] = []

    def fake_call_api(tool, args=None, timeout=None):
        captured.append((tool, list(args or [])))
        return {"status": "success"}

    monkeypatch.setattr(mcp_server, "call_scanner_api", fake_call_api)
    return captured


def _validate_backend(tool_name: str, args: list):
    """Прогон захваченных args через НАСТОЯЩИЙ tools.<mod>.validate()."""
    return get_tool(tool_name).validate(list(args))


# ==============================================================================
# 1. Интроспекция реальных схем FastMCP
# ==============================================================================


def _server_tool_definitions():
    from scanner_mcp import server as mcp_server

    return mcp_server.mcp._tool_manager.list_tools()


def _schema_allows(schema: dict, value) -> bool:
    """Грубая проверка соответствия default объявленному (anyOf-)типу."""
    candidates: list = []
    for branch in schema.get("anyOf", []) or []:
        if isinstance(branch, dict):
            branch_type = branch.get("type")
            candidates.extend(branch_type if isinstance(branch_type, list) else [branch_type])
    if not candidates:
        type_field = schema.get("type")
        candidates = type_field if isinstance(type_field, list) else [type_field]
    if "null" in candidates and value is None:
        return True
    checks = {
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "array": lambda v: isinstance(v, list),
        "object": lambda v: isinstance(v, dict),
    }
    for candidate in candidates:
        if not isinstance(candidate, str):
            # Неизвестный тип (например, anyOf без type) — не ломаемся.
            return True
        checker = checks.get(candidate)
        if checker is None:
            return True
        if checker(value):
            return True
    return False


def test_batch17_mcp_tool_count_is_exactly_76():
    tools = _server_tool_definitions()
    names = [tool.name for tool in tools]
    assert len(names) == EXPECTED_MCP_TOOL_COUNT
    assert len(set(names)) == len(names), "duplicate @mcp.tool() names"


def test_batch17_every_tool_has_description_and_valid_json_schema():
    for tool in _server_tool_definitions():
        assert isinstance(tool.description, str) and tool.description.strip(), f"{tool.name}: empty description"
        # mcp.types.Tool хранит JSON-схему в поле `parameters` (mcp 1.30.0).
        schema = tool.parameters or {}
        assert schema.get("type") == "object", f"{tool.name}: parameters.type != object"
        props = schema.get("properties")
        assert isinstance(props, dict), f"{tool.name}: properties must be a dict"
        required = schema.get("required") or []
        missing = [key for key in required if key not in props]
        assert not missing, f"{tool.name}: required {missing} absent from properties"


def test_batch17_defaults_do_not_conflict_with_declared_types():
    for tool in _server_tool_definitions():
        schema = tool.parameters or {}
        props = schema.get("properties") or {}
        for key, prop in props.items():
            if not isinstance(prop, dict):
                continue
            has_default = "default" in prop
            branch_types: list = []
            for branch in prop.get("anyOf", []) or []:
                if isinstance(branch, dict):
                    branch_type = branch.get("type")
                    branch_types.extend(branch_type if isinstance(branch_type, list) else [branch_type])
            if not branch_types:
                type_field = prop.get("type")
                branch_types = type_field if isinstance(type_field, list) else [type_field]
            declared_null = "null" in branch_types
            if has_default and prop["default"] is None and not declared_null:
                raise AssertionError(f"{tool.name}.{key}: default=null but type={prop.get('type')!r} has no 'null'")
            if has_default and not _schema_allows(prop, prop["default"]):
                raise AssertionError(
                    f"{tool.name}.{key}: default {prop['default']!r} conflicts with type {prop.get('type')!r}"
                )


# ==============================================================================
# 2. registry.py <-> policy.yaml <-> server.py (1-к-1)
# ==============================================================================


def _mcp_tool_functions() -> dict[str, ast.FunctionDef]:
    """AST server.py: имя MCP-инструмента -> тело функции (имена декораторов
    вынесены в отдельные тесты; здесь нужен именно маппинг name -> body)."""
    tree = ast.parse((REPO_ROOT / "scanner_mcp" / "server.py").read_text(encoding="utf-8"))
    result: dict[str, ast.FunctionDef] = {}
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        for dec in node.decorator_list:
            func = dec.func if isinstance(dec, ast.Call) else dec
            if isinstance(func, ast.Attribute) and func.attr == "tool" and getattr(func.value, "id", "") == "mcp":
                result[node.name] = node
    return result


def _loaded_policy() -> dict:
    policy = yaml.safe_load((REPO_ROOT / "configs" / "policy.yaml").read_text(encoding="utf-8"))
    assert isinstance(policy, dict) and isinstance(policy.get("tools"), dict), "policy.yaml: нет секции tools"
    return policy["tools"]


def test_batch17_registry_and_policy_sets_match():
    policy_tools = _loaded_policy()
    assert set(policy_tools) == set(TOOL_MODULES), (
        f"policy.yaml <-> registry.py расхождение: "
        f"policy-only={sorted(set(policy_tools) - set(TOOL_MODULES))}, "
        f"registry-only={sorted(set(TOOL_MODULES) - set(policy_tools))}"
    )


def test_batch17_policy_entries_have_required_fields():
    for name, entry in _loaded_policy().items():
        assert isinstance(entry, dict), f"{name}: policy entry is not a mapping"
        assert entry.get("enabled") is True, f"{name}: enabled != true"
        assert isinstance(entry.get("timeout"), int) and entry["timeout"] > 0, f"{name}: bad timeout"
        assert isinstance(entry.get("max_timeout"), int) and entry["max_timeout"] >= entry["timeout"], (
            f"{name}: max_timeout < timeout"
        )
        assert "max_output" in entry, f"{name}: max_output missing"
        assert "vpn_required" in entry, f"{name}: vpn_required missing"
        assert entry.get("risk") in {"low", "medium", "high"}, f"{name}: bad risk"


# Единственный реестровый инструмент без прямой MCP-обёртки: vpn_ctl вызывается
# только серверными gateway_* инструментами (VPN-гейт не обходится прямым именем).
REGISTRY_ONLY_TOOLS = {"vpn_ctl"}


def test_batch17_every_registry_tool_has_mcp_wrapper():
    mcp_funcs = _mcp_tool_functions()
    missing = set(TOOL_MODULES) - set(mcp_funcs)
    assert missing == REGISTRY_ONLY_TOOLS, (
        f"неожиданные реестровые инструменты без MCP-обёртки: {sorted(missing - REGISTRY_ONLY_TOOLS)}"
    )
    special = set(SPECIAL_MCP_TOOLS)
    extra = sorted(set(mcp_funcs) - set(TOOL_MODULES) - special)
    assert not extra, f"MCP-инструменты вне TOOL_MODULES и вне whitelist: {extra}"
    assert set(mcp_funcs) == (set(TOOL_MODULES) - REGISTRY_ONLY_TOOLS) | special
    assert len(mcp_funcs) == EXPECTED_MCP_TOOL_COUNT


def test_batch17_special_tools_dispatch_to_expected_backends():
    mcp_funcs = _mcp_tool_functions()
    for name, backend in SPECIAL_MCP_TOOLS.items():
        body = ast.dump(mcp_funcs[name])
        if backend == "_request":
            assert '"_request"' in body or "'_request'" in body or "_request" in body, (
                f"{name}: не диспетчеризируется в _request"
            )
        else:
            assert f'"{backend}"' in body or f"'{backend}'" in body, (
                f"{name}: не диспетчеризируется в execute_tool('{backend}', ...)"
            )


def test_batch17_gateway_tools_map_to_vpn_ctl_policy_entry():
    # vpn_ctl — ключ policy.yaml без собственного MCP-имени; все gateway_* обязаны
    # бить в него, иначе VPN-гейт обходится через прямое имя инструмента.
    assert "vpn_ctl" in TOOL_MODULES
    gateway_tools = [name for name in SPECIAL_MCP_TOOLS if name.startswith("gateway_")]
    assert gateway_tools, "в whitelist не осталось gateway_* инструментов"
    assert all(SPECIAL_MCP_TOOLS[name] == "vpn_ctl" for name in gateway_tools)


# ==============================================================================
# 3. Round-trip: server.<mcp_tool>(...) -> tools.<mod>.validate(args)
# ==============================================================================


MINIMAL_MCP_CALLS: dict[str, dict] = {
    "abuse_ch": {"target": "example.com"},
    "abuseipdb_check": {"target": "example.com"},
    "api_limits": {},
    "asset_diff": {"target": "example.com"},
    "asset_manage": {"action": "list"},
    "asset_snapshot": {"target": "example.com", "source_tool": "dnsx", "payload": {"records": ["93.184.216.34"]}},
    "cve_enrich": {"cve_id": "CVE-2021-44228"},
    "bgpview": {"target": "example.com"},
    "browser_fetch": {"url": "https://example.com"},
    "bulk_dns": {"domains": ["example.com", "sub.example.com"]},
    "bulk_ip": {"ips": ["1.1.1.1", "93.184.216.34"]},
    "censys_search": {"query": "service.name:nginx"},
    "censys_view": {"target": "example.com"},
    "crtsh": {"domain": "example.com"},
    "curl": {"url": "https://example.com"},
    "dns": {"target": "example.com"},
    "dnsx": {"domain": "example.com"},
    "doh_dns": {"domain": "example.com"},
    "email_breach_check": {"email": "sec@example.com"},
    "email_harvest": {"url": "https://example.com"},
    "enrich_cve": {"cve_id": "CVE-2021-44228"},
    "enrich_domain": {"domain": "example.com"},
    "enrich_ip": {"ip": "93.184.216.34"},
    "exploit_search": {"query": "apache"},
    "favicon_hash": {"target": "example.com"},
    "ffuf": {"url": "https://example.com/FUZZ"},
    "ffuf_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "get_runbook": {},
    "gitleaks": {"target_path": "@GITLEAKS_DIR"},
    "gobuster": {"args": ["example.com"]},
    "gobuster_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "graph_diff": {"target": "example.com"},
    "graph_query": {"kind": "domain", "value": "example.com"},
    "graph_upsert": {"entities": [{"kind": "domain", "value": "example.com"}]},
    "hackertarget_reverse": {"target": "example.com"},
    "html_artifacts": {"url": "https://example.com"},
    "httpx": {"target": "example.com"},
    "jarm": {"host": "example.com"},
    "katana": {"url": "https://example.com"},
    "naabu": {"args": ["example.com"]},
    "naabu_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "network": {"action": "check", "host": "example.com", "port": 443},
    "nmap": {"profile": "quick", "target": "example.com"},
    "nmap_status": {"job_id": "11111111-1111-4111-8111-111111111111"},
    "nuclei_audit": {"args": ["https://example.com"]},
    "nuclei_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "otx": {"target": "example.com"},
    "pcap_triage": {"capture_path": "@PCAP_FILE"},
    "rapiddns": {"target": "example.com"},
    "rdap": {"target": "example.com"},
    "robtex_ip": {"target": "example.com"},
    "service_fingerprint": {"host": "example.com", "ports": "80,443"},
    "shodan_ctl": {"domain": "example.com"},
    "shodan_cve": {"cve_id": "CVE-2021-44228"},
    "shodan_ip": {"target": "example.com"},
    "speedtest": {},
    "subfinder": {"args": ["example.com"]},
    "subfinder_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "testssl": {"target": "example.com"},
    "testssl_status": {"args": ["11111111-1111-4111-8111-111111111111"]},
    "theharvester": {"domain": "example.com"},
    "urlscan": {"query_or_url": "page:example.com"},
    "usql": {"driver": "postgres", "host": "db.example.com", "port": 5432, "user": "scanner"},
    "virustotal": {"target": "example.com"},
    "wafw00f": {"url": "https://example.com"},
    "wayback_osint": {"domain": "example.com"},
    "web_search": {"query": "example"},
    "whois": {"target": "example.com"},
    "exiftool": {"file_path": "@EXIF_FILE"},
    "workflow_list": {},
    "workflow_run": {"workflow": "domain_triage", "target": "example.com"},
    "workflow_status": {"job_id": "11111111-1111-4111-8111-111111111111"},
}


def _prepare_file_tools(monkeypatch, tmp_path: Path) -> dict[str, str]:
    """Файлозоринтированные инструменты: корень uploads -> tmp_path, файл/каталог
    создаются реально; validate_path_within работает без подмены."""
    from tools import exiftool, gitleaks, gobuster, pcap_triage

    uploads = tmp_path / "uploads"
    uploads.mkdir(parents=True, exist_ok=True)

    exif_file = uploads / "photo.jpg"
    exif_file.write_bytes(b"\xff\xd8\xff\xe0" + b"0" * 32)
    monkeypatch.setattr(exiftool, "ALLOWED_BASE_DIRS", [str(uploads)])

    gitleaks_dir = uploads / "repo"
    gitleaks_dir.mkdir(exist_ok=True)
    (gitleaks_dir / "README.md").write_text("# repo\n", encoding="utf-8")
    monkeypatch.setattr(gitleaks, "ALLOWED_TARGET_DIRS", [str(uploads)])

    capture = uploads / "capture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"0" * 16)
    monkeypatch.setattr(pcap_triage, "ALLOWED_CAPTURE_DIR", str(uploads))

    # gobuster по умолчанию резолвит wordlist-алиас в /opt/tools/wordlists/seclists,
    # которого нет в WSL2/CI; мокается только резолв пути, валидация target — настоящая.
    monkeypatch.setattr(gobuster, "resolve_wordlist", lambda value: ("/fake/wordlist.txt", str(value)))

    return {
        "@EXIF_FILE": str(exif_file),
        "@GITLEAKS_DIR": str(gitleaks_dir),
        "@PCAP_FILE": str(capture),
    }


def _resolve_placeholders(kwargs: dict, placeholders: dict[str, str]) -> dict:
    def sub(value):
        if isinstance(value, str) and value in placeholders:
            return placeholders[value]
        return value

    return {key: sub(value) for key, value in kwargs.items()}


def _test_tool_roundtrip(mcp_name: str, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    placeholders = _prepare_file_tools(monkeypatch, tmp_path)
    kwargs = _resolve_placeholders(MINIMAL_MCP_CALLS[mcp_name], placeholders)

    wrapper = getattr(mcp_server, mcp_name)
    wrapper(**kwargs)

    assert mcp_capture, f"{mcp_name}: MCP-вызов не сформировал ни одного запроса к API"
    backend, args = mcp_capture[-1]
    assert backend in TOOL_MODULES, f"{mcp_name}: бэкенд '{backend}' вне TOOL_MODULES"
    assert backend == mcp_name, f"{mcp_name}: MCP-обёртка бьёт в чужой бэкенд '{backend}'"
    # Реальные args обязаны быть плоским списком строк (контракт /execute).
    assert all(isinstance(item, str) for item in args), f"{mcp_name}: не-строковый аргумент в {args!r}"
    # Настоящий валидатор бэкенда принимает реально сформированные аргументы.
    _validate_backend(backend, args)


def test_batch17_roundtrip_minimal_covers_full_registry():
    # Минимальный набор покрывает весь реестр кроме vpn_ctl (вызывается только
    # gateway_* обёртками) — иначе тест-сьют молча деградирует при добавлении
    # нового инструмента.
    assert set(MINIMAL_MCP_CALLS) == set(TOOL_MODULES) - REGISTRY_ONLY_TOOLS, (
        f"не покрыты round-trip: {sorted((set(TOOL_MODULES) - REGISTRY_ONLY_TOOLS) - set(MINIMAL_MCP_CALLS))}, "
        f"лишние: {sorted(set(MINIMAL_MCP_CALLS) - set(TOOL_MODULES))}"
    )


@pytest.mark.parametrize("mcp_name", sorted(MINIMAL_MCP_CALLS))
def test_batch17_roundtrip_minimal_passes_validate(mcp_name, mcp_capture, tmp_path, monkeypatch):
    _test_tool_roundtrip(mcp_name, mcp_capture, tmp_path, monkeypatch)


# --- Страж утечки дефолтов: мульти-экшн инструменты только с обязательными аргументами

ASSET_MANAGE_ACTIONS = {
    # action -> (минимальные kwargs, ожидаемые opts)
    "upsert": ({"action": "upsert", "target": "example.com"}, set()),
    "get": ({"action": "get", "target": "example.com"}, set()),
    "list": ({"action": "list"}, set()),
    "set_ownership": ({"action": "set_ownership", "target": "example.com", "ownership": "verified"}, {"ownership"}),
    "set_lifecycle": ({"action": "set_lifecycle", "target": "example.com", "lifecycle": "active"}, {"lifecycle"}),
    "ack": ({"action": "ack", "target": "example.com"}, set()),
    "maintain": ({"action": "maintain"}, set()),
    "export": ({"action": "export", "target": "example.com"}, set()),
    # Batch 19 / PR-8: read-only health-срез — без опций и без target.
    "health": ({"action": "health"}, set()),
}


@pytest.mark.parametrize("action", sorted(ASSET_MANAGE_ACTIONS))
def test_batch17_roundtrip_asset_manage_every_action(action, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    kwargs, expected_keys = ASSET_MANAGE_ACTIONS[action]
    mcp_server.asset_manage(**kwargs)
    backend, args = mcp_capture[-1]
    assert backend == "asset_manage"
    assert args[0] == action
    # Страж утечки дефолтов: без опциональных параметров в opts не должно быть
    # НИЧЕГО, кроме явно ожидаемых ключей действия (регрессия Batch 15: 'limit').
    opts = json.loads(args[2])
    assert set(opts) == expected_keys, f"asset_manage('{action}'): утечка ключей {sorted(set(opts) - expected_keys)}"
    _validate_backend("asset_manage", args)


def test_batch17_roundtrip_asset_manage_options_forwarded(mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    mcp_server.asset_manage(action="export", target="example.com", options={"format": "json", "events_limit": 5})
    backend, args = mcp_capture[-1]
    assert backend == "asset_manage"
    _validate_backend("asset_manage", args)
    _action, target, opts = get_tool("asset_manage").validate(list(args))
    assert target == "example.com"
    assert opts["format"] == "json"
    assert opts["events_limit"] == 5


GRAPH_MODES = {
    "entities_only": {"entities": [{"kind": "domain", "value": "example.com"}]},
    "relations_only": {
        "relations": [
            {
                "src_kind": "domain",
                "src_value": "example.com",
                "rel_type": "resolves_to",
                "dst_kind": "ip",
                "dst_value": "93.184.216.34",
                "source_tool": "dnsx",
            }
        ]
    },
    "entities_with_run": {
        "entities": [{"kind": "domain", "value": "example.com"}],
        "run_id": "run-1",
        "target": "example.com",
    },
}


@pytest.mark.parametrize("mode", sorted(GRAPH_MODES))
def test_batch17_roundtrip_graph_upsert_modes(mode, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    mcp_server.graph_upsert(**GRAPH_MODES[mode])
    backend, args = mcp_capture[-1]
    assert backend == "graph_upsert"
    _validate_backend("graph_upsert", args)


GRAPH_QUERY_MODES = {
    "minimal": {"kind": "domain", "value": "example.com"},
    "depth2_rel_since": {
        "kind": "ip",
        "value": "93.184.216.34",
        "depth": 2,
        "rel_types": ["resolves_to", "exposes_port"],
        "since": "2026-01-01T00:00:00Z",
        "limit": 100,
    },
}


@pytest.mark.parametrize("mode", sorted(GRAPH_QUERY_MODES))
def test_batch17_roundtrip_graph_query_modes(mode, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    mcp_server.graph_query(**GRAPH_QUERY_MODES[mode])
    backend, args = mcp_capture[-1]
    assert backend == "graph_query"
    _validate_backend("graph_query", args)


GRAPH_DIFF_MODES = {
    "by_target": {"target": "example.com"},
    # run-ids несовместимы с since, но target обязателен (контракт tools/graph_diff.validate)
    "by_run_pair": {"target": "example.com", "base_run_id": "run-a", "head_run_id": "run-b"},
    "by_since": {"since": "2026-01-01T00:00:00Z"},
}


@pytest.mark.parametrize("mode", sorted(GRAPH_DIFF_MODES))
def test_batch17_roundtrip_graph_diff_modes(mode, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    mcp_server.graph_diff(**GRAPH_DIFF_MODES[mode])
    backend, args = mcp_capture[-1]
    assert backend == "graph_diff"
    _validate_backend("graph_diff", args)


URLSCAN_MODES = {
    "auto_search": {"query_or_url": "page:example.com"},
    "search": {"query_or_url": "page:example.com", "action": "search"},
    "submit": {"query_or_url": "https://example.com", "action": "submit"},
}


@pytest.mark.parametrize("mode", sorted(URLSCAN_MODES))
def test_batch17_roundtrip_urlscan_modes(mode, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    mcp_server.urlscan(**URLSCAN_MODES[mode])
    backend, args = mcp_capture[-1]
    assert backend == "urlscan"
    _validate_backend("urlscan", args)


@pytest.mark.parametrize("action", ["ip", "check"])
def test_batch17_roundtrip_network_modes(action, mcp_capture, tmp_path, monkeypatch):
    from scanner_mcp import server as mcp_server

    if action == "check":
        mcp_server.network(action="check", host="example.com", port=443)
    else:
        mcp_server.network(action="ip")
    backend, args = mcp_capture[-1]
    assert backend == "network"
    _validate_backend("network", args)


# ==============================================================================
# 4. Сверка с каталогом скилла (scanner-tool-catalog.md)
# ==============================================================================


def _find_catalog() -> Path | None:
    """Хост/WSL2: hermes/ лежит рядом с scanner/ (REPO_ROOT.parent). Внутри
    контейнера /opt/scanner hermes/ не смонтирован — тогда test ниже честно
    пропускается (паттерн test_security_gates.py: gitleaks binary / searxng
    settings.yml)."""
    host_path = REPO_ROOT.parent / CATALOG_RELPATH
    if host_path.is_file():
        return host_path
    # Контейнерные раскладки: hermes может смонтироваться внутрь корня.
    container_path = Path("/opt") / CATALOG_RELPATH
    if container_path.is_file():
        return container_path
    return None


def test_batch17_catalog_matches_server_tools_1to1():
    catalog_path = _find_catalog()
    if catalog_path is None:
        pytest.skip("hermes/ skill catalog is not available in this environment (Docker /opt/scanner)")

    text = catalog_path.read_text(encoding="utf-8")
    catalog_tools = set(re.findall(r"^\|\s*`([a-z0-9_]+)`\s*\|", text, flags=re.MULTILINE))
    server_tools = set(_mcp_tool_functions())

    missing_in_catalog = sorted(server_tools - catalog_tools)
    stale_in_catalog = sorted(catalog_tools - server_tools)
    assert not missing_in_catalog, f"инструменты server.py, забытые в каталоге скилла: {missing_in_catalog}"
    assert not stale_in_catalog, f"битые записи каталога (инструмент удалён из server.py): {stale_in_catalog}"
    assert len(catalog_tools) == EXPECTED_MCP_TOOL_COUNT
