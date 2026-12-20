#!/usr/bin/env python3
"""Batch 19 (PR-8): единый JSON-конверт ошибок MCP, чистый локальный pytest,
health-срез хранилища/квот (asset_manage action="health" + блок maintain).

Инварианты: 79 @mcp.tool(); SSRF/VPN-гейты не ослабляются; тесты не создают
assets.db/jobs/logs в рабочей копии (всё через tmp_path/monkeypatch).
"""

from __future__ import annotations

import email.message
import io
import json
import sqlite3
import threading
import time
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from scanner_mcp import server as mcp_server
from tools import asset_manage as asset_manage_tool
from wrappers import health as health_mod
from wrappers import storage as storage_mod
from wrappers.validation import ValidationError


REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def _isolate_mcp_audit(tmp_path, monkeypatch):
    """MCP-обёртки пишут audit-лог в scanner/logs/ — уводим в tmp_path.

    AUDIT_LOG — константа модуля, читаемая в рантайме → достаточно патча
    атрибута; иначе каждый тест с вызовом MCP-обёртки плодил logs/mcp_audit.jsonl
    в рабочей копии (утечка Batch 19, п.2).
    """
    from scanner_mcp import audit as mcp_audit_mod

    monkeypatch.setattr(mcp_audit_mod, "AUDIT_LOG", tmp_path / "mcp_audit.jsonl")


def _http_error(code: int, body: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        "http://127.0.0.1:8080/execute",
        code,
        "Bad Request",
        email.message.Message(),
        io.BytesIO(body.encode("utf-8")),
    )


# ==============================================================================
# A. Единый JSON-конверт ошибок MCP при ValidationError (HTTP 400)
# ==============================================================================


@pytest.fixture
def real_api_server(monkeypatch, tmp_path):
    """Batch 19.1: НАСТОЯЩИЙ обработчик /execute под транспортом _request.

    Вместо выдуманного мока тела HTTP 400 поднимаем in-process ThreadingHTTPServer
    с реальным ScannerAPIHandler и направляем MCP-клиент (API_URL) на него. Все
    кейсы валидации падают в tools/*.validate до внешних вызовов, поэтому
    тесты офлайн; audit-логи серверной и MCP-обёртки уводим в tmp_path.
    """
    from api.server import ScannerAPIHandler
    from wrappers import common as common_mod

    monkeypatch.setattr(common_mod, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(common_mod, "LOG_FILE", tmp_path / "logs" / "audit.jsonl")

    server = ThreadingHTTPServer(("127.0.0.1", 0), ScannerAPIHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(mcp_server, "API_URL", f"http://127.0.0.1:{server.server_port}")
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _assert_validation_envelope(payload: dict, expected_error_fragment: str) -> None:
    """Единый контракт конверта валидации (локальные + API-ветки asset_manage)."""
    assert payload["status"] == "error"
    assert payload["code"] == "validation_error"
    assert payload["http_status"] == 400
    assert expected_error_fragment in payload["error"]


def test_batch19_e2e_asset_manage_list_bogus_opt(real_api_server):
    """Сквозной: реальный /execute -> реальный executor -> конверт валидации.

    На живом прогоне PR-8 этот кейс возвращал plain-text MCP isError, потому что
    реальный /execute отдаёт HTTP 200 + {"status": "error", "code": "tool_error"}
    (executor.execute перехватывает ValidationError до 400-ветки handler'а), а не
    HTTP 400, как предполагал unit-мок. Теперь executor помечает класс ошибки
    (code="validation_error"), а call_scanner_api мапит его в единый конверт.
    """
    raw = mcp_server.asset_manage(action="list", options='{"bogus_opt": 1}')
    assert isinstance(raw, str)
    payload = json.loads(raw)  # не isError plain-text — валидный JSON, исключение не всплыло
    _assert_validation_envelope(payload, "Unsupported option(s) for 'list'")
    assert "Allowed:" in payload["error"]


def test_batch19_e2e_asset_manage_nonsense_action(real_api_server):
    """Сквозной: неизвестное действие — тот же конверт, текст ValidationError сохранён."""
    raw = mcp_server.asset_manage(action="nonsense")
    payload = json.loads(raw)
    _assert_validation_envelope(payload, "Unsupported action 'nonsense'")
    assert "Allowed:" in payload["error"]


def test_batch19_e2e_asset_manage_invalid_options_json(real_api_server):
    """Сквозной: битый options JSON (локальная ветка) — конверт идентичен API-ветке."""
    raw = mcp_server.asset_manage(action="list", options="not-json")
    payload = json.loads(raw)
    _assert_validation_envelope(payload, "Invalid 'options' JSON")


def test_batch19_e2e_request_level_400_real_body(real_api_server):
    """Сквозной 400-ветка на РЕАЛЬНОМ теле: кривой запрос (нет поля 'tool')
    -> api/server.py _parse_execution_request -> HTTP 400 {"status": "error", ...}.
    Это единственный источник настоящих HTTP 400 для /execute; раньше его
    покрывал только выдуманный мок."""
    result = mcp_server.call_scanner_api("", ["x"])
    _assert_validation_envelope(result, "Field 'tool' must be a non-empty string")


def test_batch19_e2e_validation_code_on_wire(real_api_server):
    """Контракт wire: реальный /execute помечает ошибки валидации code="validation_error".

    Фиксирует причину live-расхождения PR-8 напрямую на уровне executor'а:
    раньше там был неотличимый code="tool_error".
    """
    from wrappers.executor import execute

    result = execute("asset_manage", ["list", "", json.dumps({"bogus_opt": 1})], timeout=5)
    assert result["status"] == "error"
    assert result["code"] == "validation_error"


def test_batch19_request_raises_structured_validation_error(monkeypatch):
    """_request отличает 400-конверт валидации от прочих HTTP-ошибок."""
    body = json.dumps({"status": "error", "error": "Unsupported option(s) for 'list': ['bogus_opt']."})
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(400, body))

    with pytest.raises(mcp_server.ScannerAPIValidationError) as ei:
        mcp_server._request("POST", "", {"tool": "asset_manage", "args": [], "timeout": 5})
    assert ei.value.http_status == 400
    assert ei.value.payload["error"].startswith("Unsupported option(s)")
    # Полезный текст ValidationError не потерян в сообщении исключения.
    assert "Unsupported option(s) for 'list'" in str(ei.value)


def test_batch19_request_extracts_error_text_without_status_key(monkeypatch):
    """Batch 19.1: текст ошибки из error/detail/message НЕЗАВИСИМО от схемы тела.

    Реальный /execute всегда шлёт {"status": "error", ...}, но 400/413 могут
    прийти от прокси/фреймворка в другой схеме — конверт строим по любому из ключей.
    """
    for body in (
        json.dumps({"detail": "validator said no"}),
        json.dumps({"message": "validator said no"}),
        json.dumps({"code": "bad", "error": "validator said no"}),  # без "status"
    ):

        def _raise(*args, _body=body, **kwargs):
            raise _http_error(400, _body)

        monkeypatch.setattr(mcp_server.urllib.request, "urlopen", _raise)
        with pytest.raises(mcp_server.ScannerAPIValidationError, match="validator said no"):
            mcp_server._request("POST", "/execute", {"tool": "asset_manage", "args": [], "timeout": 5})


def _raise_http(code: int, body: str):
    raise _http_error(code, body)


def test_batch19_call_scanner_api_returns_json_envelope(monkeypatch):
    """call_scanner_api: HTTP 400 -> dict-конверт {"status": "error", "code": ...}."""
    body = json.dumps({"status": "error", "error": "Unsupported action 'bogus'. Allowed: [...]"})
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(400, body))

    result = mcp_server.call_scanner_api("asset_manage", ["bogus"])
    assert result["status"] == "error"
    assert result["code"] == "validation_error"
    assert result["http_status"] == 400
    assert "Unsupported action" in result["error"]


def test_batch19_asset_manage_list_bogus_opt_returns_json_envelope(monkeypatch):
    """Фикс п.4 проверки: asset_manage(action='list', options='{"bogus_opt": 1}')
    с HTTP 400 от API возвращает JSON-конверт, а не plain-text MCP isError."""
    body = json.dumps(
        {
            "status": "error",
            "error": "Unsupported option(s) for 'list': ['bogus_opt']. Allowed: ['lifecycle', 'limit', 'ownership']",
        }
    )
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(400, body))

    raw = mcp_server.asset_manage(action="list", options='{"bogus_opt": 1}')
    assert isinstance(raw, str)
    payload = json.loads(raw)  # не isError plain-text — валидный JSON
    assert payload["status"] == "error"
    assert payload["code"] == "validation_error"
    # Полезный текст ошибки сохранён целиком.
    assert "Unsupported option(s) for 'list'" in payload["error"]
    assert "Allowed:" in payload["error"]


def test_batch19_non_validation_http_error_still_raises(monkeypatch):
    """5xx и 400 без JSON-конверта — по-прежнему RuntimeError (старое поведение)."""
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(503, "upstream down"))
    with pytest.raises(RuntimeError, match="HTTP 503"):
        mcp_server.call_scanner_api("dns", ["example.com"])

    body = "<html>Bad Request</html>"
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(400, body))
    with pytest.raises(RuntimeError, match="HTTP 400"):
        mcp_server.call_scanner_api("dns", ["example.com"])


def test_batch19_payload_too_large_envelope_code(monkeypatch):
    body = json.dumps({"status": "error", "error": "payload too large"})
    monkeypatch.setattr(mcp_server.urllib.request, "urlopen", lambda *a, **k: _raise_http(413, body))
    result = mcp_server.call_scanner_api("curl", ["https://example.com"])
    assert result["status"] == "error"
    assert result["code"] == "payload_too_large"
    assert result["http_status"] == 413


# ==============================================================================
# C. collect_storage_health() и asset_manage(action="health") на tmp_path
# ==============================================================================


def _make_assets_db(db_path: Path) -> None:
    storage_mod.init_db(db_path)
    # maintenance_meta создаётся лениво (storage._ensure_maintenance_meta),
    # а не в init_db — поднимаем таблицу явно, как это делает maintain_database.
    storage_mod._ensure_maintenance_meta(db_path)
    conn = sqlite3.connect(str(db_path))
    now_iso = "2026-12-08T00:00:00+00:00"
    conn.execute(
        "INSERT INTO assets (target, asset_type, ownership, lifecycle, first_seen, last_seen)"
        " VALUES ('example.com', 'domain', 'verified', 'active', ?, ?)",
        (now_iso, now_iso),
    )
    conn.execute(
        "INSERT INTO events (asset_id, event_type, severity, summary, created_at, acknowledged)"
        " VALUES (1, 'new_asset', 'info', 'added', ?, 0)",
        (now_iso,),
    )
    conn.execute(
        "INSERT INTO api_cache (cache_key, service, target, response_json, created_at, expires_at)"
        " VALUES ('k1', 'virustotal', 'example.com', '{}', 1.0, ?)",
        (time.time() + 3600,),
    )
    conn.execute(
        "INSERT INTO api_cache (cache_key, service, target, response_json, created_at, expires_at)"
        " VALUES ('k2', 'censys', 'example.com', '{}', 1.0, ?)",
        (time.time() - 10,),
    )
    conn.commit()
    conn.close()
    storage_mod._set_last_maintenance_ts(db_path, time.time() - 120)


def _isolated_env(tmp_path: Path, monkeypatch, *, with_quotas: bool, with_screenshots: bool) -> None:
    """Полная изоляция всех корней health-среза на tmp_path."""
    monkeypatch.setattr(storage_mod, "DB_PATH", tmp_path / "assets.db")
    monkeypatch.setattr(health_mod.common, "BASE_DIR", tmp_path)
    monkeypatch.setenv("SCANNER_FACT_GRAPH_DB", str(tmp_path / "fact_graph.db"))
    quota_file = tmp_path / "quotas.json"
    if with_quotas:
        quota_file.write_text(
            json.dumps(
                {
                    "virustotal": {
                        "spent": 10,
                        "limit": 500,
                        "period": "day",
                        # Без last_reset_epoch внутри текущего периода _evaluate_period_state
                        # обнулит spent (смена суток) — фиксируем «сброс» текущим временем.
                        "last_reset_epoch": time.time(),
                    }
                }
            ),
            encoding="utf-8",
        )
    from wrappers import quotas as quotas_mod

    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(quota_file))
    shots = tmp_path / "uploads" / "screenshots"
    monkeypatch.setenv("SCREENSHOT_DIR", str(shots))
    # tools.browser читает SCREENSHOT_DIR в момент импорта — если модуль уже
    # загружен другим тестом, патчим константу прямо в нём.
    import sys

    browser = sys.modules.get("tools.browser")
    if browser is not None:
        monkeypatch.setattr(browser, "SCREENSHOT_DIR", shots, raising=False)
    if with_screenshots:
        shots.mkdir(parents=True)
        (shots / "sample.png").write_bytes(b"\x89PNG" + b"0" * 16)


def test_batch19_collect_storage_health_full(tmp_path, monkeypatch):
    _isolated_env(tmp_path, monkeypatch, with_quotas=True, with_screenshots=True)
    _make_assets_db(tmp_path / "assets.db")

    from storage import fact_graph

    # fact_graph.db создаём через сырой sqlite: секция health обязана корректно
    # читать БД, даже если до инициализации fact_graph дело не дошло.
    fg_path = tmp_path / "fact_graph.db"
    with sqlite3.connect(str(fg_path)) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS entities (id INTEGER PRIMARY KEY)")
        conn.execute("INSERT INTO entities DEFAULT VALUES")
    fact_graph._ensure_graph_maintenance_meta(fg_path)
    fact_graph._set_graph_maintenance_ts(fg_path, time.time() - 60)

    health = health_mod.collect_storage_health()
    assert health["status"] == "success"
    assert health["warnings"] == []

    assets = health["assets_db"]
    assert assets["exists"] is True
    assert assets["size_bytes"] and assets["size_bytes"] > 0
    assert assets["assets"] == 1
    assert assets["snapshots"] == 0
    assert assets["unacknowledged_events"] == 1
    assert assets["api_cache_active"] == 1
    assert assets["api_cache_expired"] == 1
    assert assets["last_maintenance"] is not None

    graph = health["fact_graph_db"]
    assert graph["exists"] is True
    assert graph["entities"] == 1
    assert graph["last_maintenance"] is not None

    quotas = health["quotas"]
    assert quotas["available"] is True
    vt = quotas["services"]["virustotal"]
    assert vt["spent"] == 10
    assert vt["remaining"] == 500 - 10
    assert vt["limit"] == 500

    jobs = health["jobs"]
    assert jobs["dir"] == str(tmp_path / "jobs")
    assert jobs["exists"] is False  # каталога нет — best-effort, без падений

    shots = health["screenshots"]
    assert shots["exists"] is True
    assert shots["files"] == 1
    assert shots["total_bytes"] > 0


def test_batch19_collect_storage_health_missing_quotas_and_empty_screenshots(tmp_path, monkeypatch):
    """quotas.json отсутствует, каталог скриншотов пуст/отсутствует — без падений."""
    _isolated_env(tmp_path, monkeypatch, with_quotas=False, with_screenshots=False)
    _make_assets_db(tmp_path / "assets.db")

    health = health_mod.collect_storage_health()
    assert health["status"] == "success"
    assert health["quotas"]["available"] is False
    assert health["quotas"]["services"] == {}
    assert health["screenshots"]["exists"] is False
    assert health["screenshots"]["files"] == 0
    assert health["fact_graph_db"]["exists"] is False
    assert health["assets_db"]["assets"] == 1


def test_batch19_collect_storage_health_jobs_accounting(tmp_path, monkeypatch):
    """Активные/терминальные/зависшие job-файлы считаются корректно."""
    _isolated_env(tmp_path, monkeypatch, with_quotas=False, with_screenshots=False)
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir()
    now = time.time()

    def write_job(name: str, status: str, mtime: float) -> None:
        (jobs_dir / f"{name}.json").write_text(
            json.dumps({"job_id": name, "tool": "nmap", "status": status}), encoding="utf-8"
        )
        import os

        os.utime(jobs_dir / f"{name}.json", (mtime, mtime))

    write_job("11111111-1111-4111-8111-111111111111", "running", now)
    write_job("22222222-2222-4111-8111-111111111111", "queued", now - 5 * 3600)  # зависший
    write_job("33333333-3333-4111-8111-111111111111", "finished", now)
    (jobs_dir / "broken.json").write_text("{not json", encoding="utf-8")

    health = health_mod.collect_storage_health()
    jobs = health["jobs"]
    assert jobs["total"] == 4
    assert jobs["active"] == 2
    assert jobs["stale"] == 1
    assert jobs["terminal"] == 1
    assert jobs["unreadable"] == 1


def test_batch19_asset_manage_health_action_readonly(tmp_path, monkeypatch):
    """asset_manage(action='health'): валидируется, не создаёт БД, отдаёт срез."""
    _isolated_env(tmp_path, monkeypatch, with_quotas=True, with_screenshots=False)
    _make_assets_db(tmp_path / "assets.db")
    fg_path = tmp_path / "fact_graph.db"

    # Валидатор: 'health' без опций проходит, с опциями — ValidationError.
    action, target, opts = asset_manage_tool.validate(["health", "", {}])
    assert action == "health" and target == "" and opts == {}
    with pytest.raises(ValidationError, match="Unsupported option"):
        asset_manage_tool.validate(["health", "", {"junk": 1}])

    before_files = set(tmp_path.rglob("*"))
    result = asset_manage_tool.execute(["health", "", {}])
    after_files = set(tmp_path.rglob("*"))

    assert result["status"] == "success"
    assert result["action"] == "health"
    assert result["assets_db"]["assets"] == 1
    assert result["quotas"]["services"]["virustotal"]["remaining"] == 490
    # read-only: ни одного нового файла (БД не создавалась, логов нет).
    assert after_files == before_files
    assert not fg_path.exists()


def test_batch19_maintain_includes_health_block(tmp_path, monkeypatch):
    """asset_manage(action='maintain') возвращает компактный блок 'health'."""
    _isolated_env(tmp_path, monkeypatch, with_quotas=False, with_screenshots=False)
    _make_assets_db(tmp_path / "assets.db")

    result = asset_manage_tool.execute(["maintain", "", {"include_graph": False}])
    assert result["status"] == "success"
    assert result["action"] == "maintain"
    health = result["health"]
    assert health["status"] == "success"
    assert health["assets_db"]["exists"] is True
    assert "assets" in health["assets_db"]


def test_batch19_tool_count_stays_79():
    """Инвариант Batch 19: число @mcp.tool() не изменилось."""
    import re

    server_src = (REPO_ROOT / "scanner_mcp" / "server.py").read_text(encoding="utf-8")
    count = len(re.findall(r"@mcp\.tool\b", server_src))
    assert count == 79, f"@mcp.tool count changed: {count} != 79"
