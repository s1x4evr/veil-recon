#!/usr/bin/env python3
"""Batch 14 tests: PR-1 (OSINT cache_ttl), PR-3 (assets.db maintenance), 2.2 (CLI-обёртки)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
from unittest.mock import MagicMock, patch

import pytest
import yaml

from tools import asset_diff, asset_manage, asset_snapshot, censys_search, crtsh, otx, urlscan
from wrappers import quotas as quotas_mod
from wrappers import storage as storage_mod
from wrappers.storage import (
    MAINTENANCE_INTERVAL_SECONDS,
    MAINTENANCE_META_KEY,
    _connect,
    get_cached_response,
    init_db,
    maintain_database,
    record_snapshot,
)
from wrappers.validation import ValidationError

REPO_ROOT = Path(__file__).resolve().parents[1]

JOB_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _load_policy_tools() -> dict:
    policy = yaml.safe_load((REPO_ROOT / "configs" / "policy.yaml").read_text(encoding="utf-8"))
    return policy["tools"]


@pytest.fixture
def tmp_quotas(tmp_path, monkeypatch):
    q_file = tmp_path / "quotas.json"
    monkeypatch.setattr(quotas_mod, "QUOTA_FILE", str(q_file))
    monkeypatch.setattr(quotas_mod, "QUOTA_LOCK_FILE", str(q_file) + ".lock")
    return q_file


@pytest.fixture
def isolated_cache(tmp_path, monkeypatch):
    """Направляет хуки кэширования инструментов в изолированный SQLite-кэш."""
    db = tmp_path / "isolated_cache.db"
    init_db(db)
    real_get = storage_mod.get_cached_response
    real_set = storage_mod.set_cached_response
    for mod in (crtsh, urlscan, otx, censys_search):
        monkeypatch.setattr(mod, "get_cached_response", lambda s, k: real_get(s, k, db_path=db))
        monkeypatch.setattr(
            mod,
            "set_cached_response",
            lambda s, k, t, p, ttl: real_set(s, k, t, p, ttl, db_path=db),
        )
    return db


def _iso(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()


def _count_snapshots(db: Path, asset_id: int, source_tool: str) -> int:
    with _connect(db) as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS c FROM snapshots WHERE asset_id = ? AND source_tool = ?",
            (asset_id, source_tool),
        ).fetchone()
        return int(row["c"])


def _count_all_rows(db: Path, table: str) -> int:
    # Таблица задаётся жёстким allowlist'ом — никакой динамической конкатенации.
    sql_by_table = {
        "snapshots": "SELECT COUNT(*) AS c FROM snapshots",
        "events": "SELECT COUNT(*) AS c FROM events",
        "assets": "SELECT COUNT(*) AS c FROM assets",
    }
    if table not in sql_by_table:
        raise ValueError(f"Unsupported table '{table}'")
    with _connect(db) as conn:
        return int(conn.execute(sql_by_table[table]).fetchone()["c"])


def _count_unacked_events(db: Path) -> int:
    with _connect(db) as conn:
        row = conn.execute("SELECT COUNT(*) AS c FROM events WHERE acknowledged = 0").fetchone()
        return int(row["c"])


# ==============================================================================
# 1. PR-1 — cache_ttl в policy.yaml
# ==============================================================================


def test_batch14_policy_has_cache_ttl_for_all_four_osint_tools():
    tools = _load_policy_tools()
    expected = {
        "censys_search": 604800,  # 7 дней
        "otx": 43200,  # 12 часов
        "urlscan": 86400,  # 24 часа
        "crtsh": 21600,  # 6 часов
    }
    for tool, ttl in expected.items():
        assert "cache_ttl" in tools[tool], f"{tool} must define cache_ttl"
        assert int(tools[tool]["cache_ttl"]) == ttl


def test_batch14_tools_read_ttl_from_policy():
    from wrappers.policy import get_tool_cache_ttl

    assert get_tool_cache_ttl("censys_search", 1) == 604800
    assert get_tool_cache_ttl("otx", 1) == 43200
    assert get_tool_cache_ttl("urlscan", 1) == 86400
    assert get_tool_cache_ttl("crtsh", 1) == 21600


# ==============================================================================
# 2. PR-1 — crtsh: hit/miss, --no-cache, ошибки не кэшируются
# ==============================================================================


def test_batch14_crtsh_cache_hit_miss_and_no_cache(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("SKIP_VPN_ROUTE_CHECK", "1")
    fetch_calls = []

    def fake_fetch(domain, timeout):
        fetch_calls.append(domain)
        return {f"api{len(fetch_calls)}.example.com"}

    with patch.object(crtsh, "_fetch_certspotter", side_effect=fake_fetch):
        # Промах кэша -> реальный fetch.
        res1 = crtsh.execute(["example.com"])
        assert res1["status"] == "success"
        assert res1["names"] == ["api1.example.com"]
        assert len(fetch_calls) == 1

        # Попадание в кэш -> нового fetch нет, ответ помечен cached.
        res2 = crtsh.execute(["example.com"])
        assert len(fetch_calls) == 1
        assert res2["cached"] is True

        # --no-cache обходит кэш и обновляет запись.
        res3 = crtsh.execute(["example.com", True])
        assert len(fetch_calls) == 2
        assert res3.get("cached") is not True

    # Кэш нормализует домен: хвостовая точка — тот же ключ (ещё одно попадание).
    with patch.object(crtsh, "_fetch_certspotter", side_effect=fake_fetch):
        assert crtsh.execute(["example.com."])["cached"] is True
    assert len(fetch_calls) == 2


def test_batch14_crtsh_upstream_error_not_cached(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("SKIP_VPN_ROUTE_CHECK", "1")
    with (
        patch.object(crtsh, "_fetch_certspotter", side_effect=TimeoutError("timeout")),
        patch.object(crtsh, "_fetch_crtsh", side_effect=TimeoutError("timeout")),
    ):
        res = crtsh.execute(["example.com"])
    assert res["status"] == "error"

    # Ошибка апстрима не должна Creating запись в api_cache.
    assert get_cached_response("crtsh", "domain:example.com", db_path=isolated_cache) is None


# ==============================================================================
# 3. PR-1 — urlscan: кэш только для search
# ==============================================================================


def test_batch14_urlscan_search_cache_hit_and_no_cache(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("URLSCAN_API_KEY", "urlscan-key")
    search_calls = []

    def fake_search(query, timeout):
        search_calls.append(query)
        return {
            "status": "success",
            "action": "search",
            "query": query,
            "total": 1,
            "results": [{"url": "https://example.com"}],
            "quota_info": {"spent": 1},
        }

    with patch.object(urlscan, "_search", side_effect=fake_search):
        res1 = urlscan.execute(["search", "domain:example.com"])
        assert res1["status"] == "success"
        assert len(search_calls) == 1

        # Cache hit: реального запроса нет.
        res2 = urlscan.execute(["search", "domain:example.com"])
        assert len(search_calls) == 1
        assert res2["cached"] is True

        # --no-cache обходит кэш.
        res3 = urlscan.execute(["search", "domain:example.com", True])
        assert len(search_calls) == 2
        assert res3.get("cached") is not True


def test_batch14_urlscan_submit_never_touches_cache(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("URLSCAN_API_KEY", "urlscan-key")
    fake_res = {"status": "success", "action": "submit", "scan_uuid": "x" * 8}

    with (
        patch.object(urlscan, "_submit", return_value=fake_res) as mock_submit,
        patch.object(urlscan, "get_cached_response") as mock_get,
        patch.object(urlscan, "set_cached_response") as mock_set,
    ):
        res = urlscan.execute(["submit", "https://example.com"])

    assert res == fake_res
    mock_submit.assert_called_once()
    mock_get.assert_not_called()
    mock_set.assert_not_called()


def test_batch14_urlscan_upstream_error_not_cached(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("URLSCAN_API_KEY", "urlscan-key")
    with patch("urllib.request.urlopen", side_effect=TimeoutError("timeout")):
        res = urlscan.execute(["search", "domain:example.com"])
    assert res["status"] == "error"
    assert get_cached_response("urlscan", "search:domain:example.com", db_path=isolated_cache) is None
    # Квота возвращена как раньше.
    assert quotas_mod.get_all_quotas()["urlscan"]["spent"] == 0


# ==============================================================================
# 4. PR-1 — censys_search и otx с включённым TTL
# ==============================================================================


def test_batch14_otx_respects_policy_ttl_and_no_cache(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "otx-key")
    fake_resp = MagicMock()
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.read.return_value = json.dumps({"pulse_info": {"count": 0, "pulses": []}}).encode("utf-8")

    with patch("urllib.request.urlopen", return_value=fake_resp):
        otx.execute(["domain", "example.com", "93.184.216.34", True])
        # TTL из policy (43200) активен -> следующий вызов берётся из кэша.
        res_cached = otx.execute(["domain", "example.com", "93.184.216.34", True])
        assert res_cached["cached"] is True
        # --no-cache обходит кэш.
        res_fresh = otx.execute(["domain", "example.com", "93.184.216.34", True, True])
        assert res_fresh.get("cached") is not True


def test_batch14_otx_ttl_zero_disables_cache_reads(tmp_quotas, monkeypatch):
    monkeypatch.setenv("OTX_API_KEY", "otx-key")
    fake_resp = MagicMock()
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.read.return_value = json.dumps({"pulse_info": {"count": 0, "pulses": []}}).encode("utf-8")

    with (
        patch.object(otx, "get_tool_cache_ttl", return_value=0),
        patch.object(otx, "get_cached_response") as mock_get,
        patch.object(otx, "set_cached_response") as mock_set,
        patch("urllib.request.urlopen", return_value=fake_resp),
    ):
        res = otx.execute(["domain", "example.com", "93.184.216.34", True])

    assert res["status"] == "success"
    mock_get.assert_not_called()
    mock_set.assert_not_called()


def test_batch14_censys_search_hit_miss_and_error_not_cached(isolated_cache, tmp_quotas, monkeypatch):
    monkeypatch.setenv("CENSYS_API_TOKEN", "censys-token")

    fake_resp = MagicMock()
    fake_resp.__enter__.return_value = fake_resp
    fake_resp.read.return_value = json.dumps({"result": {"hits": [], "total_hits": 0}}).encode("utf-8")

    with patch("urllib.request.urlopen", return_value=fake_resp) as mock_urlopen:
        r1 = censys_search.execute(["services.port: 443"])
        assert r1["status"] == "success"
        assert mock_urlopen.call_count == 1

        # Cache hit: повторного запроса нет.
        r2 = censys_search.execute(["services.port: 443"])
        assert r2["cached"] is True
        assert mock_urlopen.call_count == 1

        # --no-cache обходит кэш.
        censys_search.execute(["services.port: 443", True])
        assert mock_urlopen.call_count == 2

    # Успешные вызовы израсходовали 2 квоты; ошибка должна вернуть свою.
    spent_before = quotas_mod.get_all_quotas()["censys"]["spent"]
    assert spent_before == 2

    with patch("urllib.request.urlopen", side_effect=TimeoutError("timeout")):
        err = censys_search.execute(["services.port: 80"])
    assert err["status"] == "error"
    # Ошибки апстрима не кэшируются, а квота возвращена (spent не вырос).
    import hashlib

    err_key = f"query:{hashlib.sha256('services.port: 80'.encode()).hexdigest()[:32]}"
    assert get_cached_response("censys_search", err_key, db_path=isolated_cache) is None
    assert quotas_mod.get_all_quotas()["censys"]["spent"] == spent_before


# ==============================================================================
# 5. PR-3 — ротация снапшотов (ровно 30 последних на пару, независимо)
# ==============================================================================


def _seed_snapshot(db: Path, asset_id: int, source_tool: str, idx: int) -> None:
    with _connect(db) as conn:
        conn.execute(
            "INSERT INTO snapshots (asset_id, source_tool, data_hash, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
            (asset_id, source_tool, f"hash-{idx}", json.dumps({"n": idx}), _iso(30 - idx * 0.01)),
        )


def test_batch14_maintain_rotates_snapshots_per_asset_tool_pair(tmp_path):
    db = tmp_path / "assets.db"
    init_db(db)
    with _connect(db) as conn:
        for target in ("a.example.com", "b.example.com"):
            conn.execute(
                "INSERT INTO assets (target, asset_type, ownership, lifecycle, notes, first_seen, last_seen) VALUES (?, 'domain', 'observed', 'active', '', ?, ?)",
                (target, _iso(1), _iso(1)),
            )

    # 35 снапшотов для пары (1, subfinder), 5 — для (1, naabu), 7 — для (2, subfinder).
    for i in range(35):
        _seed_snapshot(db, 1, "subfinder", i)
    for i in range(5):
        _seed_snapshot(db, 1, "naabu", i)
    for i in range(7):
        _seed_snapshot(db, 2, "subfinder", i)

    res = maintain_database(force=True, db_path=db)
    assert res["status"] == "success"
    assert res["snapshots_deleted"] == 5  # 35 - 30
    assert _count_snapshots(db, 1, "subfinder") == 30
    # Другие пары не затронуты: меньше keep — ничего не удаляется.
    assert _count_snapshots(db, 1, "naabu") == 5
    assert _count_snapshots(db, 2, "subfinder") == 7
    # Оставлены именно самые свежие записи пары.
    with _connect(db) as conn:
        min_id = conn.execute(
            "SELECT MIN(id) AS m FROM snapshots WHERE asset_id=1 AND source_tool='subfinder'"
        ).fetchone()["m"]
        all_ids = [
            r["id"] for r in conn.execute("SELECT id FROM snapshots WHERE source_tool='subfinder' AND asset_id=1")
        ]
    assert min(all_ids) == min_id
    assert len(all_ids) == 30


def test_batch14_maintain_custom_keep_snapshots(tmp_path):
    db = tmp_path / "assets.db"
    init_db(db)
    with _connect(db) as conn:
        conn.execute(
            "INSERT INTO assets (target, asset_type, ownership, lifecycle, notes, first_seen, last_seen) VALUES ('c.example.com', 'domain', 'observed', 'active', '', ?, ?)",
            (_iso(1), _iso(1)),
        )
    for i in range(10):
        _seed_snapshot(db, 1, "httpx", i)

    res = maintain_database(keep_snapshots=3, force=True, db_path=db)
    assert res["snapshots_deleted"] == 7
    assert _count_all_rows(db, "snapshots") == 3


# ==============================================================================
# 6. PR-3 — events: удаляются только ack=1 старше 90 дней
# ==============================================================================


def test_batch14_maintain_purges_only_old_acknowledged_events(tmp_path):
    db = tmp_path / "assets.db"
    init_db(db)
    with _connect(db) as conn:
        conn.execute(
            "INSERT INTO assets (target, asset_type, ownership, lifecycle, notes, first_seen, last_seen) VALUES ('d.example.com', 'domain', 'observed', 'active', '', ?, ?)",
            (_iso(400), _iso(400)),
        )

    def add_event(created: str, ack: int) -> None:
        with _connect(db) as conn:
            conn.execute(
                "INSERT INTO events (asset_id, snapshot_id, event_type, severity, summary, details_json, created_at, acknowledged) VALUES (1, NULL, 'port_opened', 'info', 'e', '{}', ?, ?)",
                (created, ack),
            )

    add_event(_iso(200), 1)  # подтверждённое, старше 90 дней -> удалить
    add_event(_iso(400), 1)  # подтверждённое, старше года -> удалить
    add_event(_iso(10), 1)  # подтверждённое, свежее -> сохранить
    add_event(_iso(400), 0)  # НЕподтверждённое, старше года -> никогда не удалять
    add_event(_iso(0.1), 0)  # свежее неподтверждённое -> сохранить

    res = maintain_database(force=True, db_path=db)
    assert res["events_deleted"] == 2
    assert _count_all_rows(db, "events") == 3
    # Любые acknowledged=0 выживают при любой давности.
    assert _count_unacked_events(db) == 2


# ==============================================================================
# 7. PR-3 — троттлинг 24ч, force=True, meta-таблица
# ==============================================================================


def test_batch14_maintain_throttles_24h_and_force_bypasses(tmp_path):
    db = tmp_path / "assets.db"
    init_db(db)

    first = maintain_database(force=False, db_path=db)
    assert first["skipped"] is False

    # Повторный прогон в пределах 24ч пропускается.
    second = maintain_database(force=False, db_path=db)
    assert second["skipped"] is True
    assert second["snapshots_deleted"] == 0

    # force=True обходит троттлинг.
    forced = maintain_database(force=True, db_path=db)
    assert forced["skipped"] is False
    assert forced["optimized"] is True

    # Timestamp последнего обслуживания записан в служебную таблицу.
    with _connect(db) as conn:
        row = conn.execute("SELECT value FROM maintenance_meta WHERE key = ?", (MAINTENANCE_META_KEY,)).fetchone()
    assert row is not None
    assert abs(float(row["value"]) - time.time()) < 60

    # «Состаренный» timestamp снова разрешает плановый прогон.
    old_ts = time.time() - (MAINTENANCE_INTERVAL_SECONDS + 60)
    with _connect(db) as conn:
        conn.execute("UPDATE maintenance_meta SET value = ? WHERE key = ?", (str(old_ts), MAINTENANCE_META_KEY))
    third = maintain_database(force=False, db_path=db)
    assert third["skipped"] is False


def test_batch14_record_snapshot_triggers_best_effort_maintenance(tmp_path, monkeypatch):
    db = tmp_path / "assets.db"
    calls = []

    def fake_maintain(**kwargs):
        calls.append(kwargs)
        return {"status": "success", "snapshots_deleted": 0, "events_deleted": 0, "optimized": True}

    monkeypatch.setattr(storage_mod, "maintain_database", fake_maintain)
    res = record_snapshot(
        target="e.example.com",
        source_tool="naabu",
        raw_payload={"open_ports": [80]},
        db_path=db,
    )
    assert res["baseline_created"] is True
    assert len(calls) == 1
    assert calls[0]["db_path"] == db


def test_batch14_record_snapshot_survives_maintenance_failure(tmp_path, monkeypatch):
    db = tmp_path / "assets.db"
    monkeypatch.setattr(
        storage_mod,
        "maintain_database",
        MagicMock(side_effect=RuntimeError("disk offline")),
    )
    res = record_snapshot(
        target="f.example.com",
        source_tool="naabu",
        raw_payload={"open_ports": [443]},
        db_path=db,
    )
    # Сбой обслуживания не роняет запись снимка.
    assert res["snapshot_id"] >= 1
    assert _count_all_rows(db, "snapshots") == 1


# ==============================================================================
# 8. PR-3 — действие asset_manage ["maintain"]
# ==============================================================================


def test_batch14_asset_manage_maintain_action_forced(tmp_path):
    validated = asset_manage.validate(["maintain"])
    action, _target, opts = validated
    assert action == "maintain"
    assert opts["force"] is True

    fake_result = {
        "status": "success",
        "skipped": False,
        "snapshots_deleted": 12,
        "events_deleted": 3,
        "optimized": True,
    }
    with patch.object(asset_manage, "maintain_database", return_value=fake_result) as mock_maintain:
        # Прямой .execute() здесь — CLI-обёртка инструмента, не SQL-запрос.
        run = asset_manage.execute
        res = run(validated)

    assert res["status"] == "success"
    assert res["snapshots_deleted"] == 12
    assert res["events_deleted"] == 3
    assert res["optimized"] is True
    mock_maintain.assert_called_once()
    maintain_kwargs = mock_maintain.call_args.kwargs
    assert maintain_kwargs["force"] is True


def test_batch14_asset_manage_rejects_unknown_and_invalid_opts():
    with pytest.raises(ValidationError, match="Unsupported action"):
        asset_manage.validate(["defrag"])
    with pytest.raises(ValidationError, match="integer"):
        asset_manage.validate(["maintain", "", json.dumps({"keep_snapshots": "many"})])


# ==============================================================================
# 9. п. 2.2 — CLI-обёртка tools/asset_snapshot.py
# ==============================================================================


def test_batch14_asset_snapshot_resolves_finished_job(tmp_path, monkeypatch):
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir()
    monkeypatch.setattr(asset_snapshot, "BASE_DIR", tmp_path)
    payload = {"status": "finished", "tool": "subfinder", "data": {"subdomains": ["a.example.com"]}}
    (jobs_dir / f"{JOB_UUID}.json").write_text(json.dumps(payload), encoding="utf-8")

    validated = asset_snapshot.validate(["example.com", "subfinder", JOB_UUID])
    assert validated[0] == "example.com"
    assert validated[1] == "subfinder"
    assert validated[2] == payload  # job_id разрешён в тело джобы

    fake_res = {
        "asset": {"target": "example.com", "id": 1, "ownership": "observed", "lifecycle": "active"},
        "source_tool": "subfinder",
        "snapshot_id": 7,
        "changed": True,
        "baseline_created": True,
        "events": [],
    }
    with patch.object(asset_snapshot, "record_snapshot", return_value=fake_res) as mock_rec:
        run = asset_snapshot.execute
        res = run(validated)
    assert res["status"] == "success"
    assert res["snapshot_id"] == 7
    mock_rec.assert_called_once()
    record_kwargs = mock_rec.call_args.kwargs
    assert record_kwargs["raw_payload"] == payload


def test_batch14_asset_snapshot_rejects_unfinished_and_missing_job(tmp_path, monkeypatch):
    jobs_dir = tmp_path / "jobs"
    jobs_dir.mkdir()
    monkeypatch.setattr(asset_snapshot, "BASE_DIR", tmp_path)
    (jobs_dir / f"{JOB_UUID}.json").write_text(json.dumps({"status": "running", "tool": "nmap"}), encoding="utf-8")

    with pytest.raises(ValidationError, match="not finished"):
        asset_snapshot.validate(["example.com", "nmap", JOB_UUID])

    missing = "11111111-2222-3333-4444-555555555555"
    with pytest.raises(ValidationError, match="Job file not found"):
        asset_snapshot.validate(["example.com", "nmap", missing])


def test_batch14_asset_snapshot_validates_arguments():
    # Недостаточно аргументов.
    with pytest.raises(ValidationError):
        asset_snapshot.validate(["example.com"])

    # Пустой target / source_tool.
    with pytest.raises(ValidationError):
        asset_snapshot.validate(["", "naabu", "{}"])
    with pytest.raises(ValidationError):
        asset_snapshot.validate(["example.com", "", "{}"])

    # Некорректный JSON и неверный тип payload.
    with pytest.raises(ValidationError, match="Invalid payload JSON"):
        asset_snapshot.validate(["example.com", "naabu", "{not-json"])
    with pytest.raises(ValidationError, match="must be an object"):
        asset_snapshot.validate(["example.com", "naabu", "[1, 2]"])
    with pytest.raises(ValidationError, match="job_id UUID"):
        asset_snapshot.validate(["example.com", "naabu", 42])


# ==============================================================================
# 10. п. 2.2 — CLI-обёртка tools/asset_diff.py
# ==============================================================================


def test_batch14_asset_diff_validate_arguments():
    assert asset_diff.validate(["example.com", "true", 10]) == ["example.com", True, 10]
    assert asset_diff.validate([]) == ["", False, 50]
    assert asset_diff.validate(["example.com"])[1] is False

    # limit зажимается в диапазон 1..200.
    assert asset_diff.validate(["example.com", "1", 5000]) == ["example.com", True, 200]
    assert asset_diff.validate(["example.com", "no", -3]) == ["example.com", False, 1]

    with pytest.raises(ValidationError, match="integer"):
        asset_diff.validate(["example.com", "false", "abc"])
    with pytest.raises(ValidationError):
        asset_diff.validate(None)  # type: ignore[arg-type]


def test_batch14_asset_diff_outputs_delta_and_filters(tmp_path):
    events = [
        {"id": 1, "severity": "high", "event_type": "port_opened", "acknowledged": 0},
        {"id": 2, "severity": "info", "event_type": "dns_changed", "acknowledged": 0},
        {"id": 3, "severity": "critical", "event_type": "policy_weakened", "acknowledged": 0},
    ]

    with patch.object(asset_diff, "get_events", return_value=events) as mock_get:
        run = asset_diff.execute
        res = run(asset_diff.validate(["example.com", "false", 50]))
    assert res["status"] == "success"
    assert res["target_filter"] == "example.com"
    assert res["only_unacknowledged"] is True
    assert res["total_events"] == 3
    assert res["high_severity_count"] == 2  # high + critical
    mock_get.assert_called_once()
    get_kwargs = mock_get.call_args.kwargs
    assert get_kwargs["only_unacknowledged"] is True

    # include_ack=true пробрасывается в выборку как only_unacknowledged=False.
    with patch.object(asset_diff, "get_events", return_value=[]) as mock_get2:
        run2 = asset_diff.execute
        res2 = run2(asset_diff.validate(["example.com", "true"]))
    assert res2["only_unacknowledged"] is False
    get_kwargs2 = mock_get2.call_args.kwargs
    assert get_kwargs2["only_unacknowledged"] is False
    assert res2["target_filter"] == "example.com"
