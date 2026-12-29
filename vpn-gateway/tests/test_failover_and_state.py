"""Регрессионные тесты Этапа 2 код-ревью vpn-gateway: H1/H2/H3/H5/M2.

Покрытия:
- H1: run_cmd при subprocess.TimeoutExpired → returncode=124, а не падение.
- H2: параллельные /rotate сериализуются через op_lock (нет интерливинга);
  /check во время занятого op_lock отдаёт 409 и не трогает state.
- H3: /switch на мёртвый профиль делает rollback на предыдущий и отдаёт
  503 с rolled_back/restored_profile; /profiles помечает устаревший healthy как stale.
- H5: /check соблюдает FAIL_THRESHOLD (единичный сбой не роняет healthy)
  и при достижении порога запускает failover, как watchdog_loop.
- M2: probe с бэкoff'ом — успех со 2-й попытки даёт healthy=True;
  явный warp_off не ретраится.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient  # pyright: ignore[reportMissingImports]  # ставится в venv/образе

APP_DIR = Path(__file__).resolve().parents[1] / "app"
sys.path.insert(0, str(APP_DIR))
# vpn_daemon поднимает RuntimeError при пустом VPN_API_TOKEN (fail-closed, VG-03)
os.environ.setdefault("VPN_API_TOKEN", "test-token")

# importlib вместо `import vpn_daemon`: путь и env намеренно готовятся до загрузки модуля
vpn_daemon = importlib.import_module("vpn_daemon")  # pyright: ignore[reportMissingImports]

AUTH = {"Authorization": "Bearer test-token"}


# ---------------------------------------------------------------- helpers ----


@pytest.fixture
def profiles_dir(tmp_path, monkeypatch):
    """Изолированный PROFILES_DIR + рантайм-пути + сброшенный singleton state."""
    pdir = tmp_path / "profiles"
    pdir.mkdir()
    monkeypatch.setattr(vpn_daemon, "PROFILES_DIR", pdir)
    monkeypatch.setattr(vpn_daemon, "RUN_DIR", tmp_path / "run")
    monkeypatch.setattr(vpn_daemon, "RUNTIME_CONF", tmp_path / "run" / "wg0.conf")
    monkeypatch.setattr(vpn_daemon, "STATE_FILE", tmp_path / "state.json")
    st = vpn_daemon.state
    st.active_profile = None
    st.healthy = False
    st.exit_ip = None
    st.exit_loc = None
    st.last_rtt_ms = None
    st.last_error = None
    st.warp_status = None
    st.consecutive_failures = 0
    st.connected_since = None
    st.profile_stats = {}
    monkeypatch.setattr(vpn_daemon, "DEFAULT_PROFILE", "")
    yield pdir


@pytest.fixture
def client(profiles_dir):
    with TestClient(vpn_daemon.app) as c:
        yield c


def make_conf(pdir: Path, name: str) -> Path:
    f = pdir / name
    f.write_text("[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y\n", encoding="utf-8")
    return f


async def _no_sleep(_):
    return None


# ------------------------------------------------------------------- H1 ----


def test_run_cmd_timeout_returns_124(monkeypatch):
    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=args[0], timeout=kwargs.get("timeout", 15))

    monkeypatch.setattr(vpn_daemon.subprocess, "run", fake_run)
    res = vpn_daemon.run_cmd(["awg-quick", "up", "/run/amnezia/wg0.conf"], timeout=7)
    assert res.returncode == 124
    assert res.stdout == ""
    assert "timeout after 7s" in res.stderr
    assert "awg-quick" in res.stderr


def test_bring_up_failure_records_stats(profiles_dir, monkeypatch):
    # H1: при провале awg-quick up провал виден и в profile_stats (status="failed")
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="awg-quick: bogus")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    with pytest.raises(RuntimeError, match="awg-quick up failed"):
        asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    stat = vpn_daemon.state.profile_stats["01_awg_fr.conf"]
    assert stat["status"] == "failed"
    assert "awg-quick: bogus" in stat["last_error"]
    assert stat["last_checked"] > 0


# ------------------------------------------------------------------- H2 ----


def test_parallel_rotates_serialized_by_op_lock(profiles_dir, monkeypatch):
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "05_awg_de.conf")
    active = 0
    max_concurrent = 0

    async def fake_locked(name):
        nonlocal active, max_concurrent
        active += 1
        max_concurrent = max(max_concurrent, active)
        await asyncio.sleep(0.05)  # имитация bring-up
        active -= 1
        return {"profile": name, "healthy": True, "exit_ip": "1.2.3.4", "error": None}

    monkeypatch.setattr(vpn_daemon, "_bring_up_profile_locked", fake_locked)

    async def scenario():
        t1 = asyncio.create_task(vpn_daemon.rotate_to_next_profile())
        t2 = asyncio.create_task(vpn_daemon.rotate_to_next_profile())
        return await asyncio.gather(t1, t2)

    results = asyncio.run(scenario())
    assert all(r["healthy"] for r in results)
    # op_lock сериализует: два bring-up никогда не пересекаются
    assert max_concurrent == 1


def test_check_returns_409_while_operation_in_progress(client, monkeypatch):
    monkeypatch.setattr(
        vpn_daemon.state, "op_lock", SimpleNamespace(locked=lambda: True)
    )
    r = client.post("/check", headers=AUTH)
    assert r.status_code == 409
    assert "in progress" in r.text


def test_check_skips_state_mutation_when_op_lock_busy(profiles_dir, monkeypatch):
    # state не должен мутировать, пока op_lock занят переключением
    monkeypatch.setattr(
        vpn_daemon.state, "op_lock", SimpleNamespace(locked=lambda: True)
    )
    probe_called = []

    async def fake_probe(name=None):
        probe_called.append(name)
        return {"ok": False, "error": "should not run", "warp_status": None}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    r = TestClient(vpn_daemon.app).post("/check", headers=AUTH)
    assert r.status_code == 409
    assert probe_called == []
    assert vpn_daemon.state.healthy is False  # state не тронут


# ------------------------------------------------------------------- H3 ----


def test_switch_dead_profile_rolls_back(client, profiles_dir, monkeypatch):
    previous = "01_awg_fr.conf"
    dead = "05_awg_de.conf"
    make_conf(profiles_dir, previous)
    make_conf(profiles_dir, dead)
    vpn_daemon.state.active_profile = previous

    calls: list[str] = []

    async def fake_bring_up(name):
        calls.append(name)
        if name == dead:
            return {"profile": name, "healthy": False, "error": "probe failed"}
        return {"profile": name, "healthy": True, "exit_ip": "9.9.9.9"}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", fake_bring_up)
    r = client.post("/switch", json={"profile": dead}, headers=AUTH)
    assert r.status_code == 503
    detail = r.json()["detail"]
    assert detail["rolled_back"] is True
    assert detail["restored_profile"] == previous
    # цель → откат на предыдущий
    assert calls == [dead, previous]


def test_switch_dead_profile_rollback_failure_reported(client, profiles_dir, monkeypatch):
    previous = "01_awg_fr.conf"
    dead = "05_awg_de.conf"
    make_conf(profiles_dir, previous)
    make_conf(profiles_dir, dead)
    vpn_daemon.state.active_profile = previous

    async def fake_bring_up(name):
        if name == previous:
            raise RuntimeError("rollback target also broken")
        return {"profile": name, "healthy": False, "error": "probe failed"}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", fake_bring_up)
    r = client.post("/switch", json={"profile": dead}, headers=AUTH)
    assert r.status_code == 503
    detail = r.json()["detail"]
    assert detail["rolled_back"] is False
    assert detail["restored_profile"] is None
    # rollback не удался — мёртвый профиль не остаётся «активным» в /status
    assert vpn_daemon.state.active_profile is None
    assert vpn_daemon.state.healthy is False


def test_switch_awg_failure_rolls_back(client, profiles_dir, monkeypatch):
    # bring_up_profile бросает RuntimeError (awg-quick up failed) — это тоже rollback
    previous = "01_awg_fr.conf"
    dead = "05_awg_de.conf"
    make_conf(profiles_dir, previous)
    make_conf(profiles_dir, dead)
    vpn_daemon.state.active_profile = previous

    calls: list[str] = []

    async def fake_bring_up(name):
        calls.append(name)
        if name == dead:
            raise RuntimeError("awg-quick up failed: bogus")
        return {"profile": name, "healthy": True}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", fake_bring_up)
    r = client.post("/switch", json={"profile": dead}, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["detail"]["rolled_back"] is True
    assert calls == [dead, previous]


def test_profiles_marks_stale_healthy(client, profiles_dir):
    now = time.time()
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "05_awg_de.conf")
    stale_at = now - (3 * vpn_daemon.CHECK_INTERVAL + 10)
    fresh_at = now - 5
    vpn_daemon.state.profile_stats = {
        "01_awg_fr.conf": {"status": "healthy", "last_checked": stale_at},
        "05_awg_de.conf": {"status": "healthy", "last_checked": fresh_at},
    }
    vpn_daemon.state.active_profile = "05_awg_de.conf"

    body = client.get("/profiles", headers=AUTH).json()
    by_name = {p["name"]: p for p in body["profiles"]}
    # неактивный профиль с протухшей записью — stale
    assert by_name["01_awg_fr.conf"]["status"] == "stale"
    assert by_name["01_awg_fr.conf"]["last_checked"] == stale_at
    # активный и свежий — healthy
    assert by_name["05_awg_de.conf"]["status"] == "healthy"


def test_previous_profile_marked_inactive_on_failed_switch(client, profiles_dir, monkeypatch):
    # H3: сброшенный рабочий профиль уходит в inactive, если rollback его не восстановил
    previous = "01_awg_fr.conf"
    dead = "05_awg_de.conf"
    make_conf(profiles_dir, previous)
    make_conf(profiles_dir, dead)
    now = time.time()
    vpn_daemon.state.active_profile = previous  # previous — рабочий профиль
    vpn_daemon.state.profile_stats = {
        previous: {"status": "healthy", "last_checked": now},
    }

    async def fake_bring_up(name):
        # rollback тоже падает: previous возвращается unhealthy — не восстанавливается
        return {"profile": name, "healthy": False, "error": "probe failed"}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", fake_bring_up)
    r = client.post("/switch", json={"profile": dead}, headers=AUTH)
    assert r.status_code == 503
    assert r.json()["detail"]["rolled_back"] is False
    # rollback действительно НЕ восстановил previous — статус строго inactive
    body = client.get("/profiles", headers=AUTH).json()
    by_name = {p["name"]: p for p in body["profiles"]}
    assert by_name[previous]["status"] == "inactive"


# ------------------------------------------------------------------- H5 ----


def test_check_single_failure_keeps_healthy(client, profiles_dir, monkeypatch):
    vpn_daemon.state.active_profile = "01_awg_fr.conf"
    vpn_daemon.state.healthy = True
    vpn_daemon.state.exit_ip = "1.2.3.4"

    async def fake_probe(name=None):
        return {"ok": False, "error": "probe failed", "warp_status": None}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    rotated: list[str] = []

    async def fake_rotate():
        rotated.append("rotate")
        return {"healthy": True}

    monkeypatch.setattr(vpn_daemon, "rotate_to_next_profile", fake_rotate)

    r = client.post("/check", headers=AUTH)
    assert r.status_code == 200
    # единичный сбой < FAIL_THRESHOLD: healthy не падает, failover не запускается
    assert vpn_daemon.state.healthy is True
    assert vpn_daemon.state.consecutive_failures == 1
    assert rotated == []


def test_check_threshold_triggers_failover(client, profiles_dir, monkeypatch):
    vpn_daemon.state.active_profile = "01_awg_fr.conf"
    vpn_daemon.state.healthy = True
    vpn_daemon.state.consecutive_failures = vpn_daemon.FAIL_THRESHOLD - 1

    async def fake_probe(name=None):
        return {"ok": False, "error": "probe failed", "warp_status": None}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    rotated: list[str] = []

    async def fake_rotate():
        rotated.append("rotate")
        return {"healthy": True}

    monkeypatch.setattr(vpn_daemon, "rotate_to_next_profile", fake_rotate)

    r = client.post("/check", headers=AUTH)
    assert r.status_code == 200
    assert vpn_daemon.state.consecutive_failures >= vpn_daemon.FAIL_THRESHOLD
    assert vpn_daemon.state.healthy is False
    assert rotated == ["rotate"]


def test_apply_probe_result_recovers_on_success(client, profiles_dir, monkeypatch):
    vpn_daemon.state.active_profile = "01_awg_fr.conf"
    vpn_daemon.state.consecutive_failures = 1

    async def fake_probe(name=None):
        return {"ok": True, "exit_ip": "1.2.3.4", "loc": "FR", "warp_status": "on", "rtt_ms": 30.0}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    r = client.post("/check", headers=AUTH)
    assert r.status_code == 200
    assert vpn_daemon.state.healthy is True
    assert vpn_daemon.state.consecutive_failures == 0


# ------------------------------------------------------------------- M2 ----


def test_probe_retry_second_attempt_healthy(profiles_dir, monkeypatch):
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)

    attempts = 0

    async def fake_probe(name=None):
        nonlocal attempts
        attempts += 1
        if attempts < 2:
            return {"ok": False, "error": "stale handshake", "warp_status": None}
        return {"ok": True, "exit_ip": "1.2.3.4", "loc": "FR", "warp_status": "on", "rtt_ms": 55.0}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    sleeps: list[float] = []

    async def fake_sleep(sec):
        sleeps.append(sec)

    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", fake_sleep)

    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert res["healthy"] is True
    assert attempts == 2
    # первый backoff — 1.5s, второй — 2.0s (константы M2)
    assert sleeps == [1.5, 2.0]
    assert vpn_daemon.state.active_profile == "01_awg_fr.conf"


def test_probe_warp_off_no_retry(profiles_dir, monkeypatch):
    # явный warp_off — ретраить бессмысленно: ровно одна попытка probe
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)

    attempts = 0

    async def fake_probe(name=None):
        nonlocal attempts
        attempts += 1
        return {"ok": False, "error": "warp_off", "warp_status": "off", "exit_ip": "203.0.113.10"}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert res["healthy"] is False
    assert res["error"] == "warp_off"
    assert attempts == 1


def test_probe_all_retries_exhausted(profiles_dir, monkeypatch):
    # все попытки упали без явного warp-вердикта — исчерпан весь бюджет ретраев
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)

    attempts = 0

    async def fake_probe(name=None):
        nonlocal attempts
        attempts += 1
        return {"ok": False, "error": "all probes failed", "warp_status": None}

    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert res["healthy"] is False
    assert attempts == vpn_daemon.PROBE_RETRIES
