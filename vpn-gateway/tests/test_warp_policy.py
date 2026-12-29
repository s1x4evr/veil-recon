"""Regression-тесты Этапа 1 код-ревью vpn-gateway: WARP-политика, C2/C3/H4/M7.

Покрывает:
- C1/M1/M6: is_no_warp/warp_candidates, запрет no_WARP в автовыборе, initial-выборе
  и rotate (нет тихого отката), игнор no_WARP из state.json и VPN_DEFAULT_PROFILE.
- C2: 403 на POST /switch для no_WARP без allow_no_warp=true; AUDIT-лог.
- C3: невалидный конфиг НЕ сносит интерфейс и НЕ перезаписывает RUNTIME_CONF.
- H4: probe_tunnel требует warp=on/plus для WARP-профилей; fallback-URL
  не засчитывает WARP-профиль как здоровый.
- M7: симлинки в PROFILES_DIR игнорируются.
"""

from __future__ import annotations

import importlib
import os
import subprocess
import sys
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
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
FALLBACK_URL = "https://ifconfig.me/ip"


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
    st.profile_stats = {}
    monkeypatch.setattr(vpn_daemon, "DEFAULT_PROFILE", "")
    yield pdir


def make_conf(pdir: Path, name: str, *, valid: bool = True) -> Path:
    body = "[Interface]\nPrivateKey = x\n"
    if valid:
        body += "[Peer]\nPublicKey = y\n"
    f = pdir / name
    f.write_text(body, encoding="utf-8")
    return f


def fake_httpx(monkeypatch, responses: dict, requested: list) -> None:
    """Подменяет vpn_daemon.httpx на стаб: responses url -> resp или Exception."""

    class FakeResp:
        def __init__(self, status_code: int, text: str):
            self.status_code = status_code
            self.text = text

    class FakeClient:
        def __init__(self, transport=None, timeout=None, verify=None):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def get(self, url):
            requested.append(url)
            entry = responses[url]
            if isinstance(entry, Exception):
                raise entry
            status, text = entry
            return FakeResp(status, text)

    monkeypatch.setattr(vpn_daemon, "httpx", SimpleNamespace(
        AsyncHTTPTransport=lambda **kw: None,
        AsyncClient=FakeClient,
    ))
    monkeypatch.setattr(vpn_daemon, "PROBE_URLS", [TRACE_URL, FALLBACK_URL])
    monkeypatch.setattr(vpn_daemon, "get_awg_metrics", lambda: {"up": True, "handshake_age_sec": 5})


# ------------------------------------------------- классификация (C1, M7) ----


@pytest.mark.parametrize("name", [
    "06_awg_swe_no_WARP.conf",
    "no-warp.conf",
    "l3_no_warp_exit.conf",
    "NOWARP.conf",
    "weird.No_WaRp.conf",
])
def test_is_no_warp_detects_variants(name):
    assert vpn_daemon.is_no_warp(name) is True


@pytest.mark.parametrize("name", [
    "01_awg_fr.conf",
    "05_awg_de.conf",
    "warp_exit.conf",  # 'warp' сам по себе НЕ является no_WARP-маркером
])
def test_is_no_warp_false_for_warp_profiles(name):
    assert vpn_daemon.is_no_warp(name) is False


def test_warp_class():
    assert vpn_daemon.warp_class("06_awg_swe_no_WARP.conf") == "no_warp"
    assert vpn_daemon.warp_class("01_awg_fr.conf") == "warp"
    assert vpn_daemon.warp_class(None) is None


def test_warp_candidates_excludes_no_warp(profiles_dir):
    for n in ("01_awg_fr.conf", "02_awg_nl.conf", "06_awg_swe_no_WARP.conf", "l3-no-warp.conf"):
        make_conf(profiles_dir, n)
    assert vpn_daemon.warp_candidates() == ["01_awg_fr.conf", "02_awg_nl.conf"]


def test_list_available_profiles_skips_symlinks(profiles_dir, tmp_path):
    make_conf(profiles_dir, "01_awg_fr.conf")
    outside = tmp_path / "outside.conf"
    make_conf(tmp_path, "outside.conf")
    os.symlink(outside, profiles_dir / "evil.conf")
    assert vpn_daemon.list_available_profiles() == ["01_awg_fr.conf"]


# --------------------------------------------- initial-выбор (C1/M1/M6) ----


def test_select_initial_prefers_default_warp_profile(profiles_dir, monkeypatch):
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    monkeypatch.setattr(vpn_daemon, "DEFAULT_PROFILE", "01_awg_fr.conf")
    assert vpn_daemon.select_initial_profile() == "01_awg_fr.conf"


def test_select_initial_ignores_no_warp_default_profile(profiles_dir, monkeypatch, capfd):
    # M6: VPN_DEFAULT_PROFILE на no_WARP — WARN + игнор, старт с первого WARP-кандидата
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    monkeypatch.setattr(vpn_daemon, "DEFAULT_PROFILE", "06_awg_swe_no_WARP.conf")
    assert vpn_daemon.select_initial_profile() == "01_awg_fr.conf"
    assert "no_WARP" in capfd.readouterr().out


def test_select_initial_ignores_persisted_no_warp_state(profiles_dir, capfd):
    # M1: рестарт с восстановленным из state.json active_profile=no_WARP
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    vpn_daemon.state.active_profile = "06_awg_swe_no_WARP.conf"
    assert vpn_daemon.select_initial_profile() == "01_awg_fr.conf"
    assert "no_WARP" in capfd.readouterr().out


def test_select_initial_none_when_only_no_warp(profiles_dir):
    # C1: нет WARP-кандидатов — нечего поднимать, тихого отката нет
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    assert vpn_daemon.select_initial_profile() is None


# ------------------------------------------------------ rotate (C1) ----


def test_rotate_refuses_when_no_warp_candidates(profiles_dir):
    import asyncio
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    with pytest.raises(RuntimeError, match="no_WARP"):
        asyncio.run(vpn_daemon.rotate_to_next_profile())


def test_rotate_only_visits_warp_candidates(profiles_dir, monkeypatch):
    for n in ("01_awg_fr.conf", "05_awg_de.conf", "06_awg_swe_no_WARP.conf"):
        make_conf(profiles_dir, n)
    called: list[str] = []

    async def fake_bring_up(profile_name: str):
        called.append(profile_name)
        return {"healthy": False, "error": "probe failed"}

    # Этап 2 (H2): rotate вызывает _bring_up_profile_locked под уже захваченным op_lock
    monkeypatch.setattr(vpn_daemon, "_bring_up_profile_locked", fake_bring_up)
    import asyncio
    with pytest.raises(RuntimeError):
        asyncio.run(vpn_daemon.rotate_to_next_profile())
    assert "06_awg_swe_no_WARP.conf" not in called
    assert set(called) == {"01_awg_fr.conf", "05_awg_de.conf"}


# --------------------------------------------------- /switch (C2) ----


@pytest.fixture
def client(profiles_dir):
    with TestClient(vpn_daemon.app) as c:
        yield c


def test_switch_rejects_no_warp_without_flag(client, monkeypatch, capfd):
    calls: list[str] = []

    async def spy(profile_name: str):
        calls.append(profile_name)
        return {"healthy": True}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", spy)
    r = client.post("/switch", json={"profile": "06_awg_swe_no_WARP.conf"}, headers=AUTH)
    assert r.status_code == 403
    assert "allow_no_warp=true" in r.text
    assert calls == []
    # AUDIT-лог пишется даже на отказе
    assert "AUDIT switch" in capfd.readouterr().out


def test_switch_allows_no_warp_with_explicit_flag(client, monkeypatch):
    calls: list[str] = []

    async def spy(profile_name: str):
        calls.append(profile_name)
        return {"healthy": True, "warp_class": "no_warp"}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", spy)
    r = client.post(
        "/switch",
        json={"profile": "06_awg_swe_no_WARP.conf", "allow_no_warp": True},
        headers=AUTH,
    )
    assert r.status_code == 200
    assert calls == ["06_awg_swe_no_WARP.conf"]


def test_switch_warp_profile_without_flag_ok(client, monkeypatch):
    async def spy(profile_name: str):
        return {"healthy": True, "warp_class": "warp"}

    monkeypatch.setattr(vpn_daemon, "bring_up_profile", spy)
    r = client.post("/switch", json={"profile": "01_awg_fr.conf"}, headers=AUTH)
    assert r.status_code == 200


def test_status_exposes_warp_fields(client, monkeypatch):
    monkeypatch.setattr(vpn_daemon, "get_awg_metrics", lambda: {"up": False})
    vpn_daemon.state.active_profile = "06_awg_swe_no_WARP.conf"
    vpn_daemon.state.warp_status = "off"
    monkeypatched = client.get("/status", headers=AUTH)
    assert monkeypatched.status_code == 200
    body = monkeypatched.json()
    assert body["warp_class"] == "no_warp"
    assert body["warp_status"] == "off"


def test_profiles_endpoint_exposes_warp_class_and_status(client, profiles_dir):
    make_conf(profiles_dir, "01_awg_fr.conf")
    make_conf(profiles_dir, "06_awg_swe_no_WARP.conf")
    vpn_daemon.state.profile_stats["06_awg_swe_no_WARP.conf"] = {"warp_status": "off", "status": "degraded"}
    body = client.get("/profiles", headers=AUTH).json()
    by_name = {p["name"]: p for p in body["profiles"]}
    assert by_name["06_awg_swe_no_WARP.conf"]["warp_class"] == "no_warp"
    assert by_name["06_awg_swe_no_WARP.conf"]["warp_status"] == "off"
    assert by_name["01_awg_fr.conf"]["warp_class"] == "warp"


# ------------------------------------------------- C3: validate до down ----


def test_invalid_switch_does_not_touch_runtime(profiles_dir, monkeypatch, tmp_path):
    # Невалидный/отсутствующий профиль: bring_down НЕ вызывается, RUNTIME_CONF цел
    runtime_conf = tmp_path / "run" / "wg0.conf"
    runtime_conf.parent.mkdir(parents=True, exist_ok=True)
    sentinel = "[Interface]\n; previous good config\n"
    runtime_conf.write_text(sentinel, encoding="utf-8")

    def boom(*a, **kw):
        raise AssertionError("bring_down_interface must not be called on invalid profile")

    monkeypatch.setattr(vpn_daemon, "bring_down_interface", boom)

    # отсутствующий профиль
    with pytest.raises(FileNotFoundError):
        import asyncio
        asyncio.run(vpn_daemon.bring_up_profile("09_missing.conf"))
    assert runtime_conf.read_text(encoding="utf-8") == sentinel

    # битый конфиг (нет [Peer])
    make_conf(profiles_dir, "07_broken.conf", valid=False)
    with pytest.raises(ValueError):
        import asyncio
        asyncio.run(vpn_daemon.bring_up_profile("07_broken.conf"))
    assert runtime_conf.read_text(encoding="utf-8") == sentinel


def test_valid_switch_writes_runtime_conf_after_down(profiles_dir, monkeypatch):
    make_conf(profiles_dir, "01_awg_fr.conf")
    order: list[str] = []
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: order.append("down"))

    def fake_run_cmd(cmd, timeout=15):
        order.append("up" if "up" in cmd else "other")
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    async def fake_probe(name=None):
        return {"ok": True, "exit_ip": "1.2.3.4", "loc": "FR", "warp_status": "on", "rtt_ms": 42.0}

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)
    monkeypatch.setattr(vpn_daemon, "probe_tunnel", fake_probe)
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    import asyncio
    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert order[0] == "down"  # валидация прошла до сноса
    assert res["warp_class"] == "warp"
    assert res["warp_status"] == "on"
    assert vpn_daemon.state.active_profile == "01_awg_fr.conf"
    assert vpn_daemon.state.profile_stats["01_awg_fr.conf"]["warp_status"] == "on"


async def _no_sleep(_):
    return None


def test_bring_up_warp_profile_with_warp_off_is_unhealthy(profiles_dir, monkeypatch):
    # H4-регрессия: bring_up_profile обязан передавать profile_name в probe_tunnel —
    # warp=off на WARP-профиле при /switch, /rotate и старте даёт healthy=False
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)
    fake_httpx(monkeypatch, {TRACE_URL: (200, "ip=203.0.113.10\nloc=SE\nwarp=off\n")}, [])
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    import asyncio
    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert res["healthy"] is False
    assert res["degraded"] is True
    assert res["error"] == "warp_off"
    assert res["warp_class"] == "warp"
    assert res["warp_status"] == "off"
    # состояние демона тоже честное: /health должен ответить 503
    assert vpn_daemon.state.healthy is False
    assert vpn_daemon.state.warp_status == "off"
    assert vpn_daemon.state.profile_stats["01_awg_fr.conf"]["status"] == "degraded"


def test_bring_up_warp_profile_with_warp_on_is_healthy(profiles_dir, monkeypatch):
    make_conf(profiles_dir, "01_awg_fr.conf")
    monkeypatch.setattr(vpn_daemon, "bring_down_interface", lambda: None)

    def fake_run_cmd(cmd, timeout=15):
        return subprocess.CompletedProcess(cmd, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(vpn_daemon, "run_cmd", fake_run_cmd)
    fake_httpx(monkeypatch, {TRACE_URL: (200, "ip=104.28.1.2\nloc=FR\nwarp=on\n")}, [])
    monkeypatch.setattr(vpn_daemon.asyncio, "sleep", _no_sleep)

    import asyncio
    res = asyncio.run(vpn_daemon.bring_up_profile("01_awg_fr.conf"))
    assert res["healthy"] is True
    assert res["warp_status"] == "on"
    assert vpn_daemon.state.healthy is True
    assert vpn_daemon.state.warp_status == "on"
    assert vpn_daemon.state.profile_stats["01_awg_fr.conf"]["status"] == "healthy"


# ------------------------------------------------------- H4: probe ----


def test_probe_warp_off_fails_fast_without_fallback(profiles_dir, monkeypatch):
    # WARP-профиль, trace ответил warp=off → немедленный отказ, fallback не опрашивается
    requested: list[str] = []
    fake_httpx(monkeypatch, {
        TRACE_URL: (200, "ip=203.0.113.10\nloc=SE\nwarp=off\n"),
        FALLBACK_URL: (200, "203.0.113.10\n"),
    }, requested)

    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("01_awg_fr.conf"))
    assert res["ok"] is False
    assert res["error"] == "warp_off"
    assert res["warp_status"] == "off"
    assert requested == [TRACE_URL]


def test_probe_warp_on_is_healthy(profiles_dir, monkeypatch):
    requested: list[str] = []
    fake_httpx(monkeypatch, {
        TRACE_URL: (200, "ip=104.28.1.2\nloc=FR\nwarp=on\n"),
    }, requested)

    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("01_awg_fr.conf"))
    assert res["ok"] is True
    assert res["warp_status"] == "on"
    assert res["exit_ip"] == "104.28.1.2"


def test_probe_warp_plus_is_healthy(profiles_dir, monkeypatch):
    fake_httpx(monkeypatch, {TRACE_URL: (200, "ip=104.28.1.3\nloc=DE\nwarp=plus\n")}, [])
    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("05_awg_de.conf"))
    assert res["ok"] is True
    assert res["warp_status"] == "plus"


def test_probe_warp_field_missing_fails(profiles_dir, monkeypatch):
    # trace вернул 200, но без поля warp= — WARP не подтверждён
    fake_httpx(monkeypatch, {TRACE_URL: (200, "ip=203.0.113.10\nloc=SE\n")}, [])
    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("01_awg_fr.conf"))
    assert res["ok"] is False
    assert res["error"] == "warp_missing"


def test_probe_fallback_cannot_confirm_warp(profiles_dir, monkeypatch):
    # trace недоступен, fallback жив: WARP-профиль НЕ засчитывается как здоровый
    requested: list[str] = []
    fake_httpx(monkeypatch, {
        TRACE_URL: TimeoutError("ConnectTimeout"),
        FALLBACK_URL: (200, "203.0.113.10\n"),
    }, requested)

    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("01_awg_fr.conf"))
    assert res["ok"] is False
    assert "warp_unverified" in res["error"]
    assert FALLBACK_URL in requested  # fallback опрашивался, но здоровье не дал


def test_probe_no_warp_profile_ignores_warp_gate(profiles_dir, monkeypatch):
    # no_WARP-профиль с warp=off — легитимное поведение, ok=True
    fake_httpx(monkeypatch, {
        TRACE_URL: (200, "ip=203.0.113.10\nloc=SE\nwarp=off\n"),
    }, [])
    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel("06_awg_swe_no_WARP.conf"))
    assert res["ok"] is True
    assert res["warp_status"] == "off"


def test_probe_without_profile_name_no_gate(profiles_dir, monkeypatch):
    # profile_name=None (неизвестен) — WARP-гейт не применяется
    fake_httpx(monkeypatch, {TRACE_URL: (200, "ip=203.0.113.10\nwarp=off\n")}, [])
    import asyncio
    res = asyncio.run(vpn_daemon.probe_tunnel(None))
    assert res["ok"] is True
