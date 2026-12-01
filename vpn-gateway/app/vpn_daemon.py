import asyncio
import hmac
import json
import os
import re
import subprocess
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

# httpx/fastapi/pydantic ставятся в образ vpn-gateway через apt (см. Dockerfile),
# на хосте их нет — unresolved-import ниже является артефактом окружения.
import httpx  # pyright: ignore[reportMissingImports]
from fastapi import Depends, FastAPI, Header, HTTPException  # pyright: ignore[reportMissingImports]
from pydantic import BaseModel  # pyright: ignore[reportMissingImports]

PROFILES_DIR = Path(os.getenv("VPN_PROFILES_DIR", "/etc/amnezia/profiles"))
RUN_DIR = Path("/run/amnezia")
STATE_FILE = Path(os.getenv("VPN_STATE_FILE", "/var/lib/amnezia/state.json"))
RUNTIME_CONF = RUN_DIR / "wg0.conf"
VPN_IFACE = "wg0"

VPN_MTU = int(os.getenv("VPN_MTU", "1280"))
CHECK_INTERVAL = int(os.getenv("VPN_CHECK_INTERVAL", "15"))
FAIL_THRESHOLD = int(os.getenv("VPN_FAIL_THRESHOLD", "2"))
PROBE_TIMEOUT = float(os.getenv("VPN_PROBE_TIMEOUT", "2.5"))
DEFAULT_PROFILE = os.getenv("VPN_DEFAULT_PROFILE", "").strip()
# VG-09: TLS у probe-запросов проверяется по умолчанию; отключение — только явным env
TLS_VERIFY = os.getenv("VPN_TLS_VERIFY", "1").strip().lower() not in {"0", "false", "no", "off"}

PROBE_URLS = [
    u.strip()
    for u in os.getenv(
        "VPN_PROBE_URLS",
        "https://1.1.1.1/cdn-cgi/trace,https://ifconfig.me/ip,https://api.ipify.org",
    ).split(",")
    if u.strip()
]

# VG-03: fail-closed. Пустой токен = полностью открытый API управления VPN-шлюзом
# (/switch, /rotate) для любого контейнера в 172.30/24 и 172.31/24.
API_TOKEN = os.getenv("VPN_API_TOKEN", "").strip()
if not API_TOKEN:
    raise RuntimeError(
        "VPN_API_TOKEN is not set: refusing to start an unauthenticated VPN control API "
        "(set it in vpn-gateway/.env, see vpn-gateway/.env.example)"
    )


class SwitchRequest(BaseModel):
    profile: str


class GatewayState:
    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.active_profile: Optional[str] = None
        self.connected_since: Optional[float] = None
        self.consecutive_failures: int = 0
        self.healthy: bool = False
        self.exit_ip: Optional[str] = None
        self.exit_loc: Optional[str] = None
        self.last_rtt_ms: Optional[float] = None
        self.last_error: Optional[str] = None
        self.profile_stats: Dict[str, Dict[str, Any]] = {}
        self._load_persisted()

    def _load_persisted(self) -> None:
        if STATE_FILE.exists():
            try:
                data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                self.active_profile = data.get("active_profile")
                self.profile_stats = data.get("profile_stats", {})
            except Exception:
                pass

    def save_persisted(self) -> None:
        try:
            STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "active_profile": self.active_profile,
                "profile_stats": self.profile_stats,
                "updated_at": time.time(),
            }
            STATE_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"[vpn-gateway] WARN: failed to save state: {e}", flush=True)


state = GatewayState()


def verify_auth(authorization: Optional[str] = Header(default=None)) -> None:
    if not API_TOKEN:  # защита на случай обхода проверки на старте
        raise HTTPException(status_code=500, detail="API token is not configured")
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    token = authorization.split(" ", 1)[1].strip()
    # VG-04: constant-time сравнение
    if not hmac.compare_digest(token, API_TOKEN):
        raise HTTPException(status_code=403, detail="Invalid API token")


def list_available_profiles() -> List[str]:
    PROFILES_DIR.mkdir(parents=True, exist_ok=True)
    return sorted([p.name for p in PROFILES_DIR.glob("*.conf") if p.is_file()])


def validate_and_prepare_conf(profile_name: str) -> Path:
    if "/" in profile_name or ".." in profile_name or not profile_name.endswith(".conf"):
        raise ValueError(f"Invalid profile name: {profile_name}")
    src = PROFILES_DIR / profile_name
    if not src.exists():
        raise FileNotFoundError(f"Profile not found: {profile_name}")

    raw = src.read_text(encoding="utf-8")
    if "[Interface]" not in raw or "[Peer]" not in raw:
        raise ValueError(f"Malformed WireGuard/AmneziaWG config: {profile_name}")

    # Удаляем директиву DNS, чтобы awg-quick не пытался дергать resolvconf (DNS обслуживает dnsmasq)
    cleaned_lines = []
    for line in raw.splitlines():
        if re.match(r"^\s*DNS\s*=", line, flags=re.IGNORECASE):
            continue
        cleaned_lines.append(line)

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RUNTIME_CONF.write_text("\n".join(cleaned_lines) + "\n", encoding="utf-8")
    os.chmod(RUNTIME_CONF, 0o600)
    return RUNTIME_CONF


def run_cmd(cmd: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def bring_down_interface() -> None:
    if RUNTIME_CONF.exists():
        run_cmd(["awg-quick", "down", str(RUNTIME_CONF)], timeout=10)
    run_cmd(["ip", "link", "delete", VPN_IFACE], timeout=5)


def get_awg_metrics() -> Dict[str, Any]:
    res = run_cmd(["awg", "show", VPN_IFACE, "dump"])
    if res.returncode != 0:
        return {"up": False}
    lines = [l for l in res.stdout.strip().splitlines() if l]
    if len(lines) < 2:
        return {"up": True, "peers": 0}
    parts = lines[1].split("\t")
    # Формат awg dump для peer:
    # public_key, preshared_key, endpoint, allowed_ips, latest_handshake, transfer_rx, transfer_tx, persistent_keepalive
    try:
        latest_hs = int(parts[4])
        rx_bytes = int(parts[5])
        tx_bytes = int(parts[6])
        hs_age = int(time.time() - latest_hs) if latest_hs > 0 else None
        return {
            "up": True,
            "endpoint": parts[2],
            "latest_handshake_ts": latest_hs,
            "handshake_age_sec": hs_age,
            "rx_bytes": rx_bytes,
            "tx_bytes": tx_bytes,
        }
    except (IndexError, ValueError):
        return {"up": True}


async def probe_tunnel() -> Dict[str, Any]:
    """Проверяет реальную связность через интерфейс wg0 и определяет внешний exit-IP."""
    metrics = get_awg_metrics()
    if not metrics.get("up"):
        return {"ok": False, "error": "interface wg0 is down"}

    hs_age = metrics.get("handshake_age_sec")
    if hs_age is not None and hs_age > 210:
        return {"ok": False, "error": f"stale handshake ({hs_age}s ago)", "metrics": metrics}

    # Привязываем сокет httpx к интерфейсу wg0 (SO_BINDTODEVICE = 25 на Linux)
    transport = httpx.AsyncHTTPTransport(
        socket_options=[(1, 25, VPN_IFACE.encode("utf-8"))],  # SOL_SOCKET=1, SO_BINDTODEVICE=25
        retries=0,
    )
    last_err = "timeout"
    async with httpx.AsyncClient(transport=transport, timeout=PROBE_TIMEOUT, verify=TLS_VERIFY) as client:
        for url in PROBE_URLS:
            t0 = time.monotonic()
            try:
                resp = await client.get(url)
                rtt_ms = round((time.monotonic() - t0) * 1000, 1)
                if resp.status_code == 200:
                    text = resp.text.strip()
                    exit_ip = None
                    loc = None
                    if "cdn-cgi/trace" in url:
                        for line in text.splitlines():
                            if line.startswith("ip="):
                                exit_ip = line.split("=", 1)[1].strip()
                            elif line.startswith("loc="):
                                loc = line.split("=", 1)[1].strip()
                    else:
                        exit_ip = text.splitlines()[0].strip()

                    if exit_ip:
                        return {
                            "ok": True,
                            "exit_ip": exit_ip,
                            "loc": loc,
                            "rtt_ms": rtt_ms,
                            "metrics": metrics,
                        }
            except Exception as e:
                last_err = str(e)
                continue

    return {"ok": False, "error": f"all probes failed ({last_err})", "metrics": metrics}


async def bring_up_profile(profile_name: str) -> Dict[str, Any]:
    async with state.lock:
        print(f"[vpn-gateway] switching to profile: {profile_name}", flush=True)
        bring_down_interface()
        conf_path = validate_and_prepare_conf(profile_name)

        up_res = run_cmd(["awg-quick", "up", str(conf_path)], timeout=15)
        if up_res.returncode != 0:
            err = up_res.stderr.strip() or up_res.stdout.strip()
            state.healthy = False
            state.last_error = f"awg-quick up failed: {err}"
            raise RuntimeError(state.last_error)

        run_cmd(["ip", "link", "set", "dev", VPN_IFACE, "mtu", str(VPN_MTU)], timeout=5)

        state.active_profile = profile_name
        state.connected_since = time.time()
        state.consecutive_failures = 0

        # Даем 1.5 сек на первичный handshake и проверяем выход
        await asyncio.sleep(1.5)
        probe = await probe_tunnel()

        stat = state.profile_stats.setdefault(profile_name, {})
        if probe["ok"]:
            state.healthy = True
            state.exit_ip = probe["exit_ip"]
            state.exit_loc = probe.get("loc")
            state.last_rtt_ms = probe["rtt_ms"]
            state.last_error = None
            stat.update({
                "status": "healthy",
                "exit_ip": state.exit_ip,
                "loc": state.exit_loc,
                "last_rtt_ms": state.last_rtt_ms,
                "last_error": None,
                "last_checked": time.time(),
            })
        else:
            state.healthy = False
            state.last_error = probe.get("error")
            stat.update({
                "status": "degraded",
                "last_error": state.last_error,
                "last_checked": time.time(),
            })

        state.save_persisted()
        return {
            "profile": profile_name,
            "healthy": state.healthy,
            "exit_ip": state.exit_ip,
            "loc": state.exit_loc,
            "rtt_ms": state.last_rtt_ms,
            "error": state.last_error,
        }


async def rotate_to_next_profile() -> Dict[str, Any]:
    profiles = list_available_profiles()
    if not profiles:
        raise RuntimeError("No .conf profiles found in /etc/amnezia/profiles")

    if state.active_profile in profiles:
        idx = profiles.index(state.active_profile)
        ordered = profiles[idx + 1 :] + profiles[: idx + 1]
    else:
        ordered = profiles

    errors = []
    for candidate in ordered:
        try:
            res = await bring_up_profile(candidate)
            if res["healthy"]:
                print(f"[vpn-gateway] rotated successfully to {candidate} (IP: {res['exit_ip']})", flush=True)
                return res
            errors.append(f"{candidate}: {res.get('error')}")
        except Exception as e:
            errors.append(f"{candidate}: {e}")

    raise RuntimeError(f"All profiles failed during rotation: {'; '.join(errors)}")


async def watchdog_loop() -> None:
    await asyncio.sleep(3)
    # Первичный запуск при старте контейнера
    profiles = list_available_profiles()
    if not profiles:
        print("[vpn-gateway] ERROR: no profiles in /etc/amnezia/profiles", flush=True)
    else:
        initial = None
        if DEFAULT_PROFILE and DEFAULT_PROFILE in profiles:
            initial = DEFAULT_PROFILE
        elif state.active_profile and state.active_profile in profiles:
            initial = state.active_profile
        else:
            initial = profiles[0]

        try:
            res = await bring_up_profile(initial)
            if not res["healthy"] and len(profiles) > 1:
                await rotate_to_next_profile()
        except Exception as e:
            print(f"[vpn-gateway] initial start error: {e}", flush=True)
            if len(profiles) > 1:
                try:
                    await rotate_to_next_profile()
                except Exception as rot_e:
                    print(f"[vpn-gateway] initial failover failed: {rot_e}", flush=True)

    # Бесконечный цикл мониторинга
    while True:
        await asyncio.sleep(CHECK_INTERVAL)
        if state.lock.locked() or not state.active_profile:
            continue

        probe = await probe_tunnel()
        if probe["ok"]:
            state.healthy = True
            state.consecutive_failures = 0
            state.exit_ip = probe["exit_ip"]
            state.exit_loc = probe.get("loc") or state.exit_loc
            state.last_rtt_ms = probe["rtt_ms"]
            state.last_error = None
        else:
            state.consecutive_failures += 1
            state.last_error = probe.get("error")
            print(
                f"[vpn-gateway] WARN: health probe failed ({state.consecutive_failures}/{FAIL_THRESHOLD}) "
                f"on {state.active_profile}: {state.last_error}",
                flush=True,
            )
            if state.consecutive_failures >= FAIL_THRESHOLD:
                state.healthy = False
                print("[vpn-gateway] ALERT: threshold reached, triggering auto-failover...", flush=True)
                try:
                    await rotate_to_next_profile()
                except Exception as e:
                    print(f"[vpn-gateway] CRITICAL: auto-failover failed: {e}", flush=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(watchdog_loop())
    yield
    task.cancel()
    bring_down_interface()


app = FastAPI(title="Universal AmneziaWG Gateway", version="1.0.0", lifespan=lifespan)


@app.get("/health")
async def health():
    if state.healthy and state.exit_ip:
        return {"status": "ok", "profile": state.active_profile, "exit_ip": state.exit_ip}
    raise HTTPException(status_code=503, detail={"status": "unhealthy", "error": state.last_error})


@app.get("/status", dependencies=[Depends(verify_auth)])
async def get_status():
    metrics = get_awg_metrics()
    uptime = round(time.time() - state.connected_since, 1) if state.connected_since else 0
    return {
        "healthy": state.healthy,
        "active_profile": state.active_profile,
        "exit_ip": state.exit_ip,
        "location": state.exit_loc,
        "rtt_ms": state.last_rtt_ms,
        "uptime_sec": uptime,
        "consecutive_failures": state.consecutive_failures,
        "last_error": state.last_error,
        "tunnel": metrics,
        "total_profiles": len(list_available_profiles()),
    }


@app.get("/profiles", dependencies=[Depends(verify_auth)])
async def get_profiles():
    files = list_available_profiles()
    result = []
    for name in files:
        stat = state.profile_stats.get(name, {})
        result.append({
            "name": name,
            "active": name == state.active_profile,
            "status": stat.get("status", "untested"),
            "exit_ip": stat.get("exit_ip"),
            "location": stat.get("loc"),
            "last_rtt_ms": stat.get("last_rtt_ms"),
            "last_error": stat.get("last_error"),
        })
    return {"profiles": result}


@app.post("/switch", dependencies=[Depends(verify_auth)])
async def switch_profile(req: SwitchRequest):
    try:
        return await bring_up_profile(req.profile)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/rotate", dependencies=[Depends(verify_auth)])
async def rotate_profile():
    try:
        return await rotate_to_next_profile()
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))


@app.post("/check", dependencies=[Depends(verify_auth)])
async def force_check():
    probe = await probe_tunnel()
    if probe["ok"]:
        state.healthy = True
        state.exit_ip = probe["exit_ip"]
        state.exit_loc = probe.get("loc") or state.exit_loc
        state.last_rtt_ms = probe["rtt_ms"]
        state.last_error = None
    return probe