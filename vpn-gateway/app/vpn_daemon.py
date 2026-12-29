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
# M2: ретраи probe после bring-up (backoff на каждую попытку; env для тюнинга и тестов)
PROBE_RETRIES = int(os.getenv("VPN_PROBE_RETRIES", "3"))
PROBE_BACKOFFS = [
    float(x) for x in os.getenv("VPN_PROBE_BACKOFF", "1.5,2.0,3.0").split(",") if x.strip()
]
DEFAULT_PROFILE = os.getenv("VPN_DEFAULT_PROFILE", "").strip()
# VG-09: TLS у probe-запросов проверяется по умолчанию; отключение — только явным env
TLS_VERIFY = os.getenv("VPN_TLS_VERIFY", "1").strip().lower() not in {"0", "false", "no", "off"}

# C1/H4: класс профиля «с WARP / без WARP». no_WARP-профили запрещены для всей
# авто-логики (initial-выбор, auto-failover, rotate); ручной /switch — только
# с явным allow_no_warp=true (C2). Env-флага «разрешить автовыбор no_WARP» НЕТ.
NO_WARP_RE = re.compile(r"no[_-]?warp", re.IGNORECASE)
WARP_STATUS_OK = {"on", "plus"}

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
    # C2: явное осознанное намерение переключиться на профиль без WARP-маскировки.
    # По умолчанию False — switch на no_WARP без флага отклоняется с 403.
    allow_no_warp: bool = False


class GatewayState:
    def __init__(self) -> None:
        # H2: единая operation-lock — все мутации state (bring_up, rotate, watchdog, /check)
        # сериализуются через неё; TOCTOU-проверок state.lock.locked() больше нет.
        self.op_lock = asyncio.Lock()
        self.active_profile: Optional[str] = None
        self.connected_since: Optional[float] = None
        self.consecutive_failures: int = 0
        self.healthy: bool = False
        self.exit_ip: Optional[str] = None
        self.exit_loc: Optional[str] = None
        self.last_rtt_ms: Optional[float] = None
        self.last_error: Optional[str] = None
        # H4: подтверждённое состояние WARP активного профиля ("on"/"plus"/"off"/None)
        self.warp_status: str | None = None
        self.profile_stats: Dict[str, Dict[str, Any]] = {}
        self._load_persisted()

    def _load_persisted(self) -> None:
        if STATE_FILE.exists():
            try:
                data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
                self.active_profile = data.get("active_profile")
                self.profile_stats = data.get("profile_stats", {})
            except Exception as e:
                # битый state.json не должен ронять старт; но молча скрывать не стоит
                print(f"[vpn-gateway] WARN: failed to load state file: {e}", flush=True)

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
    result = []
    for p in sorted(PROFILES_DIR.glob("*.conf")):
        # M7: симлинки не являются профилями (invariant «no symlinks»)
        if p.is_symlink():
            continue
        if p.is_file():
            result.append(p.name)
    return result


def is_no_warp(profile_name: str | None) -> bool:
    """C1: имя профиля класса no_WARP (no_WARP / no-warp / NOWARP, case-insensitive)."""
    return bool(profile_name) and bool(NO_WARP_RE.search(profile_name))


def warp_class(profile_name: str | None) -> str | None:
    """Класс профиля: "warp" | "no_warp" | None (нет имени)."""
    if not profile_name:
        return None
    return "no_warp" if is_no_warp(profile_name) else "warp"


def warp_candidates() -> list[str]:
    """C1: профили, допущенные к автовыбору/failover — только класс warp."""
    return [p for p in list_available_profiles() if not is_no_warp(p)]


def validate_profile_conf(profile_name: str) -> str:
    """C3: валидация профиля и очистка DNS= БЕЗ записи на диск.

    Бросает ValueError/FileNotFoundError до каких-либо изменений рантайма:
    текущий туннель, RUNTIME_CONF и state остаются нетронутыми.
    """
    if "/" in profile_name or ".." in profile_name or not profile_name.endswith(".conf"):
        raise ValueError(f"Invalid profile name: {profile_name}")
    src = PROFILES_DIR / profile_name
    if not src.exists() or src.is_symlink():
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

    return "\n".join(cleaned_lines) + "\n"


def install_runtime_conf(conf_text: str) -> Path:
    """C3: запись RUNTIME_CONF — только ПОСЛЕ успешной валидации и bring_down."""
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    RUNTIME_CONF.write_text(conf_text, encoding="utf-8")
    os.chmod(RUNTIME_CONF, 0o600)
    return RUNTIME_CONF


def run_cmd(cmd: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        # H1: таймаут не роняет вызывающий код; returncode 124 — стандартный код таймаута
        return subprocess.CompletedProcess(
            cmd, returncode=124, stdout="", stderr=f"timeout after {timeout}s: {cmd[0]}"
        )


def bring_down_interface() -> None:
    if RUNTIME_CONF.exists():
        run_cmd(["awg-quick", "down", str(RUNTIME_CONF)], timeout=10)
    run_cmd(["ip", "link", "delete", VPN_IFACE], timeout=5)


def get_awg_metrics() -> Dict[str, Any]:
    res = run_cmd(["awg", "show", VPN_IFACE, "dump"])
    if res.returncode != 0:
        # M3: сохраняем диагностику вместо непрозрачного {"up": false}
        return {"up": False, "error": res.stderr.strip()[:200] or f"awg show rc={res.returncode}"}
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


def parse_trace_body(text: str) -> tuple[str | None, str | None, str | None]:
    """H4: парсит тело cdn-cgi/trace → (ip, loc, warp); отсутствующие поля — None."""
    exit_ip: str | None = None
    loc: str | None = None
    warp: str | None = None
    for line in text.splitlines():
        if line.startswith("ip="):
            exit_ip = line.split("=", 1)[1].strip()
        elif line.startswith("loc="):
            loc = line.split("=", 1)[1].strip()
        elif line.startswith("warp="):
            warp = line.split("=", 1)[1].strip()
    return exit_ip, loc, warp


async def probe_tunnel(profile_name: str | None = None) -> dict[str, Any]:
    """Проверяет реальную связность через интерфейс wg0 и определяет внешний exit-IP.

    H4: для WARP-профилей здоровье требует подтверждённого warp=on/plus из
    cdn-cgi/trace. Ответ fallback-URL (ifconfig.me/api.ipify.org) НЕ может
    засчитать WARP-профиль здоровым: exit IP без trace не подтверждает WARP.
    """
    metrics = get_awg_metrics()
    if not metrics.get("up"):
        # M3: диагностика awg прокидывается в результат probe
        err = metrics.get("error") or "interface wg0 is down"
        return {"ok": False, "error": err, "warp_status": None, "metrics": metrics}

    hs_age = metrics.get("handshake_age_sec")
    if hs_age is not None and hs_age > 210:
        return {"ok": False, "error": f"stale handshake ({hs_age}s ago)", "warp_status": None, "metrics": metrics}

    warp_required = profile_name is not None and not is_no_warp(profile_name)

    # Привязываем сокет httpx к интерфейсу wg0 (SO_BINDTODEVICE = 25 на Linux)
    transport = httpx.AsyncHTTPTransport(
        socket_options=[(1, 25, VPN_IFACE.encode("utf-8"))],  # SOL_SOCKET=1, SO_BINDTODEVICE=25
        retries=0,
    )
    errors: List[str] = []
    async with httpx.AsyncClient(transport=transport, timeout=PROBE_TIMEOUT, verify=TLS_VERIFY) as client:
        for url in PROBE_URLS:
            t0 = time.monotonic()
            try:
                resp = await client.get(url)
                rtt_ms = round((time.monotonic() - t0) * 1000, 1)
                if resp.status_code == 200:
                    text = resp.text.strip()
                    exit_ip = None
                    if "cdn-cgi/trace" in url:
                        exit_ip, loc, warp_status = parse_trace_body(text)
                        if exit_ip:
                            # H4: trace ответил — для WARP-профиля warp обязан быть on/plus;
                            # отказ немедленный, без перехода к fallback-URL.
                            if warp_required and warp_status not in WARP_STATUS_OK:
                                return {
                                    "ok": False,
                                    "error": f"warp_{warp_status or 'missing'}",
                                    "warp_status": warp_status,
                                    "exit_ip": exit_ip,
                                    "loc": loc,
                                    "rtt_ms": rtt_ms,
                                    "metrics": metrics,
                                }
                            return {
                                "ok": True,
                                "exit_ip": exit_ip,
                                "loc": loc,
                                "warp_status": warp_status,
                                "rtt_ms": rtt_ms,
                                "metrics": metrics,
                            }
                        errors.append(f"{url}: empty_body")
                    elif text:
                        exit_ip = text.splitlines()[0].strip()
                        if warp_required:
                            # H4: fallback-ответ не подтверждает WARP — не считаем здоровье.
                            return {
                                "ok": False,
                                "error": "warp_unverified: cdn-cgi/trace unavailable, "
                                         "exit-IP-only response cannot confirm WARP",
                                "warp_status": None,
                                "exit_ip": exit_ip,
                                "metrics": metrics,
                            }
                        return {
                            "ok": True,
                            "exit_ip": exit_ip,
                            "loc": None,
                            "warp_status": None,
                            "rtt_ms": rtt_ms,
                            "metrics": metrics,
                        }
                    errors.append(f"{url}: empty_body")
                else:
                    errors.append(f"{url}: http_{resp.status_code}")
            except Exception as e:
                detail = str(e).strip() or type(e).__name__
                errors.append(f"{url}: {detail}")

    return {"ok": False, "error": f"all probes failed ({'; '.join(errors)})", "warp_status": None, "metrics": metrics}


def _mark_previous_inactive(previous: str | None, current: str) -> None:
    """H3: сброшенный предыдущий профиль переводим в inactive (если не восстановлен)."""
    if not previous or previous == current:
        return
    stat = state.profile_stats.get(previous)
    if stat and stat.get("status") == "healthy":
        stat["status"] = "inactive"


async def _bring_up_profile_locked(profile_name: str) -> dict[str, Any]:
    """H2: op_lock ДОЛЖЕН быть захвачен до вызова (rotate держит lock на весь цикл)."""
    print(f"[vpn-gateway] switching to profile: {profile_name}", flush=True)
    # C3: валидация конфига ДО сноса интерфейса и ДО записи RUNTIME_CONF —
    # при невалидном/отсутствующем профиле текущий туннель и state целы.
    conf_text = validate_profile_conf(profile_name)
    previous_profile = state.active_profile
    bring_down_interface()
    conf_path = install_runtime_conf(conf_text)

    up_res = run_cmd(["awg-quick", "up", str(conf_path)], timeout=15)
    if up_res.returncode != 0:
        err = up_res.stderr.strip() or up_res.stdout.strip()
        state.healthy = False
        state.exit_ip = None
        state.exit_loc = None
        state.warp_status = None
        state.last_rtt_ms = None
        state.last_error = f"awg-quick up failed: {err}"
        # H1/H3: провал фиксируется и в кэше профиля (status="failed")
        stat = state.profile_stats.setdefault(profile_name, {})
        stat.update({
            "status": "failed",
            "exit_ip": None,
            "loc": None,
            "warp_status": None,
            "last_rtt_ms": None,
            "last_error": state.last_error,
            "last_checked": time.time(),
        })
        _mark_previous_inactive(previous_profile, profile_name)
        state.save_persisted()
        raise RuntimeError(state.last_error)

    run_cmd(["ip", "link", "set", "dev", VPN_IFACE, "mtu", str(VPN_MTU)], timeout=5)

    # M2: до PROBE_RETRIES попыток probe с backoff (1.5s/2.0s/3.0s) — первичный
    # handshake может занимать больше одной-двух секунд.
    probe: dict[str, Any] = {}
    for backoff in PROBE_BACKOFFS[:PROBE_RETRIES]:
        await asyncio.sleep(backoff)
        # H4: профиль передаётся в probe — WARP-гейт действует и здесь
        probe = await probe_tunnel(profile_name)
        if probe.get("ok"):
            break
        # Явный warp_off/warp_missing — ретраить бессмысленно, отказываем сразу (H4)
        ws = probe.get("warp_status")
        if ws is not None and ws not in WARP_STATUS_OK:
            break

    state.warp_status = probe.get("warp_status")
    stat = state.profile_stats.setdefault(profile_name, {})
    if probe.get("ok"):
        # H3: active_profile переключается ТОЛЬКО после успешного probe —
        # при провале /status не врёт о «активном» профиле
        state.active_profile = profile_name
        state.connected_since = time.time()
        state.consecutive_failures = 0
        state.healthy = True
        state.exit_ip = probe["exit_ip"]
        state.exit_loc = probe.get("loc")
        state.last_rtt_ms = probe["rtt_ms"]
        state.last_error = None
        stat.update({
            "status": "healthy",
            "exit_ip": state.exit_ip,
            "loc": state.exit_loc,
            "warp_status": state.warp_status,
            "last_rtt_ms": state.last_rtt_ms,
            "last_error": None,
            "last_checked": time.time(),
        })
    else:
        state.healthy = False
        state.exit_ip = None
        state.exit_loc = None
        state.last_rtt_ms = None
        state.last_error = probe.get("error")
        stat.update({
            "status": "degraded",
            "exit_ip": None,
            "loc": None,
            "warp_status": state.warp_status,
            "last_rtt_ms": None,
            "last_error": state.last_error,
            "last_checked": time.time(),
        })
        _mark_previous_inactive(previous_profile, profile_name)

    state.save_persisted()
    return {
        "profile": profile_name,
        "warp_class": warp_class(profile_name),
        "warp_status": state.warp_status,
        "healthy": state.healthy,
        "degraded": not state.healthy,
        "exit_ip": state.exit_ip,
        "loc": state.exit_loc,
        "rtt_ms": state.last_rtt_ms,
        "error": state.last_error,
    }


async def bring_up_profile(profile_name: str) -> Dict[str, Any]:
    """Публичная обёртка: весь цикл переключения под единым op_lock (H2)."""
    async with state.op_lock:
        return await _bring_up_profile_locked(profile_name)


async def rotate_to_next_profile() -> Dict[str, Any]:
    # H2: op_lock держится на ВЕСЬ цикл кандидатов — параллельные /rotate и /switch
    # не интерливингуются и не оставляют состояние в наполовину применённом виде.
    async with state.op_lock:
        # C1: в rotate допускаются только WARP-кандидаты. Тихого отката на no_WARP нет:
        # если WARP-профилей нет вовсе — честная ошибка (деградация видна в /health: 503).
        profiles = warp_candidates()
        if not profiles:
            raise RuntimeError(
                "No WARP-class profiles available in /etc/amnezia/profiles; "
                "refusing silent fallback to no_WARP"
            )

        if state.active_profile in profiles:
            idx = profiles.index(state.active_profile)
            ordered = profiles[idx + 1 :] + profiles[: idx + 1]
        else:
            ordered = profiles

        errors = []
        for candidate in ordered:
            try:
                res = await _bring_up_profile_locked(candidate)
                if res["healthy"]:
                    print(f"[vpn-gateway] rotated successfully to {candidate} (IP: {res['exit_ip']})", flush=True)
                    return res
                errors.append(f"{candidate}: {res.get('error')}")
            except Exception as e:
                errors.append(f"{candidate}: {e}")

    raise RuntimeError(f"All profiles failed during rotation: {'; '.join(errors)}")


def select_initial_profile() -> str | None:
    """C1/M1/M6: initial-выбор при старте/рестарте — только среди WARP-кандидатов.

    DEFAULT_PROFILE и восстановленный из state.json active_profile класса no_WARP
    игнорируются с явным WARN. None — WARP-профилей нет, стартовать не на что.
    """
    warp_only = warp_candidates()
    if not warp_only:
        return None
    for candidate, source in (
        (DEFAULT_PROFILE, "VPN_DEFAULT_PROFILE"),
        (state.active_profile, "persisted state"),
    ):
        if not candidate:
            continue
        if is_no_warp(candidate):
            print(
                f"[vpn-gateway] WARN: {source} указывает на no_WARP-профиль '{candidate}'; "
                "игнорирую (no_WARP запрещён для автовыбора)",
                flush=True,
            )
        elif candidate in warp_only:
            return candidate
        else:
            print(
                f"[vpn-gateway] WARN: профиль из {source} ('{candidate}') недоступен; игнорирую",
                flush=True,
            )
    return warp_only[0]


def apply_probe_result(probe: dict[str, Any]) -> bool:
    """Единая (H5) семантика сбоя для watchdog_loop и /check.

    Единичный сбой НЕ делает шлюз unhealthy — unhealthy выставляется только при
    consecutive_failures >= FAIL_THRESHOLD, и тогда требуется failover (возврат True).
    """
    state.warp_status = probe.get("warp_status")
    if probe["ok"]:
        state.healthy = True
        state.consecutive_failures = 0
        state.exit_ip = probe["exit_ip"]
        state.exit_loc = probe.get("loc") or state.exit_loc
        state.last_rtt_ms = probe["rtt_ms"]
        state.last_error = None
        return False

    state.consecutive_failures += 1
    state.last_error = probe.get("error")
    if state.consecutive_failures >= FAIL_THRESHOLD:
        state.healthy = False
        state.exit_ip = None
        state.exit_loc = None
        state.last_rtt_ms = None
        print(
            f"[vpn-gateway] ALERT: probe failed {state.consecutive_failures}/{FAIL_THRESHOLD} "
            f"on {state.active_profile}: {state.last_error}",
            flush=True,
        )
        return True

    print(
        f"[vpn-gateway] WARN: health probe failed ({state.consecutive_failures}/{FAIL_THRESHOLD}) "
        f"on {state.active_profile}: {state.last_error}",
        flush=True,
    )
    return False


async def watchdog_loop() -> None:
    await asyncio.sleep(3)
    # Первичный запуск при старте контейнера (C1: только WARP-кандидаты)
    initial = select_initial_profile()
    if initial is None:
        state.healthy = False
        state.last_error = "no WARP-class profiles available"
        print(
            "[vpn-gateway] ERROR: no WARP-class profiles in /etc/amnezia/profiles; "
            "gateway stays degraded (503 on /health), silent no_WARP fallback is refused",
            flush=True,
        )
    else:
        try:
            res = await bring_up_profile(initial)
            if not res["healthy"] and len(warp_candidates()) > 1:
                await rotate_to_next_profile()
        except Exception as e:
            print(f"[vpn-gateway] initial start error: {e}", flush=True)
            if len(warp_candidates()) > 1:
                try:
                    await rotate_to_next_profile()
                except Exception as rot_e:
                    print(f"[vpn-gateway] initial failover failed: {rot_e}", flush=True)

    # Бесконечный цикл мониторинга
    while True:
        await asyncio.sleep(CHECK_INTERVAL)
        if not state.active_profile:
            continue
        # H2: неблокирующий захват op_lock — не спорим с /switch, /rotate, /check
        # (замена TOCTOU-проверки state.lock.locked()).
        # wait_for(acquire(), timeout=0) ненадёжен (задача не успевает стартовать);
        # в однопоточном asyncio незаблокированный acquire не уступает управление,
        # поэтому между проверкой locked() и acquire() чужая задача не вклинится.
        if state.op_lock.locked():
            continue
        await state.op_lock.acquire()
        try:
            probe = await probe_tunnel(state.active_profile)
            need_failover = apply_probe_result(probe)
            state.save_persisted()
        finally:
            state.op_lock.release()
        if need_failover:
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
        "warp_status": state.warp_status,
        "warp_class": warp_class(state.active_profile),
        "tunnel": metrics,
        "total_profiles": len(list_available_profiles()),
    }


@app.get("/profiles", dependencies=[Depends(verify_auth)])
async def get_profiles():
    files = list_available_profiles()
    now = time.time()
    result = []
    for name in files:
        stat = state.profile_stats.get(name, {})
        status = stat.get("status", "untested")
        last_checked = stat.get("last_checked")
        # H3: «healthy», но запись старше 3 * CHECK_INTERVAL и профиль не активен —
        # кэш устарел (gateway_profiles больше не расходится с gateway_status)
        if (
            status == "healthy"
            and name != state.active_profile
            and last_checked
            and now - float(last_checked) > 3 * CHECK_INTERVAL
        ):
            status = "stale"
        result.append({
            "name": name,
            "active": name == state.active_profile,
            "warp_class": warp_class(name),
            "status": status,
            "exit_ip": stat.get("exit_ip"),
            "location": stat.get("loc"),
            "warp_status": stat.get("warp_status"),
            "last_rtt_ms": stat.get("last_rtt_ms"),
            "last_error": stat.get("last_error"),
            "last_checked": last_checked,
        })
    return {"profiles": result}


@app.post("/switch", dependencies=[Depends(verify_auth)])
async def switch_profile(req: SwitchRequest):
    # C2: AUDIT-лог каждого switch + policy-гейт no_WARP (по умолчанию запрещён).
    print(
        f"[vpn-gateway] AUDIT switch: profile={req.profile} allow_no_warp={req.allow_no_warp}",
        flush=True,
    )
    if is_no_warp(req.profile) and not req.allow_no_warp:
        raise HTTPException(
            status_code=403,
            detail=(
                f"Profile '{req.profile}' is no_WARP-class; switching to it requires "
                "the explicit operator decision allow_no_warp=true"
            ),
        )
    previous_profile = state.active_profile
    try:
        res = await bring_up_profile(req.profile)
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        # интерфейс уже снесён, цель недоступна — уходим в rollback ниже (H3)
        res = {"profile": req.profile, "healthy": False, "error": str(e)}

    if not res.get("healthy"):
        # H3: если целевой профиль оказался unreachable/degraded, а рабочий
        # предыдущий был — пробуем откатиться на него; результат явно в ответе.
        rolled_back = False
        restored_profile: str | None = None
        if previous_profile and previous_profile != req.profile:
            try:
                rb = await bring_up_profile(previous_profile)
                rolled_back = bool(rb.get("healthy"))
                restored_profile = previous_profile if rolled_back else None
            except Exception as rb_err:
                print(f"[vpn-gateway] ERROR: rollback to {previous_profile} failed: {rb_err}", flush=True)
        if not rolled_back and previous_profile:
            # Ни цель, ни rollback не поднялись — туннель точно не работает.
            # Сброшенный рабочий профиль — inactive, мёртвый профиль не
            # показываем активным в /status.
            _mark_previous_inactive(previous_profile, req.profile)
            state.active_profile = None
            state.healthy = False
            state.exit_ip = None
            state.save_persisted()
        res = {**res, "rolled_back": rolled_back, "restored_profile": restored_profile}
        raise HTTPException(status_code=503, detail=res)
    return res


@app.post("/rotate", dependencies=[Depends(verify_auth)])
async def rotate_profile():
    try:
        return await rotate_to_next_profile()
    except Exception as e:
        raise HTTPException(status_code=503, detail=str(e))


@app.post("/check", dependencies=[Depends(verify_auth)])
async def force_check():
    # H2: не гонимся со state, пока идёт переключение/ротация
    if state.op_lock.locked():
        raise HTTPException(status_code=409, detail="switch/rotate operation in progress")
    # незаблокированный acquire не уступает управление — гонки между проверкой и захватом нет
    await state.op_lock.acquire()
    try:
        probe = await probe_tunnel(state.active_profile)
        # H5: единая с watchdog семантика — единичный сбой не вешает шлюз в
        # «подвешенном» unhealthy; при FAIL_THRESHOLD запускаем тот же failover
        need_failover = apply_probe_result(probe)
        state.save_persisted()
    finally:
        state.op_lock.release()
    if need_failover:
        try:
            await rotate_to_next_profile()
        except Exception as e:
            raise HTTPException(
                status_code=503,
                detail={"probe": probe, "failover_error": str(e)},
            ) from e
    return probe
