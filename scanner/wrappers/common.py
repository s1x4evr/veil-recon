#!/usr/bin/env python3

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from wrappers import abort


BASE_DIR = Path(
    os.getenv(
        "SCANNER_DATA_DIR",
        Path(__file__).resolve().parents[1],
    )
)

# v1.2.6 (D-0): релизный артефакт. В контейнере VERSION копируется в
# /opt/scanner/VERSION (Dockerfile), локально — лежит рядом с пакетом.
# Единственный источник правды о номере релиза; API/MCP читают только его.
VERSION_FILE = Path(__file__).resolve().parents[1] / "VERSION"
FALLBACK_RELEASE = "1.2.6"


def get_release_version() -> str:
    """v1.2.6 (D-0): номер релиза veil-recon из scanner/VERSION.

    Fail-safe: отсутствующий/битый файл не роняет ни /health, ни MCP —
    отдаётся FALLBACK_RELEASE. Первая строка, без пробелов.
    """
    try:
        text = VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return FALLBACK_RELEASE
    for line in text.splitlines():
        candidate = line.strip()
        if candidate:
            return candidate
    return FALLBACK_RELEASE


LOG_DIR = BASE_DIR / "logs"
LOG_FILE = LOG_DIR / "audit.jsonl"

AUDIT_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_HTTP_BYTES = 1024 * 1024  # 1 MB

# Batch 16 (PR-5): жёсткий лимит stdout/stderr, удерживаемого в памяти раннером
# мягкого таймаута — буйный поток не должен съесть ОЗУ сканера.
SOFT_RUNNER_DEFAULT_BUFFER_BYTES = 8 * 1024 * 1024


def now() -> str:
    """Current UTC timestamp."""
    return datetime.now(timezone.utc).isoformat()


def ensure_log_dir() -> None:
    """Create log directory if missing."""
    LOG_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )


def _rotate_log_if_needed() -> None:
    """Rotate audit.jsonl -> audit.jsonl.1 when the size cap is hit."""
    try:
        if LOG_FILE.exists() and LOG_FILE.stat().st_size > AUDIT_MAX_BYTES:
            backup = LOG_FILE.with_suffix(LOG_FILE.suffix + ".1")
            if backup.exists():
                backup.unlink()
            LOG_FILE.rename(backup)
    except OSError:
        pass


def audit(event: dict) -> None:
    """Append event to audit log."""
    ensure_log_dir()
    _rotate_log_if_needed()

    event["time"] = now()

    with LOG_FILE.open(
        "a",
        encoding="utf-8",
    ) as f:
        f.write(
            json.dumps(
                event,
                ensure_ascii=False,
            )
            + "\n"
        )


def atomic_write_json(target_path: str | Path, payload: dict) -> None:
    """Atomically write a JSON dictionary to disk via mkstemp + fsync + os.replace."""
    target = str(target_path)
    parent_dir = os.path.dirname(target) or "."
    try:
        os.makedirs(parent_dir, exist_ok=True)
    except OSError as exc:
        # Понятная ошибка вместо голого OSError от makedirs: вызывающий модуль
        # оборачивает её в свой статус-ответ.
        raise OSError(f"Cannot create directory {parent_dir!r}: {exc}") from exc
    fd, tmp_path = tempfile.mkstemp(prefix=".job_", suffix=".tmp", dir=parent_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_f:
            json.dump(payload, tmp_f, indent=2, ensure_ascii=False)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def read_limited_response(resp, max_bytes: int = DEFAULT_MAX_HTTP_BYTES) -> bytes:
    """Read HTTP response stream up to max_bytes and fail fast on oversized payloads."""
    raw = resp.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(f"Upstream HTTP response exceeded maximum size ({max_bytes} bytes)")
    return raw


def has_global_ipv6() -> bool:
    """EP-01: True если у контейнера есть непетлевой (global) IPv6-адрес.

    Без него любой IPv6-pin даёт мгновенный «Couldn't connect after 0 ms»,
    который в отчётах выглядит как «сервис лежит».
    """
    try:
        with open("/proc/net/if_inet6", "r", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                # Формат /proc/net/if_inet6 (kernel addrconf.c): if_inet6_index,
                # address, prefix_len, scope, flags, ifname — первое поле это
                # индекс интерфейса, а не адрес (Batch 20A P1.4: scope — parts[3],
                # parts[2] — длина префикса, напр. "40" для /64).
                if len(parts) >= 5 and parts[3] == "00":
                    return True
    except OSError:
        return False
    return False


def order_pins(public_ips: list[str]) -> list[str]:
    """EP-01: IPv4 первыми — IPv6-pin при отсутствии IPv6-egress даёт
    мгновенный «Couldn't connect», поэтому он всегда идёт последним."""
    v4 = [ip for ip in public_ips if ipaddress.ip_address(ip).version == 4]
    v6 = [ip for ip in public_ips if ipaddress.ip_address(ip).version == 6]
    return v4 + v6


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HA-03: HTTPS-соединение, у которого TLS-идентичность и TCP-адрес разделены.

    Классический IP-pinning через URL с IP-литералом ломает SNI: http.client
    берёт server_hostname из host (то есть из IP), а при check_hostname=False
    передаёт None вовсе. Узел с обязательным SNI (Caddy, nginx virtual host)
    на handshake без SNI отвечает TLSV1_ALERT_INTERNAL_ERROR, и инструмент
    теряет весь контент.

    Здесь host остаётся настоящим именем хоста: SNI отправляется явно,
    сертификат сверяется с именем (а не с IP), а TCP-connect выполняется строго
    на заранее валидированный pinned IP. SNI сохраняется и на insecure-проходе
    (HA-02), иначе self-signed узел с обязательным SNI остаётся недостижимым.
    """

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        context: ssl.SSLContext | None = None,
        **kwargs,
    ) -> None:
        self._pinned_context = context if context is not None else ssl.create_default_context()
        super().__init__(host, port, context=self._pinned_context, **kwargs)
        # SSRF-guard: connect выполняется только на IP-литерал — повторного DNS
        # резолвинга на этапе соединения не происходит (DNS rebinding закрыт).
        self.pinned_ip = str(ipaddress.ip_address(pinned_ip))

    # typeshed не раскрывает source_address у базового класса; аннотация без
    # присваивания рантайм не меняет — значение ставит HTTPConnection.__init__.
    source_address: tuple[str, int] | None

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        # Прокси/CONNECT для pinned-запросов не используется: egress — это
        # туннель vpn-gate, а не HTTP-прокси.
        self.sock = self._pinned_context.wrap_socket(self.sock, server_hostname=self.host)


def success(
    data=None,
    code: str | None = None,
) -> dict:
    """Successful tool result."""
    return {
        "status": "success",
        "data": data,
        "error": None,
        "code": code,
    }


def failure(
    message: str,
    code: str = "tool_error",
) -> dict:
    """Failed tool result."""
    return {
        "status": "error",
        "data": None,
        "error": message,
        "code": code,
    }


# ============================================================
# Batch 16 (PR-5): раннер мягкого таймаута (soft_timeout + grace)
# ============================================================


def resolve_soft_timeout(
    timeout: float,
    soft_timeout: float | None = None,
    grace_seconds: float | None = None,
) -> tuple[float, float]:
    """Вернуть (soft_timeout, grace), удовлетворяющие инвариантам Batch 16.

    Инварианты:
      * 0 < soft <= timeout и soft + grace <= timeout (запас TTL execution.lock
        в wrappers/limits.py = effective_timeout + 15s перекрывает весь цикл);
      * если soft/grace не заданы явно (policy.yaml) — безопасный расчёт:
        grace = min(10, max(2, timeout * 0.1)) при timeout >= 15, иначе без
        разрыва (soft == timeout, grace == 0 — жёсткий таймаут как раньше);
      * явные значения из конфига зажимаются под effective timeout: если
        soft_timeout >= timeout, берётся timeout - дефолтный grace (разрыв
        сохраняется), а при timeout < 15 soft == timeout и grace == 0.
    """
    timeout = max(0.1, float(timeout))
    default_grace = min(10.0, max(2.0, timeout * 0.1)) if timeout >= 15.0 else 0.0

    grace = default_grace if grace_seconds is None else max(0.0, float(grace_seconds))
    if soft_timeout is None:
        soft = timeout - default_grace
    else:
        soft = min(float(soft_timeout), timeout - default_grace)

    if soft <= 0.0 or soft >= timeout:
        # Короткий таймаут или невалидный конфиг: разрыва нет — жёсткий дедлайн.
        soft = timeout
        grace = 0.0

    if soft + grace > timeout:
        grace = max(0.0, timeout - soft)

    return soft, grace


def _terminate_process_group(proc: "subprocess.Popen", sig: int) -> None:
    """Отправить сигнал всей группе процессов (proc запущен со start_new_session).

    Fallback на одиночный PID — на случай, если группа ужемертва/недоступна.
    """
    try:
        os.killpg(os.getpgid(proc.pid), sig)
        return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        proc.send_signal(sig)
    except Exception:
        pass


def run_process_soft_timeout(
    cmd: list,
    timeout: float,
    soft_timeout: float | None = None,
    grace_seconds: float | None = None,
    input_text: str | None = None,
    max_buffer_bytes: int = SOFT_RUNNER_DEFAULT_BUFFER_BYTES,
    cwd: str | None = None,
    env: dict | None = None,
) -> dict:
    """Запуск подпроцесса с мягким таймаутом; НИКОГДА не бросает TimeoutExpired.

    Механика (Batch 16 / PR-5):
      1. Popen(start_new_session=True) — отдельная процессная группа.
      2. Инкрементальное чтение stdout/stderr потоками-дриенами с жёстким
         лимитом буфера в памяти (переполнение -> truncated=True, данные
         продолжаем сливать, ОЗУ не растёт).
      3. По истечении soft_timeout — SIGTERM всей группе (os.killpg), дальше
         grace-окно: дриены продолжают дочитывать буфер, пока процесс сбрасывает
         данные после сигнала.
      4. Не завершился за grace — SIGKILL группе + обязательный proc.wait()
         (без зомби) на любом пути исполнения (включая finally).

    Возврат: {returncode, stdout, stderr, timed_out, soft_timed_out,
    terminated_by (None|"SIGTERM"|"SIGKILL"), elapsed_seconds, truncated}.
    """
    soft, grace = resolve_soft_timeout(timeout, soft_timeout, grace_seconds)
    start = time.monotonic()

    # PR-10 (kill-switch): если для текущего job уже запрошен abort — не
    # стартуем процесс вообще. JobAbortedError поднимется вверх, а api/jobs.py
    # сохранит статус "aborted" (не перезапишет на "error").
    job_id = abort.get_current_job_id()
    if job_id is not None and abort.is_aborted(job_id):
        raise abort.JobAbortedError(f"Job {job_id} aborted before process start")

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        cwd=cwd,
        env=env,
    )

    # PR-10: регистрируем (pid, pgid) за job, чтобы terminate_job_processes
    # мог достать группу; снимаем запись в finally ниже.
    registered_pid: int | None = None
    if job_id is not None:
        try:
            proc_pgid: int | None = os.getpgid(proc.pid)
        except OSError:
            proc_pgid = None
        abort.register_process(proc.pid, pgid=proc_pgid, job_id=job_id)
        registered_pid = proc.pid

    bufs = {"stdout": bytearray(), "stderr": bytearray()}
    state = {"truncated": False}

    def _drain(stream, key: str) -> None:
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                room = max_buffer_bytes - len(bufs[key])
                if room > 0:
                    bufs[key].extend(chunk[:room])
                if len(chunk) > room:
                    state["truncated"] = True
        except (OSError, ValueError):
            pass

    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, "stdout"), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for t in readers:
        t.start()

    if input_text is not None and proc.stdin is not None:
        try:
            proc.stdin.write(input_text.encode("utf-8"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        try:
            proc.stdin.close()
        except Exception:
            pass

    soft_timed_out = False
    terminated_by: str | None = None
    try:
        # Фаза 1: штатное исполнение до мягкого дедлайна.
        while proc.poll() is None and (time.monotonic() - start) < soft:
            time.sleep(0.05)

        # Фаза 2: мягкий дедлайн — SIGTERM группе, дочитываем буфер в grace-окне.
        if proc.poll() is None and (time.monotonic() - start) >= soft:
            soft_timed_out = True
            terminated_by = "SIGTERM"
            _terminate_process_group(proc, signal.SIGTERM)

        if proc.poll() is None:
            # Дедлайн grace-окна отсчитывается от start, а не от absolute monotonic.
            try:
                proc.wait(timeout=max(0.05, start + soft + grace - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass

        # Фаза 3: процесс игнорирует SIGTERM — добиваем и ОБЯЗАТЕЛЬНО reap'им.
        if proc.poll() is None:
            terminated_by = "SIGKILL"
            _terminate_process_group(proc, signal.SIGKILL)
            proc.wait()
    finally:
        if registered_pid is not None:
            abort.unregister_process(registered_pid, job_id=job_id)
        if proc.poll() is None:
            _terminate_process_group(proc, signal.SIGKILL)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        for t in readers:
            t.join(timeout=1.0)
        for stream in (proc.stdout, proc.stderr, getattr(proc, "stdin", None)):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass

    return {
        "pid": proc.pid,
        "returncode": proc.returncode,
        "stdout": bufs["stdout"].decode("utf-8", errors="replace"),
        "stderr": bufs["stderr"].decode("utf-8", errors="replace"),
        "timed_out": soft_timed_out,
        "soft_timed_out": soft_timed_out,
        "terminated_by": terminated_by,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "truncated": state["truncated"],
    }


# Компактная самодостаточная копия run_process_soft_timeout для standalone-воркеров
# (tools/*_worker запускаются через `python -c` и не имеют доступа к пакету
# wrappers). Держать семантически синхронной с раннером выше; поведение
# сверяется тестом test_batch16.test_soft_runner_snippet_matches_runner.
SOFT_RUNNER_SNIPPET = r"""
import os as _os
import signal as _signal
import subprocess as _subprocess
import threading as _threading
import time as _time


def _resolve_soft(timeout, soft_timeout=None, grace_seconds=None):
    timeout = max(0.1, float(timeout))
    default_grace = min(10.0, max(2.0, timeout * 0.1)) if timeout >= 15.0 else 0.0
    grace = default_grace if grace_seconds is None else max(0.0, float(grace_seconds))
    soft = timeout - default_grace if soft_timeout is None else min(float(soft_timeout), timeout - default_grace)
    if soft <= 0.0 or soft >= timeout:
        soft, grace = timeout, 0.0
    if soft + grace > timeout:
        grace = max(0.0, timeout - soft)
    return soft, grace


def _run_soft(cmd, timeout, soft_timeout=None, grace_seconds=None, input_text=None, max_buffer_bytes=8388608):
    soft, grace = _resolve_soft(timeout, soft_timeout, grace_seconds)
    start = _time.monotonic()
    proc = _subprocess.Popen(
        cmd,
        stdin=_subprocess.PIPE if input_text is not None else _subprocess.DEVNULL,
        stdout=_subprocess.PIPE,
        stderr=_subprocess.PIPE,
        start_new_session=True,
    )
    bufs = {"stdout": bytearray(), "stderr": bytearray()}
    state = {"truncated": False}

    def _drain(stream, key):
        try:
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    break
                room = max_buffer_bytes - len(bufs[key])
                if room > 0:
                    bufs[key].extend(chunk[:room])
                if len(chunk) > room:
                    state["truncated"] = True
        except (OSError, ValueError):
            pass

    readers = [
        _threading.Thread(target=_drain, args=(proc.stdout, "stdout"), daemon=True),
        _threading.Thread(target=_drain, args=(proc.stderr, "stderr"), daemon=True),
    ]
    for t in readers:
        t.start()
    if input_text is not None:
        try:
            proc.stdin.write(input_text.encode("utf-8"))
            proc.stdin.flush()
        except Exception:
            pass
        try:
            proc.stdin.close()
        except Exception:
            pass

    soft_timed_out = False
    terminated_by = None
    try:
        while proc.poll() is None and (_time.monotonic() - start) < soft:
            _time.sleep(0.05)
        if proc.poll() is None and (_time.monotonic() - start) >= soft:
            soft_timed_out = True
            terminated_by = "SIGTERM"
            try:
                _os.killpg(_os.getpgid(proc.pid), _signal.SIGTERM)
            except OSError:
                pass
        if proc.poll() is None:
            try:
                proc.wait(timeout=max(0.05, start + soft + grace - _time.monotonic()))
            except _subprocess.TimeoutExpired:
                pass
        if proc.poll() is None:
            terminated_by = "SIGKILL"
            try:
                _os.killpg(_os.getpgid(proc.pid), _signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
    finally:
        if proc.poll() is None:
            try:
                _os.killpg(_os.getpgid(proc.pid), _signal.SIGKILL)
            except OSError:
                pass
            try:
                proc.wait(timeout=5)
            except Exception:
                pass
        for t in readers:
            t.join(timeout=1.0)

    return {
        "pid": proc.pid,
        "returncode": proc.returncode,
        "stdout": bufs["stdout"].decode("utf-8", errors="replace"),
        "stderr": bufs["stderr"].decode("utf-8", errors="replace"),
        "timed_out": soft_timed_out,
        "soft_timed_out": soft_timed_out,
        "terminated_by": terminated_by,
        "elapsed_seconds": round(_time.monotonic() - start, 3),
        "truncated": state["truncated"],
    }
"""


def timed(func):
    """Add execution time measurement."""

    @wraps(func)
    def wrapper(*args, **kwargs):
        start = time.time()

        result = func(
            *args,
            **kwargs,
        )

        if not isinstance(result, dict):
            result = {
                "status": "success",
                "data": result,
            }

        result["execution_time"] = round(
            time.time() - start,
            3,
        )

        return result

    return wrapper
