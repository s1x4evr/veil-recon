#!/usr/bin/env python3
"""Global execution limits for scanner tools with safe stale lock recovery."""

from __future__ import annotations

from contextlib import contextmanager
import errno
import fcntl
import os
from pathlib import Path
import signal
import time

from .common import BASE_DIR


class ExecutionLimitError(Exception):
    """Raised when a global execution limit is exceeded."""


MAX_CONCURRENT_PROCESSES = 1
LOCK_DIR = BASE_DIR / "locks"
LOCK_FILE = LOCK_DIR / "execution.lock"
DEFAULT_LOCK_TTL = 120.0

# Batch 11 (F1-2): grace-окно на завершение процесса после SIGTERM и шаг опроса
# живости держателя лока перед повторной попыткой flock.
STALE_LOCK_GRACE_SECONDS = 2.0
STALE_LOCK_POLL_SECONDS = 0.05

# Batch 11 (F1-2): узкий список признаков именно процесса сканера/воркера.
# Голое подстроке "python" здесь места нет: при переиспользовании PID посторонний
# интерпретатор не должен получать SIGTERM.
SCANNER_CMDLINE_MARKERS = (
    "scanner_mcp",
    "api.server",
    "api/server",
    "wrappers",
    "scanner",
    "job_file",  # inline async-воркеры (tools/nmap.py WORKER_TEMPLATE и др.)
    "update_status",  # ...
)


def _ensure_lock_dir() -> None:
    LOCK_DIR.mkdir(parents=True, exist_ok=True)


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError as exc:
        return exc.errno == errno.EPERM


def _is_scanner_process(pid: int) -> bool:
    """Verify via /proc that PID belongs to a scanner/worker process.

    Batch 11 (F1-2): матчится только cmdline с явными признаками сканера
    (scanner/scanner_mcp/wrappers/api.server или inline-воркер с job_file),
    а не любая python-команда — при переиспользовании PID посторонний процесс
    не получает SIGTERM.
    """
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    try:
        if not cmdline_path.is_file():
            return False
        raw = cmdline_path.read_bytes().decode("utf-8", errors="ignore").lower()
        return any(marker in raw for marker in SCANNER_CMDLINE_MARKERS)
    except OSError:
        return False


def _check_and_break_stale_lock() -> bool:
    """Decide whether retrying flock on the same lock inode can now succeed.

    Batch 11 (F1-2): файл лока больше НИКОГДА не удаляется. unlink разрывает
    inode: старый держатель остаётся с flock на удалённом inode, а новый
    процесс «захватывает» другой — два владельца у одного lock-файла. Вместо
    этого мы либо ждём смерти держателя (flock освобождается ядром
    автоматически при выходе процесса), либо отказываемся (вернуть False).
    Вызывающий код после True повторает flock на том же inode.
    """
    if not LOCK_FILE.exists():
        return False

    try:
        content = LOCK_FILE.read_text(encoding="utf-8").strip()
        if not content or ":" not in content:
            # Держателя не опознать (файл ещё не заполнен или повреждён):
            # ничего не рвём — повторная попытка flock безопасна по определению
            # (если держателя нет, flock пройдёт; если есть — ExecutionLimitError).
            return False

        parts = content.split(":", 1)
        lock_pid = int(parts[0])
        expires_at = float(parts[1])
    except (OSError, ValueError):
        return False

    # 1. Держателя в ОС уже нет — flock на этом inode автоматически освобождён.
    if not _is_pid_alive(lock_pid):
        return True

    # 2. Никогда не «ломем» лока сами себе.
    if lock_pid == os.getpid():
        return False

    # 3. TTL истёк → SIGTERM только подтверждённому процессу сканера/воркера,
    #    затем короткий цикл ожидания его смерти перед повторной попыткой.
    if time.time() > expires_at and _is_scanner_process(lock_pid):
        try:
            os.kill(lock_pid, signal.SIGTERM)
        except OSError:
            return not _is_pid_alive(lock_pid)

        deadline = time.monotonic() + STALE_LOCK_GRACE_SECONDS
        while time.monotonic() < deadline:
            if not _is_pid_alive(lock_pid):
                return True
            time.sleep(STALE_LOCK_POLL_SECONDS)
        # Держатель всё ещё жив: inode не трогаем, повторять futile.
        return False

    return False


def _acquire(lock_file, ttl: float = DEFAULT_LOCK_TTL) -> None:
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        if _check_and_break_stale_lock():
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ExecutionLimitError("Another scanner process is already running") from exc
        else:
            raise ExecutionLimitError("Another scanner process is already running") from exc

    try:
        lock_file.seek(0)
        lock_file.truncate()
        lock_file.write(f"{os.getpid()}:{time.time() + ttl}\n")
        lock_file.flush()
    except Exception:
        pass


def _release(lock_file) -> None:
    try:
        lock_file.seek(0)
        lock_file.truncate()
        lock_file.flush()
    except Exception:
        pass
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        finally:
            lock_file.close()


@contextmanager
def execution_slot(ttl: float = DEFAULT_LOCK_TTL):
    _ensure_lock_dir()
    lock_file = LOCK_FILE.open("a+", encoding="utf-8")
    try:
        _acquire(lock_file, ttl=ttl)
    except Exception:
        lock_file.close()
        raise

    try:
        yield
    finally:
        _release(lock_file)


def is_execution_busy() -> bool:
    _ensure_lock_dir()
    lock_file = LOCK_FILE.open("a+", encoding="utf-8")
    try:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        else:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
            return False
    finally:
        lock_file.close()


def acquire_execution_slot(ttl: float = DEFAULT_LOCK_TTL):
    _ensure_lock_dir()
    lock_file = LOCK_FILE.open("a+", encoding="utf-8")
    try:
        _acquire(lock_file, ttl=ttl)
    except Exception:
        lock_file.close()
        raise
    return lock_file


def release_execution_slot(lock_file) -> None:
    if lock_file is not None:
        _release(lock_file)
