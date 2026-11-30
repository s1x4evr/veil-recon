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
    """Verify via /proc that PID still belongs to a Python/scanner process."""
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    try:
        if not cmdline_path.is_file():
            return False
        raw = cmdline_path.read_bytes().decode("utf-8", errors="ignore").lower()
        return any(token in raw for token in ("python", "scanner", "uvicorn", "gunicorn"))
    except Exception:
        return False


def _check_and_break_stale_lock() -> bool:
    """Check whether lock owner is dead or lock TTL expired, and recover safely."""
    if not LOCK_FILE.exists():
        return False

    try:
        content = LOCK_FILE.read_text(encoding="utf-8").strip()
        if not content or ":" not in content:
            LOCK_FILE.unlink(missing_ok=True)
            return True

        parts = content.split(":", 1)
        lock_pid = int(parts[0])
        expires_at = float(parts[1])
        now = time.time()

        # 1. Process no longer exists in OS -> safe to remove stale lock file
        if not _is_pid_alive(lock_pid):
            LOCK_FILE.unlink(missing_ok=True)
            return True

        # 2. Lock TTL expired -> only send graceful SIGTERM if PID is a worker (never self)
        if now > expires_at:
            if lock_pid != os.getpid() and _is_scanner_process(lock_pid):
                try:
                    os.kill(lock_pid, signal.SIGTERM)
                    time.sleep(0.2)
                except OSError:
                    pass
            LOCK_FILE.unlink(missing_ok=True)
            return True

    except Exception:
        LOCK_FILE.unlink(missing_ok=True)
        return True

    return False


def _acquire(lock_file, ttl: float = DEFAULT_LOCK_TTL) -> None:
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        if _check_and_break_stale_lock():
            try:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ExecutionLimitError(
                    "Another scanner process is already running"
                ) from exc
        else:
            raise ExecutionLimitError(
                "Another scanner process is already running"
            ) from exc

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