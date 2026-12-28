#!/usr/bin/env python3
"""PR-10: Emergency Job / Workflow Abort (kill-switch).

Thread-safe реестр запущенных подпроцессов с привязкой к job_id:

  * API-поток (POST /jobs/<id>/abort) вызывает request_abort(job_id) +
    terminate_job_processes(job_id);
  * воркер задачи оборачивает исполнение в bind_job_context(job_id), а
    wrappers/common.run_process_soft_timeout регистрирует каждый Popen
    (pid, pgid) за текущим job_id и снимает запись в finally;
  * terminate_job_processes шлёт SIGTERM процессным группам, ждёт grace-окно
    и добивает выживших SIGKILL. ProcessLookupError/PermissionError
    игнорируются (гонки reaping'а допустимы).

Модуль намеренно не зависит от других модулей wrappers — common.py импортирует
его, обратная зависимость была бы циклической.
"""

from __future__ import annotations

import contextlib
import contextvars
import os
import signal
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Iterator

# Текущий job_id исполнения (contextvar: свой на поток/async-контекст).
current_job_id: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "scanner_current_job_id",
    default=None,
)


class JobAbortedError(RuntimeError):
    """Бросается, когда запуск подпроцесса отменён уже запрошенным abort."""


@dataclass
class _JobAbortState:
    """Состояние одной job-записи в реестре."""

    aborted: bool = False
    reason: str = ""
    requested_at: float | None = None
    # pid -> pgid (pgid может быть None, если ещё не удалось узнать)
    processes: dict[int, int | None] = field(default_factory=dict)


class AbortRegistry:
    """Thread-safe реестр abort-флагов и процессных групп по job_id."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, _JobAbortState] = {}

    def request_abort(self, job_id: str, reason: str = "") -> None:
        if not job_id:
            return
        with self._lock:
            state = self._jobs.setdefault(job_id, _JobAbortState())
            state.aborted = True
            state.reason = reason
            state.requested_at = time.time()

    def is_aborted(self, job_id: str | None = None) -> bool:
        if job_id is None:
            job_id = current_job_id.get()
        if not job_id:
            return False
        with self._lock:
            state = self._jobs.get(job_id)
            return bool(state and state.aborted)

    def register_process(self, pid: int, pgid: int | None = None, job_id: str | None = None) -> None:
        if job_id is None:
            job_id = current_job_id.get()
        if not job_id or pid <= 0:
            return
        with self._lock:
            state = self._jobs.setdefault(job_id, _JobAbortState())
            state.processes[int(pid)] = pgid

    def unregister_process(self, pid: int, job_id: str | None = None) -> None:
        if job_id is None:
            job_id = current_job_id.get()
        if not job_id:
            return
        with self._lock:
            state = self._jobs.get(job_id)
            if state is None:
                return
            state.processes.pop(int(pid), None)
            if not state.processes and not state.aborted:
                # Пустую запись без abort-флага не храним (не растём бесконечно).
                self._jobs.pop(job_id, None)

    def snapshot_processes(self, job_id: str) -> list[tuple[int, int | None]]:
        """Снимок (pid, pgid) под процессами job_id для внешнего terminate."""
        with self._lock:
            state = self._jobs.get(job_id)
            return list(state.processes.items()) if state else []

    def clear_job(self, job_id: str) -> None:
        with self._lock:
            self._jobs.pop(job_id, None)


# Синглтон на процесс API/воркера.
_REGISTRY = AbortRegistry()


# --------------------------------------------------
# Публичный API
# --------------------------------------------------


@contextlib.contextmanager
def bind_job_context(job_id: str) -> Iterator[None]:
    """Context manager: привязать текущий контекст исполнения к job_id."""
    token = current_job_id.set(job_id)
    try:
        yield
    finally:
        current_job_id.reset(token)


def get_current_job_id() -> str | None:
    """job_id текущего контекста исполнения или None."""
    return current_job_id.get()


def request_abort(job_id: str, reason: str = "") -> None:
    """Пометить job как запрошенную к отмене (идемпотентно)."""
    _REGISTRY.request_abort(job_id, reason)


def is_aborted(job_id: str | None = None) -> bool:
    """Запрошена ли отмена job_id (None — текущий контекст)."""
    return _REGISTRY.is_aborted(job_id)


def register_process(pid: int, pgid: int | None = None, job_id: str | None = None) -> None:
    """Зарегистрировать pid (и его процессную группу) за job."""
    _REGISTRY.register_process(pid, pgid, job_id)


def unregister_process(pid: int, job_id: str | None = None) -> None:
    """Снять pid из реестра job (процесс завершился сам)."""
    _REGISTRY.unregister_process(pid, job_id)


def clear_job(job_id: str) -> None:
    """Удалить состояние job из реестра (после терминального статуса)."""
    _REGISTRY.clear_job(job_id)


def _signal_proc(pid: int, pgid: int | None, sig: int) -> bool:
    """SIG* сначала процессной группе, фолбэк — одиночному pid.

    Возвращает True, если хотя бы один сигнал доставлен. Гонки reaping'а
    (ProcessLookupError/PermissionError) молча игнорируются.
    """
    delivered = False
    if pgid:
        try:
            os.killpg(pgid, sig)
            delivered = True
        except (ProcessLookupError, PermissionError, OSError):
            pass
    try:
        os.kill(pid, sig)
        delivered = True
    except (ProcessLookupError, PermissionError, OSError):
        pass
    return delivered


def _pid_alive(pid: int) -> bool:
    """os.kill(pid, 0)-проба: жив ли процесс (PermissionError = жив, но чужой)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except (PermissionError, OSError):
        return True
    return True


def terminate_job_processes(job_id: str, grace_seconds: float = 3.0) -> dict[str, Any]:
    """Убить все процессные группы, зарегистрированные за job_id.

    SIGTERM всей группе -> grace-окно (опрос каждые 0.05s через os.kill(pid, 0))
    -> SIGKILL выжившим. Возвращает {"signaled_pids": [...], "killed_pids": [...]}.
    """
    entries = _REGISTRY.snapshot_processes(job_id)
    signaled: list[int] = []
    killed: list[int] = []
    grace = max(0.0, float(grace_seconds))

    for pid, pgid in entries:
        if _signal_proc(pid, pgid, signal.SIGTERM):
            signaled.append(pid)

    survivors = [(pid, pgid) for pid, pgid in entries if _pid_alive(pid)]
    deadline = time.monotonic() + grace
    while survivors and time.monotonic() < deadline:
        time.sleep(0.05)
        survivors = [(pid, pgid) for pid, pgid in survivors if _pid_alive(pid)]

    for pid, pgid in survivors:
        _signal_proc(pid, pgid, signal.SIGKILL)
        killed.append(pid)

    return {"signaled_pids": signaled, "killed_pids": killed}
