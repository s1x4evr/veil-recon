#!/usr/bin/env python3

"""
Asynchronous scanner job manager.
"""

from __future__ import annotations

import json
import shutil
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from queue import Full, Queue
from threading import Event, Lock, Thread
from typing import Any
from uuid import uuid4

from wrappers.abort import (
    bind_job_context,
    clear_job,
    is_aborted,
    request_abort,
    terminate_job_processes,
)
from wrappers.common import BASE_DIR, atomic_write_json
from wrappers.executor import execute, sanitize_args


MAX_QUEUE_SIZE = 8

JOB_RETENTION_SECONDS = 3600

RETENTION_SWEEP_INTERVAL_SECONDS = 300

# Статусы фоновых job-файлов (пишут tools/*_worker, читают tools/*_status.py).
# Живые job-файлы retention не трогает никогда — иначе sweep убивает ещё не
# завершившийся скан (nmap/naabu/subfinder) просто по старому mtime.
ACTIVE_JOB_STATUSES = ("queued", "starting", "running")


# PR-10: "aborted" — терминальный статус kill-switch'а; добавлен и в
# TERMINAL_JOB_STATUSES, чтобы retention-свип корректно чистил .json-файлы.
TERMINAL_JOB_STATUSES = ("finished", "partial", "error", "success", "aborted")

# PR-10: статусы, из которых abort() уже ничего не переключит.
FINISHED_JOB_STATUSES = ("completed", "failed", "aborted", "success", "error", "partial")


@dataclass
class Job:
    job_id: str
    tool: str
    # Batch 20B (P2.5): tuple сохраняется как есть — tools/curl.validate()
    # возвращает tuple с нормализованным target; Unconditional list() в submit()
    # превращал его обратно в list, и повторная валидация в _run_job
    # (pre_validated) получала уже не тот тип.
    args: list[Any] | tuple[Any, ...]

    timeout: int | None = None

    status: str = "queued"

    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    started_at: str | None = None
    finished_at: str | None = None

    # PR-10: причина отмены / человекочитаемая ошибка терминального статуса.
    error: str | None = None

    result: dict[str, Any] | None = None


class JobManager:
    """
    Process-local asynchronous job manager.

    Exactly one worker executes jobs at a time.
    """

    def __init__(
        self,
        max_queue_size: int = MAX_QUEUE_SIZE,
        retention_seconds: int = JOB_RETENTION_SECONDS,
    ):
        self.queue: Queue[str] = Queue(maxsize=max_queue_size)

        self.jobs: dict[str, Job] = {}

        self.lock = Lock()

        self.retention_seconds = retention_seconds

        self.worker = Thread(
            target=self._worker_loop,
            name="scanner-job-worker",
            daemon=True,
        )

        self.worker.start()

        self._stop_retention = Event()

        self.retention_worker = Thread(
            target=self._retention_loop,
            name="scanner-retention-worker",
            daemon=True,
        )

        self.retention_worker.start()

    # --------------------------------------------------
    # Retention
    # --------------------------------------------------

    def _retention_loop(self) -> None:
        """Periodically drop finished jobs older than the retention window."""

        while not self._stop_retention.wait(RETENTION_SWEEP_INTERVAL_SECONDS):
            try:
                self._sweep_finished_jobs()
            except Exception:
                pass

    def _sweep_finished_jobs(self) -> int:
        now = time.time()
        cutoff = now - self.retention_seconds
        dropped = 0

        with self.lock:
            for job_id in list(self.jobs.keys()):
                job = self.jobs[job_id]

                if job.status in ACTIVE_JOB_STATUSES:
                    continue

                if job.finished_at is None:
                    continue

                try:
                    finished_ts = datetime.fromisoformat(job.finished_at).timestamp()
                except (TypeError, ValueError):
                    continue

                if finished_ts < cutoff:
                    self.jobs.pop(job_id, None)
                    dropped += 1

        # Sweep expired background worker JSON and paired/orphan artifacts on disk
        jobs_dir = BASE_DIR / "jobs"
        if jobs_dir.is_dir():
            for job_file in jobs_dir.glob("*.json"):
                try:
                    mtime = job_file.stat().st_mtime
                    if mtime >= cutoff:
                        continue
                    with job_file.open("r", encoding="utf-8") as f:
                        meta = json.load(f)
                    if not isinstance(meta, dict):
                        # Batch 20B (P2.5): *_testssl.json — массив результатов
                        # без поля status; раньше `continue` оставлял такие
                        # файлы насовсем. mtime уже < cutoff (см. выше).
                        job_file.unlink(missing_ok=True)
                        dropped += 1
                        continue
                    status = str(meta.get("status", ""))

                    # queued/starting/running — не удаляем независимо от mtime:
                    # воркер может жить дольше окна retention.
                    if status in ACTIVE_JOB_STATUSES:
                        continue

                    end_time = meta.get("end_time")
                    should_remove = (
                        status in TERMINAL_JOB_STATUSES and (end_time is None or float(end_time) < cutoff)
                    ) or mtime < (now - max(self.retention_seconds * 2, 7200))

                    if should_remove:
                        job_file.unlink(missing_ok=True)
                        job_file.with_suffix(".out").unlink(missing_ok=True)
                        dropped += 1
                except Exception:
                    continue

            for out_file in jobs_dir.glob("*.out"):
                try:
                    if not out_file.with_suffix(".json").exists() and out_file.stat().st_mtime < cutoff:
                        out_file.unlink(missing_ok=True)
                        dropped += 1
                except Exception:
                    continue

            for extra in list(jobs_dir.glob("*.results.txt")) + list(jobs_dir.glob(".job_*.tmp")):
                try:
                    if extra.stat().st_mtime < cutoff:
                        extra.unlink(missing_ok=True)
                        dropped += 1
                except Exception:
                    continue

        # Batch 20B (P2.5): nuclei-projects живут вне jobs/ (см. NUCLEI_PROJECT_DIR
        # в tools/nuclei_audit.py) и retention-свипом не очищались — каталоги
        # проектов накапливалисьbesконечно. Удаляем каталоги старше cutoff,
        # если нет живого job-файла <job_id>.json.
        projects_dir = BASE_DIR / "nuclei-projects"
        if projects_dir.is_dir():
            for project_dir in projects_dir.iterdir():
                try:
                    if not project_dir.is_dir() or project_dir.stat().st_mtime >= cutoff:
                        continue
                    job_file = BASE_DIR / "jobs" / f"{project_dir.name}.json"
                    if job_file.exists():
                        meta = json.loads(job_file.read_text(encoding="utf-8"))
                        if isinstance(meta, dict) and str(meta.get("status", "")) in ACTIVE_JOB_STATUSES:
                            continue
                    shutil.rmtree(project_dir)
                    dropped += 1
                except Exception:
                    continue

        return dropped

    # --------------------------------------------------
    # Helpers
    # --------------------------------------------------

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def _job_file(job_id: str):
        return BASE_DIR / "jobs" / f"{job_id}.json"

    def _persist(self, job: Job) -> None:
        """JR-02: job-файл пишется сразу при submit.

        Пока состояние жило только в памяти процесса API, любой GET /jobs/<id>
        между submit() и началом воркера (и любой запрос после рестарта
        контейнера) отдавал «Job not found», а агент терял результат дорогого
        скана. Пароль в args не попадает: файл пишется через sanitize_args.
        """
        try:
            atomic_write_json(
                self._job_file(job.job_id),
                self.serialize(job),
            )
        except OSError:
            # Персистентность — не причина ронять очередь.
            pass

    # --------------------------------------------------
    # Submit
    # --------------------------------------------------

    def submit(
        self,
        tool: str,
        args: list[Any] | tuple[Any, ...],
        timeout: int | None = None,
    ) -> Job:

        job = Job(
            job_id=str(uuid4()),
            tool=tool,
            # Batch 20B (P2.5): tuple из validate() сохраняем как tuple —
            # см. комментарий к Job.args.
            args=args if isinstance(args, tuple) else list(args),
            timeout=timeout,
        )

        with self.lock:
            self.jobs[job.job_id] = job

        # Batch 11 (F1-4): сначала persist, затем enqueue. Иначе воркер мог
        # забрать job_id из очереди и записать состояние раньше, чем submit()
        # успел создать job-файл: GET /jobs/<id> между enqueue и persist
        # отдавал бы «Job not found» для уже принятого job.
        self._persist(job)

        try:
            self.queue.put_nowait(job.job_id)

        except Full as exc:
            with self.lock:
                self.jobs.pop(
                    job.job_id,
                    None,
                )
            # Очередь полна — job не принят: убираем уже записанный job-файл,
            # чтобы retention не чистил осиротевший артефакт, а GET /jobs/<id>
            # не находил несуществующую задачу.
            try:
                self._job_file(job.job_id).unlink(missing_ok=True)
            except OSError:
                pass

            raise RuntimeError(
                "Scanner job queue is full "
                f"(capacity {self.queue.maxsize}). Retry after a running job "
                "finishes; job_status of an already accepted job still works."
            ) from exc

        return job

    # --------------------------------------------------
    # Get
    # --------------------------------------------------

    def get(
        self,
        job_id: str,
    ) -> Job | None:

        with self.lock:
            return self.jobs.get(job_id)

    # --------------------------------------------------
    # Serialization
    # --------------------------------------------------

    @staticmethod
    def serialize(
        job: Job,
    ) -> dict[str, Any]:

        return {
            "job_id": job.job_id,
            "tool": job.tool,
            "args": sanitize_args(job.tool, job.args),
            "timeout": job.timeout,
            "status": job.status,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "error": job.error,
            "result": job.result,
        }

    # --------------------------------------------------
    # Abort (PR-10 kill-switch)
    # --------------------------------------------------

    def abort(
        self,
        job_id: str,
        reason: str = "Aborted by user",
        grace_seconds: float = 3.0,
    ) -> dict[str, Any]:
        """Экстренно отменить job: флаг в реестре + SIGTERM/SIGKILL процессам.

        KeyError — job_id не найден. Уже терминальные задачи — идемпотентный
        ответ already_finished (повторный kill-switch ничего не ломает).
        """
        with self.lock:
            job = self.jobs.get(job_id)

            if job is None:
                raise KeyError(job_id)

            if job.status in FINISHED_JOB_STATUSES:
                return {
                    "status": "already_finished",
                    "job": self.serialize(job),
                    "termination": {"signaled_pids": [], "killed_pids": []},
                }

            was_active = job.status in ("starting", "running")

        # Флаг ставим ДО переключения статуса: воркер в _run_job видит его и
        # не перезаписывает "aborted" на "error" после смерти убитых процессов.
        request_abort(job_id, reason=reason)

        if not was_active:
            # queued: воркер ещё не взял задачу — просто помечаем отменённой.
            with self.lock:
                job.status = "aborted"
                job.finished_at = self._now()
                job.error = reason
                self._persist(job)
                serialized = self.serialize(job)
            return {
                "status": "aborted",
                "job": serialized,
                "termination": {"signaled_pids": [], "killed_pids": []},
            }

        # starting/running: сначала флаг, затем убийство процессов — вне lock,
        # чтобы grace-окно не блокировало воркер/GET /jobs.<id>.
        termination = terminate_job_processes(job_id, grace_seconds=grace_seconds)

        with self.lock:
            job.status = "aborted"
            job.finished_at = self._now()
            job.error = reason
            self._persist(job)
            serialized = self.serialize(job)

        return {
            "status": "aborted",
            "job": serialized,
            "termination": termination,
        }

    # --------------------------------------------------
    # Worker
    # --------------------------------------------------

    def _worker_loop(self) -> None:

        while True:
            job_id = self.queue.get()

            try:
                self._run_job(job_id)

            except Exception as exc:
                with self.lock:
                    job = self.jobs.get(job_id)

                    # PR-10: если abort пришёл во время работы — статус "aborted"
                    # не трогаем (исключение — следствие убитых процессов).
                    if job is not None and not (job.status == "aborted" or is_aborted(job_id)):
                        job.status = "error"
                        job.finished_at = self._now()

                        job.result = {
                            "status": "error",
                            "data": None,
                            "error": (f"Job worker failure: {exc}"),
                        }
                        self._persist(job)

            finally:
                self.queue.task_done()

    # --------------------------------------------------
    # Execute
    # --------------------------------------------------

    def _run_job(
        self,
        job_id: str,
    ) -> None:

        with self.lock:
            job = self.jobs.get(job_id)

            if job is None:
                return

            # PR-10: abort мог прийти, пока задача стояла в очереди, —
            # тогда выполнение просто пропускаем (статус уже "aborted").
            if job.status == "aborted" or is_aborted(job_id):
                return

            job.status = "running"
            job.started_at = self._now()

        self._persist(job)

        try:
            # PR-10: весь контекст исполнения привязан к job_id — run_process_soft_timeout
            # регистрирует подпроцессы за этой задачей, а повторный запуск после
            # abort отваливается до старта процесса.
            with bind_job_context(job_id):
                result = execute(
                    job.tool,
                    job.args,
                    timeout=job.timeout,
                    pre_validated=True,
                )

            with self.lock:
                # PR-10: abort во время работы — финальный статус "aborted"
                # остаётся, результат убитого инструмента не перезаписывает его.
                if job.status == "aborted" or is_aborted(job_id):
                    job.result = result
                    if job.error is None:
                        job.error = "Aborted by user"
                else:
                    # Batch 16 (PR-5): честный терминальный статус джобы. Результат
                    # инструмента со status "partial" (обрезан по soft_timeout,
                    # degraded-агрегатор) сохраняет "partial" — он уже входит в
                    # TERMINAL_JOB_STATUSES, retention не трогает живые .out-
                    # артефакты, а чекпоинты *_status инструментов не затрагиваются.
                    result_status = result.get("status")
                    if result_status == "success":
                        job.status = "success"
                    elif result_status == "partial":
                        job.status = "partial"
                    else:
                        job.status = "error"

                    job.result = result

                job.finished_at = self._now()

            self._persist(job)

        except Exception as exc:
            with self.lock:
                # PR-10: JobAbortedError / ошибки убитых процессов не должны
                # перезаписывать терминальный статус "aborted".
                if job.status != "aborted" and not is_aborted(job_id):
                    job.status = "error"

                    job.result = {
                        "status": "error",
                        "data": None,
                        "error": str(exc),
                    }

                    job.finished_at = self._now()

                self._persist(job)

        finally:
            # PR-10: состояние job убираем из реестра abort'ов, чтобы запись
            # не жила между терминальным статусом и retention-свипом.
            clear_job(job_id)
