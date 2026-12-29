#!/usr/bin/env python3

import json
import os
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from wrappers.common import BASE_DIR, audit, get_release_version
from wrappers.executor import execute, sanitize_args
from wrappers.scope import RateLimitError, ScopeViolationError, enforce_scope
from wrappers.validation import ValidationError

from api.jobs import JOB_RETENTION_SECONDS, JobManager


# SC-12: REST API нужен ТОЛЬКО внутри контейнера (FastMCP ходит в него по
# http://127.0.0.1:8080). Значение по умолчанию — loopback: разрыв наружной
# поверхности не должен зависеть от наличия переменной окружения.
HOST = os.environ.get(
    "SCANNER_API_HOST",
    "127.0.0.1",
)

PORT = int(
    os.environ.get(
        "SCANNER_API_PORT",
        "8080",
    )
)

# Batch 20A (P1.5): 512 КБ — соответствует max_output: 524288 в policy.yaml,
# чтобы инлайновый asset_snapshot с крупным httpx/dnsx payload не падал с 413.
MAX_BODY_SIZE = 512 * 1024

MAX_ARGS = 128

UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


job_manager = JobManager()


class ScannerAPIHandler(BaseHTTPRequestHandler):
    server_version = "ScannerAPI/2.0"

    # --------------------------------------------------
    # Server-side error logging (трейсбек — только в stderr, не в ответ)
    # --------------------------------------------------

    @staticmethod
    def _log_internal_error(
        where: str,
        exc: BaseException,
    ) -> None:
        print(
            f"[scanner-api] internal error in {where}: {type(exc).__name__}: {exc}",
            file=sys.stderr,
            flush=True,
        )
        traceback.print_exc()

    # --------------------------------------------------
    # Response
    # --------------------------------------------------

    def _send_json(
        self,
        status_code,
        data,
    ):

        body = json.dumps(
            data,
            ensure_ascii=False,
        ).encode("utf-8")

        self.send_response(status_code)

        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8",
        )

        self.send_header(
            "Content-Length",
            str(len(body)),
        )

        self.send_header(
            "Cache-Control",
            "no-store",
        )

        self.end_headers()

        self.wfile.write(body)

    # --------------------------------------------------
    # Request body
    # --------------------------------------------------

    def _read_json(self):

        content_length = self.headers.get("Content-Length")

        if not content_length:
            raise ValueError("Content-Length required")

        try:
            content_length = int(content_length)

        except ValueError:
            raise ValueError("Invalid Content-Length") from None

        if content_length <= 0:
            raise ValueError("Empty request body")

        if content_length > MAX_BODY_SIZE:
            raise OverflowError("Request body too large")

        raw_body = self.rfile.read(content_length)

        try:
            request = json.loads(raw_body.decode("utf-8"))

        except (
            UnicodeDecodeError,
            json.JSONDecodeError,
        ) as exc:
            raise ValueError(f"Invalid JSON: {exc}") from exc

        if not isinstance(
            request,
            dict,
        ):
            raise ValueError("Request must be a JSON object")

        return request

    # --------------------------------------------------
    # Validate common request
    # --------------------------------------------------

    @staticmethod
    def _parse_execution_request(
        request,
    ):

        tool = request.get("tool")

        args = request.get(
            "args",
            [],
        )

        timeout = request.get("timeout")

        if (
            not isinstance(
                tool,
                str,
            )
            or not tool
        ):
            raise ValueError("Field 'tool' must be a non-empty string")

        if not isinstance(
            args,
            list,
        ):
            raise ValueError("Field 'args' must be a list")

        if len(args) > MAX_ARGS:
            raise ValueError(f"Too many arguments; maximum is {MAX_ARGS}")

        if timeout is not None:
            try:
                timeout = int(timeout)

            except (
                TypeError,
                ValueError,
            ):
                raise ValueError("Field 'timeout' must be an integer") from None

            if timeout <= 0:
                raise ValueError("Field 'timeout' must be greater than zero")

        return (
            tool,
            args,
            timeout,
        )

    # --------------------------------------------------
    # GET
    # --------------------------------------------------

    def do_GET(self):

        path = urlparse(self.path).path

        # --------------------------------------------------
        # Health
        # --------------------------------------------------

        if path == "/health":
            # v1.2.6 (D-0): релизная метка veil-recon берётся из
            # scanner/VERSION (единый источник правды); контракт версии API
            # (version: "2.0") не трогаем — release идёт отдельным полем.
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "scanner-api",
                    "version": "2.0",
                    "project": "veil-recon",
                    "release": get_release_version(),
                    "build_commit": os.environ.get("SCANNER_BUILD_COMMIT", "").strip(),
                },
            )

            return

        # --------------------------------------------------
        # Job status
        # --------------------------------------------------

        if path.startswith("/jobs/"):
            job_id = path[len("/jobs/") :].strip()

            if not job_id:
                self._send_json(
                    400,
                    {
                        "status": "error",
                        "error": "Job ID required",
                    },
                )

                return

            job = job_manager.get(job_id)

            if job is not None:
                self._send_json(
                    200,
                    {
                        "status": "success",
                        "job": job_manager.serialize(job),
                    },
                )

                return

            if UUID_RE.fullmatch(job_id):
                file_job_path = BASE_DIR / "jobs" / f"{job_id.lower()}.json"
                if file_job_path.is_file():
                    try:
                        with file_job_path.open("r", encoding="utf-8") as jf:
                            file_job = json.load(jf)
                        if isinstance(file_job, dict) and "args" in file_job:
                            file_job["args"] = sanitize_args(
                                str(file_job.get("tool", "")),
                                file_job["args"],
                            )
                        self._send_json(
                            200,
                            {
                                "status": "success",
                                "job": file_job,
                            },
                        )
                        return
                    except Exception as exc:
                        self._log_internal_error("/jobs/<id> read", exc)
                        self._send_json(
                            500,
                            {
                                "status": "error",
                                "error": "Failed to read job file",
                            },
                        )
                        return

            self._send_json(
                404,
                {
                    "status": "error",
                    "error": "Job not found",
                    "job_id": job_id,
                    "hint": (
                        "Unknown job id for this container. Finished jobs are kept for "
                        f"{JOB_RETENTION_SECONDS}s; job ids do not survive a container "
                        "rebuild. Use the job_id returned by the tool response."
                    ),
                },
            )

            return

        self._send_json(
            404,
            {
                "status": "error",
                "error": "Not found",
            },
        )

    # --------------------------------------------------
    # POST
    # --------------------------------------------------

    def do_POST(self):

        path = urlparse(self.path).path

        # --------------------------------------------------
        # /execute
        # --------------------------------------------------

        if path == "/execute":
            try:
                request = self._read_json()

                tool, args, timeout = self._parse_execution_request(request)

                result = execute(
                    tool,
                    args,
                    timeout=timeout,
                )

                self._send_json(
                    200,
                    result,
                )

            except OverflowError as exc:
                self._send_json(
                    413,
                    {
                        "status": "error",
                        "error": str(exc),
                    },
                )

            except ScopeViolationError as exc:
                self._send_json(
                    403,
                    {
                        "status": "error",
                        "code": "scope_violation",
                        "error": str(exc),
                        "target": exc.target,
                        "reason": exc.reason,
                    },
                )

            except RateLimitError as exc:
                self._send_json(
                    429,
                    {
                        "status": "error",
                        "code": "rate_limited",
                        "error": str(exc),
                        "target": exc.target,
                        "retry_after": exc.retry_after,
                    },
                )

            except (ValueError, ValidationError) as exc:
                # Клиентские ошибки валидации: текст безопасен и полезен MCP.
                self._send_json(
                    400,
                    {
                        "status": "error",
                        "error": str(exc),
                    },
                )

            except Exception as exc:
                # Неожиданная внутренняя ошибка: подробности — только в stderr
                # (в них могут быть пути, токены, строки подключения).
                self._log_internal_error("/execute", exc)
                self._send_json(
                    500,
                    {
                        "status": "error",
                        "error": "Internal server error",
                    },
                )

            return

        # --------------------------------------------------
        # /jobs
        # --------------------------------------------------
        if path == "/jobs":
            try:
                request = self._read_json()
                tool, args, timeout = self._parse_execution_request(request)

                from tools.registry import get_tool
                from tools.nmap import ConfirmationRequired

                enforce_scope(tool, args)

                try:
                    t_def = get_tool(tool)
                    # Валидируем и получаем нормализованный список аргументов
                    validated_args = t_def.validate(args)
                except ConfirmationRequired as c_exc:
                    # v1.2.5 (UX): токен в корне (обратная совместимость) +
                    # дубль в data["token"] — единый путь чтения для обоих
                    # контуров (/execute и /jobs).
                    _confirm_token = getattr(c_exc, "token", None)
                    self._send_json(
                        200,
                        {
                            "status": "confirmation_required",
                            "token": _confirm_token,
                            "data": {"token": _confirm_token},
                            "error": str(c_exc),
                        },
                    )
                    return

                # Передаем в очередь уже подтвержденные (нормализованные) аргументы
                job = job_manager.submit(
                    tool,
                    validated_args,
                    timeout=timeout,
                )

                self._send_json(
                    202,
                    {
                        "status": "accepted",
                        "job": job_manager.serialize(job),
                    },
                )
            except OverflowError as exc:
                self._send_json(413, {"status": "error", "error": str(exc)})
            except ScopeViolationError as exc:
                self._send_json(
                    403,
                    {
                        "status": "error",
                        "code": "scope_violation",
                        "error": str(exc),
                        "target": exc.target,
                        "reason": exc.reason,
                    },
                )

            except RateLimitError as exc:
                self._send_json(
                    429,
                    {
                        "status": "error",
                        "code": "rate_limited",
                        "error": str(exc),
                        "target": exc.target,
                        "retry_after": exc.retry_after,
                    },
                )

            except (ValueError, ValidationError) as exc:
                self._send_json(400, {"status": "error", "error": str(exc)})
            except Exception as exc:
                self._log_internal_error("/jobs", exc)
                self._send_json(
                    500,
                    {"status": "error", "error": "Internal server error"},
                )
            return

        # --------------------------------------------------
        # PR-10: /jobs/<job_id>/abort — kill-switch запущенной задачи.
        # Валидация job_id — та же, что в GET /jobs/<job_id> (UUID-литерал).
        # --------------------------------------------------
        if path.startswith("/jobs/") and path.endswith("/abort"):
            job_id = path[len("/jobs/") : -len("/abort")].strip()

            if not UUID_RE.fullmatch(job_id):
                self._send_json(
                    400,
                    {
                        "status": "error",
                        "error": "Invalid job id",
                        "job_id": job_id,
                    },
                )
                return

            try:
                result = job_manager.abort(job_id)

                audit(
                    {
                        "event": "job_aborted",
                        "job_id": job_id,
                        "abort_status": result["status"],
                        "termination": result.get("termination"),
                    }
                )

                self._send_json(200, result)

            except KeyError:
                self._send_json(
                    404,
                    {
                        "status": "error",
                        "error": "Job not found",
                        "job_id": job_id,
                    },
                )

            except Exception as exc:
                self._log_internal_error("/jobs/<id>/abort", exc)
                self._send_json(
                    500,
                    {
                        "status": "error",
                        "error": "Internal server error",
                    },
                )

            return

        # --------------------------------------------------
        # Batch 20A (P1.5): неизвестный путь — явный 404 вместо молчаливого
        # закрытия соединения без ответа.
        # --------------------------------------------------
        self._send_json(404, {"status": "error", "error": "Not found"})

    # --------------------------------------------------
    # Logging
    # --------------------------------------------------

    def log_message(
        self,
        format,
        *args,
    ):

        print(
            "[scanner-api] " + format % args,
            flush=True,
        )


def main():

    server = ThreadingHTTPServer(
        (
            HOST,
            PORT,
        ),
        ScannerAPIHandler,
    )

    print(
        f"[scanner-api] listening on {HOST}:{PORT}",
        flush=True,
    )

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        pass

    finally:
        server.server_close()


if __name__ == "__main__":
    main()
