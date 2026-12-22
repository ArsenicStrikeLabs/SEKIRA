"""Sandbox-runner placeholder (fail-closed execution boundary).

The execution plane must never receive control-plane secrets, database, Redis,
object store, or OpenBao credentials. The service is health-only by default; the
opt-in ``/api/v1/exec`` surface requires a bearer token, per-client rate limiting,
bounded worker threads, output file limits, and structured audit logs. The
production execution plane replaces it with the real Podman + gVisor sandbox orchestrator.
"""

from __future__ import annotations

import contextlib
import hmac
import json
import os
import resource
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

MAX_REQUEST_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 64 * 1024
MAX_ARGS = 64
MAX_ARG_LENGTH = 4096
MAX_TIMEOUT_SECONDS = 30.0
MAX_WORKERS = 16
EXEC_RATE_LIMIT = 30
EXEC_RATE_WINDOW_SECONDS = 60.0
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def audit_log(action: str, **fields: Any) -> None:
    record = {
        "ts": datetime.now(UTC).isoformat(),
        "service": "sekira-sandbox-runner",
        "action": action,
        **fields,
    }
    print(json.dumps(record, sort_keys=True), file=sys.stderr, flush=True)


class _RateLimiter:
    def __init__(self, *, limit: int, window_seconds: float) -> None:
        self._limit = limit
        self._window = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= self._limit:
                return False
            hits.append(now)
            return True


_exec_limiter = _RateLimiter(limit=EXEC_RATE_LIMIT, window_seconds=EXEC_RATE_WINDOW_SECONDS)


def _exec_enabled() -> bool:
    enabled = os.environ.get("SEKIRA_SANDBOX_EXEC_ENABLED", "0") == "1"
    return enabled and bool(os.environ.get("SEKIRA_SANDBOX_EXEC_TOKEN", ""))


def _limit_child_resources() -> None:
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT_BYTES + 1, MAX_OUTPUT_BYTES + 1))


class RunnerHandler(BaseHTTPRequestHandler):
    server_version = "sekira-sandbox-runner"
    sys_version = ""

    def _send_json(
        self, status: int, body: dict[str, Any], headers: dict[str, str] | None = None
    ) -> None:
        payload = json.dumps(body, allow_nan=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        for name, value in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(payload)

    def _error(self, status: int, code: str, message: str) -> None:
        self._send_json(status, {"error": {"code": code, "message": message, "details": None}})

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str, str] | None]:
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else 0
        except ValueError:
            return None, (400, "bad_request", "invalid Content-Length")
        if length < 0:
            return None, (400, "bad_request", "invalid Content-Length")
        if length > MAX_REQUEST_BYTES:
            return None, (413, "payload_too_large", "request body is too large")
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return None, (422, "validation_error", "JSON object body is required")
        try:
            parsed = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None, (400, "bad_request", "request body is not valid JSON")
        if not isinstance(parsed, dict):
            return None, (422, "validation_error", "request body must be a JSON object")
        return parsed, None

    def do_GET(self) -> None:
        path = self.path.split("?")[0]
        if path in {"/healthz", "/api/v1/health/live"}:
            self._send_json(200, {"status": "ok", "service": "sekira-sandbox-runner"})
            return
        if path == "/":
            self._send_json(
                200,
                {
                    "service": "sekira-sandbox-runner",
                    "implementation": "placeholder",
                    "isolation": "sandbox network only",
                    "exec_enabled": _exec_enabled(),
                },
            )
            return
        self._error(404, "not_found", "not found")

    def _validate_exec(
        self, body: dict[str, Any]
    ) -> tuple[list[str], float] | tuple[int, str, str]:
        command = body.get("command")
        if (
            not isinstance(command, list)
            or not command
            or len(command) > MAX_ARGS
            or not all(isinstance(part, str) and part for part in command)
            or any(len(part) > MAX_ARG_LENGTH for part in command)
        ):
            return (422, "validation_error", "command must be a non-empty list of strings")
        timeout = body.get("timeout_seconds", 10)
        if isinstance(timeout, bool) or not isinstance(timeout, int | float):
            return (422, "validation_error", "timeout_seconds must be a number")
        if timeout <= 0 or timeout > MAX_TIMEOUT_SECONDS:
            return (
                422,
                "validation_error",
                f"timeout_seconds must be between 0 and {MAX_TIMEOUT_SECONDS:g}",
            )
        return command, float(timeout)

    def _exec_authorized(self) -> bool:
        expected = os.environ.get("SEKIRA_SANDBOX_EXEC_TOKEN", "")
        presented = self.headers.get("Authorization", "")
        return bool(expected) and hmac.compare_digest(presented, f"Bearer {expected}")

    def _run_command(self, command: list[str], timeout: float) -> tuple[int, bytes, bytes, bool]:
        # Intentional isolated execution boundary: this is the legacy
        # sandbox-runner placeholder API. Requests require the bearer token,
        # pass an argv list with shell=False, and run inside the internal-only
        # sandbox container with rate/worker/time/output limits. The production
        # execution plane uses sekira.sandbox (rootless Podman + gVisor runsc).
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(
                command,
                cwd="/tmp" if os.path.isdir("/tmp") else None,
                env={
                    "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
                    "HOME": "/tmp",
                    "LANG": "C.UTF-8",
                },
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
                preexec_fn=_limit_child_resources,
            )
            try:
                returncode = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                raise
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(MAX_OUTPUT_BYTES + 1)
            stderr = stderr_file.read(MAX_OUTPUT_BYTES + 1)
        truncated = len(stdout) > MAX_OUTPUT_BYTES or len(stderr) > MAX_OUTPUT_BYTES
        return returncode, stdout[:MAX_OUTPUT_BYTES], stderr[:MAX_OUTPUT_BYTES], truncated

    def do_POST(self) -> None:
        path = self.path.split("?")[0]
        if path != "/api/v1/exec":
            self._error(404, "not_found", "not found")
            return
        if not _exec_enabled():
            audit_log("exec.rejected", code="execution_disabled", path=path)
            self._error(503, "execution_unavailable", "sandbox execution is disabled")
            return
        if not self._exec_authorized():
            audit_log("exec.rejected", code="unauthenticated", path=path)
            self._error(401, "unauthenticated", "a sandbox execution token is required")
            return
        client = self.client_address[0]
        if not _exec_limiter.allow(client):
            audit_log("exec.rejected", code="rate_limited", path=path)
            self._error(429, "rate_limited", "too many execution requests")
            return
        body, error = self._read_json_body()
        if error is not None:
            status, code, message = error
            audit_log("exec.rejected", code=code, path=path)
            self._error(status, code, message)
            return
        assert body is not None
        validated = self._validate_exec(body)
        if len(validated) == 3 and isinstance(validated[0], int):
            status, code, message = validated
            audit_log("exec.rejected", code=code, path=path)
            self._error(status, code, message)
            return
        command, timeout = validated
        started = time.monotonic()
        audit_log("exec.started", executable=command[0], argc=len(command))
        try:
            returncode, stdout, stderr, truncated = self._run_command(command, timeout)
        except FileNotFoundError:
            audit_log("exec.finished", executable=command[0], code="command_not_found")
            self._error(422, "command_not_found", "executable not found in sandbox")
            return
        except subprocess.TimeoutExpired:
            audit_log("exec.finished", executable=command[0], code="execution_timeout")
            self._error(504, "execution_timeout", "command exceeded its timeout")
            return
        duration_ms = int((time.monotonic() - started) * 1000)
        audit_log(
            "exec.finished",
            executable=command[0],
            exit_code=returncode,
            duration_ms=duration_ms,
            truncated=truncated,
        )
        self._send_json(
            200,
            {
                "exit_code": returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
                "truncated": truncated,
                "duration_ms": duration_ms,
            },
        )

    def _method_not_allowed(self) -> None:
        self._error(405, "method_not_allowed", "method not allowed")

    do_PUT = _method_not_allowed
    do_PATCH = _method_not_allowed
    do_DELETE = _method_not_allowed

    def log_message(self, format: str, *args: object) -> None:
        if os.environ.get("SEKIRA_SANDBOX_ACCESS_LOG", "0") == "1":
            super().log_message(format, *args)


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Thread-per-request server with a hard concurrent worker ceiling."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[BaseHTTPRequestHandler],
        *,
        max_workers: int = MAX_WORKERS,
    ) -> None:
        self._slots = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, handler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def create_server(host: str = "0.0.0.0", port: int = 8080) -> BoundedThreadingHTTPServer:
    return BoundedThreadingHTTPServer((host, port), RunnerHandler)


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = create_server(host, port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
