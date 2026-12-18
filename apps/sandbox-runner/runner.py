"""Phase 0 sandbox-runner placeholder.

The execution plane must never receive control-plane secrets, database, Redis,
MinIO, or OpenBao credentials. This minimal service exposes only a health
endpoint on the isolated ``sandbox`` network; Phase 2 replaces it with the real
Podman + gVisor sandbox orchestrator.
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class RunnerHandler(BaseHTTPRequestHandler):
    server_version = "sekira-sandbox-runner/0.1"

    def _send_json(self, status: int, body: dict[str, str]) -> None:
        payload = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path in {"/healthz", "/api/v1/health/live"}:
            self._send_json(200, {"status": "ok", "service": "sekira-sandbox-runner"})
            return
        if self.path == "/":
            self._send_json(
                200,
                {
                    "service": "sekira-sandbox-runner",
                    "phase": "0",
                    "isolation": "sandbox network only",
                },
            )
            return
        self._send_json(404, {"error": {"code": "not_found", "message": "not found"}})

    def log_message(self, format: str, *args: object) -> None:
        if os.environ.get("SEKIRA_SANDBOX_ACCESS_LOG", "0") == "1":
            super().log_message(format, *args)


def main() -> None:
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer((host, port), RunnerHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
