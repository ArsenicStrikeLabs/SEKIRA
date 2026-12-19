"""Sandbox-runner placeholder API regression tests."""

from __future__ import annotations

import http.client
import importlib.util
import json
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load_runner() -> Any:
    spec = importlib.util.spec_from_file_location(
        "sandbox_runner", ROOT / "apps" / "sandbox-runner" / "runner.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _start(runner: Any) -> tuple[Any, int]:
    server = runner.create_server("127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def test_runner_is_health_only_by_default() -> None:
    runner = _load_runner()
    server, port = _start(runner)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/healthz")
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["status"] == "ok"

        connection.request(
            "POST",
            "/api/v1/exec",
            body=json.dumps({"command": ["sh", "-c", "printf hello"]}).encode(),
        )
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 503
        assert body["error"]["code"] == "execution_unavailable"
        assert response.getheader("X-Content-Type-Options") == "nosniff"
        connection.close()
    finally:
        server.shutdown()
        server.server_close()


def test_runner_opt_in_exec_requires_token_and_validates_input(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SEKIRA_SANDBOX_EXEC_ENABLED", "1")
    monkeypatch.setenv("SEKIRA_SANDBOX_EXEC_TOKEN", "test-token")
    runner = _load_runner()
    server, port = _start(runner)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request(
            "POST",
            "/api/v1/exec",
            body=json.dumps({"command": ["sh", "-c", "printf hello"]}).encode(),
        )
        response = connection.getresponse()
        assert response.status == 401
        assert json.loads(response.read())["error"]["code"] == "unauthenticated"

        connection.request(
            "POST",
            "/api/v1/exec",
            headers={"Authorization": "Bearer test-token"},
            body=json.dumps({"command": ["sh", "-c", "printf hello"]}).encode(),
        )
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 200
        assert body["exit_code"] == 0
        assert body["stdout"] == "hello"

        connection.request(
            "POST",
            "/api/v1/exec",
            headers={"Authorization": "Bearer test-token"},
            body=json.dumps({"command": []}).encode(),
        )
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 422
        assert body["error"]["code"] == "validation_error"

        connection.request(
            "POST",
            "/api/v1/exec",
            headers={"Authorization": "Bearer test-token"},
            body=b"x" * (runner.MAX_REQUEST_BYTES + 1),
        )
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 413
        assert body["error"]["code"] == "payload_too_large"

        connection.request("DELETE", "/api/v1/exec")
        response = connection.getresponse()
        body = json.loads(response.read())
        assert response.status == 405
        assert body["error"]["code"] == "method_not_allowed"
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
