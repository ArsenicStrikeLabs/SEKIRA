"""Root pytest environment for SEKIRA tests.

Environment variables are set before any application module is imported so the
cached ``Settings`` object always points at the test database.
"""

from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent

os.environ.setdefault("SEKIRA_ENV", "test")
os.environ["SEKIRA_SECRET_KEY"] = "test-secret-key-0123456789abcdef0123456789abcdef"
os.environ["SEKIRA_TOTP_ENCRYPTION_KEY"] = "test-totp-key-0123456789abcdef0123456789abcdef0123"
os.environ.setdefault(
    "SEKIRA_DATABASE_URL",
    os.environ.get(
        "SEKIRA_TEST_DATABASE_URL",
        "postgresql+asyncpg://sekira:sekira@127.0.0.1:55432/sekira_test",
    ),
)
os.environ["SEKIRA_REDIS_URL"] = "redis://127.0.0.1:56379/0"
os.environ["SEKIRA_MINIO_ENDPOINT"] = "http://127.0.0.1:59000"
os.environ["SEKIRA_OPENBAO_ADDR"] = "http://127.0.0.1:58200"
os.environ["SEKIRA_SESSION_COOKIE_SECURE"] = "false"
os.environ["SEKIRA_SSE_HEARTBEAT_SECONDS"] = "1"
os.environ["SEKIRA_AGENT_EXECUTION_MODE"] = "inline"
os.environ["SEKIRA_SANDBOX_BACKEND"] = "simulated"
os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
os.environ["LITELLM_TELEMETRY"] = "False"
os.environ["SEKIRA_LOG_LEVEL"] = "WARNING"
os.environ["SEKIRA_TRUSTED_ORIGINS"] = (
    "http://testserver,http://localhost:5173,http://127.0.0.1:5173"
)
