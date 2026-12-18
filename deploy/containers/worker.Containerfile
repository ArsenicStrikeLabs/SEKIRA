# syntax=docker/dockerfile:1
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS builder

COPY --from=ghcr.io/astral-sh/uv:0.13.16@sha256:492bbd8e3e2c99944a4c1d7b27710e89394d969552b744997797029223094c09 /uv /uvx /bin/

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY pyproject.toml uv.lock ./
COPY packages/sekira-core packages/sekira-core
COPY apps/worker apps/worker
COPY apps/api apps/api
RUN uv sync --frozen --no-dev --package sekira-worker --no-editable

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime

RUN groupadd --gid 10001 sekira \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sekira

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1

WORKDIR /app/apps/worker
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/apps/worker /app/apps/worker
COPY --from=builder --chown=10001:10001 /app/packages/sekira-core /app/packages/sekira-core

USER 10001:10001
CMD ["arq", "sekira_worker.main.WorkerSettings"]