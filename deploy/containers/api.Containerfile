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
COPY apps/api apps/api
COPY apps/worker apps/worker
RUN uv sync --frozen --no-dev --package sekira-api --no-editable

FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS runtime

# Phase 2 sandbox orchestration: the API drives the host's rootless Podman 5
# socket (mounted by compose) and uses the pinned gVisor runsc runtime.
ARG PODMAN_RELEASE=v5.8.11
ARG PODMAN_X86_64_SHA256=4b9b99490ed13712a00ee2cc643f0cb0f3f580c7066739465c2973024eda524d
ARG GVISOR_RELEASE=release-20261214.0
ARG GVISOR_X86_64_SHA256=b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz0b libharfbuzz-subset0 \
        libjpeg62-turbo libopenjp2-7 libffi8 fonts-dejavu-core \
    && curl -fsSL "https://github.com/podman-container-tools/podman/releases/download/${PODMAN_RELEASE}/podman-remote-static-linux_amd64.tar.gz" -o /tmp/podman.tar.gz \
    && echo "${PODMAN_X86_64_SHA256}  /tmp/podman.tar.gz" | sha256sum -c - \
    && python -c "import tarfile; t=tarfile.open('/tmp/podman.tar.gz'); open('/usr/local/bin/podman','wb').write(t.extractfile('bin/podman-remote-static-linux_amd64').read())" \
    && curl -fsSL "https://github.com/gvisor/gvisor/releases/download/${GVISOR_RELEASE}/gvisor-x86_64.tar.bz2" -o /tmp/gvisor.tar.bz2 \
    && echo "${GVISOR_X86_64_SHA256}  /tmp/gvisor.tar.bz2" | sha256sum -c - \
    && python -c "import tarfile; t=tarfile.open('/tmp/gvisor.tar.bz2'); t.extract('runsc','/usr/local/bin', filter='data'); t.extract('containerd-shim-runsc-v1','/usr/local/bin', filter='data')" \
    && chmod 0755 /usr/local/bin/podman /usr/local/bin/runsc /usr/local/bin/containerd-shim-runsc-v1 \
    && rm -f /tmp/podman.tar.gz /tmp/gvisor.tar.bz2 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 sekira \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/sekira --shell /usr/sbin/nologin sekira \
    && install -d -o 10001 -g 10001 -m 0755 /etc/sekira /run/podman

ENV PATH="/app/.venv/bin:${PATH}" \
    HOME=/tmp \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1

WORKDIR /app/apps/api
COPY --from=builder --chown=10001:10001 /app/.venv /app/.venv
COPY --from=builder --chown=10001:10001 /app/apps/api /app/apps/api
COPY --from=builder --chown=10001:10001 /app/packages/sekira-core /app/packages/sekira-core
COPY --chown=10001:10001 deploy/containers/api-entrypoint.sh /usr/local/bin/sekira-api-entrypoint
RUN chmod 0755 /usr/local/bin/sekira-api-entrypoint

USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/sekira-api-entrypoint"]