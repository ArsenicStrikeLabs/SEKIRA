# syntax=docker/dockerfile:1
# Sandbox image (`sekira-sandbox:local`) executed by
# PodmanSandboxRuntime with the gVisor runsc runtime. It carries Python for
# sandboxed MCP HTTP/stdio helpers and the allowlisted network utilities.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        dnsutils \
        iproute2 \
        iputils-ping \
        netcat-openbsd \
        nmap \
        redis-tools \
        wget \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 sandbox \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin sandbox \
    && install -d -o 10001 -g 10001 -m 0755 /workspace

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    HOME=/tmp

WORKDIR /workspace
USER 10001:10001
