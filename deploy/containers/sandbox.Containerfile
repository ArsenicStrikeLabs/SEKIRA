# syntax=docker/dockerfile:1
# Sandbox image (`sekira-sandbox:local`) executed by
# PodmanSandboxRuntime with the gVisor runsc runtime. It carries Python for
# sandboxed MCP HTTP/stdio helpers and the allowlisted network utilities.
FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017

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
