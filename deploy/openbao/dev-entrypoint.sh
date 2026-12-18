#!/bin/sh
# Local-development OpenBao bootstrap.
#
# Starts OpenBao in dev mode (in-memory storage, unsealed, known root token from
# environment) and ensures a KV v2 mount at `kv/` matching the documented
# `openbao://kv/...` secret reference style. This file is intentionally local
# development only; production deployments must use file/Raft storage, TLS, and
# a real init/unseal procedure.
set -eu

: "${BAO_DEV_ROOT_TOKEN_ID:?BAO_DEV_ROOT_TOKEN_ID is required}"
export BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
export BAO_TOKEN="${BAO_DEV_ROOT_TOKEN_ID}"

bao server -dev \
  -dev-root-token-id="${BAO_DEV_ROOT_TOKEN_ID}" \
  -dev-listen-address="0.0.0.0:8200" &
server_pid=$!

attempt=0
until bao status >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 30 ]; then
    echo "OpenBao did not become ready in time" >&2
    kill "${server_pid}" 2>/dev/null || true
    exit 1
  fi
  sleep 1
done

if ! bao secrets list -format=json 2>/dev/null | grep -q '"kv/"'; then
  bao secrets enable -path=kv -version=2 kv >/dev/null
fi

wait "${server_pid}"
