#!/bin/sh
# Initialize (once) and unseal a file-backed OpenBao instance. No static root
# token or unseal keys are shipped in the repository or environment; generated
# material lives only in the persisted openbao_data volume.
set -eu

export BAO_ADDR="${BAO_ADDR:-http://127.0.0.1:8200}"
INIT_FILE=/openbao/file/init.json
mkdir -p /openbao/file/data

bao server -config=/openbao/config/openbao.hcl &
server_pid=$!

cleanup() {
  kill "${server_pid}" 2>/dev/null || true
}
trap cleanup INT TERM

# Wait for the API socket to answer.
attempt=0
until wget -q -O /dev/null "${BAO_ADDR}/v1/sys/seal-status"; do
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 60 ]; then
    echo "OpenBao did not become ready in time" >&2
    cleanup
    exit 1
  fi
  sleep 1
done

if [ ! -f "${INIT_FILE}" ]; then
  umask 077
  bao operator init -key-shares=5 -key-threshold=3 -format=json > "${INIT_FILE}"
fi

root_token=$(awk -F'"' '/"root_token"/ {print $4; exit}' "${INIT_FILE}")
if [ -z "${root_token}" ]; then
  echo "OpenBao root token missing from init file" >&2
  cleanup
  exit 1
fi

unseal_with_keys() {
  awk -F'"' '
    /"unseal_keys_b64"/ { in_keys=1; next }
    in_keys && /]/ { exit }
    in_keys && /"/ { print $2 }
  ' "${INIT_FILE}" | while IFS= read -r key; do
    if [ -n "${key}" ]; then
      bao operator unseal "${key}" >/dev/null 2>&1 || true
    fi
  done
}

if ! bao status >/dev/null 2>&1; then
  unseal_with_keys
fi

# Give unseal requests a moment, then verify.
attempt=0
until bao status >/dev/null 2>&1; do
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 20 ]; then
    echo "OpenBao failed to unseal" >&2
    cleanup
    exit 1
  fi
  sleep 1
done

export BAO_TOKEN="${root_token}"
if ! bao secrets list -format=json 2>/dev/null | grep -q '"kv/"'; then
  bao secrets enable -path=kv -version=2 kv >/dev/null
fi

wait "${server_pid}"
