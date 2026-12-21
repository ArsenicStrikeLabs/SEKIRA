#!/bin/sh
# Install and verify SEKIRA Phase 2 host-side isolation prerequisites for the
# rootless Podman daemon: seccomp profile, AppArmor profile, gVisor runsc
# binary, and containers.conf runtime registration. The daemon reads these
# paths on the host filesystem, not inside the api/worker containers.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)"
if [ -n "${SEKIRA_SANDBOX_SECCOMP_PROFILE:-}" ]; then
  SECCOMP_PATH="$SEKIRA_SANDBOX_SECCOMP_PROFILE"
else
  SECCOMP_PATH="${SEKIRA_HOST_PROFILE_DIR:-/etc/sekira}/seccomp.json"
fi
SECCOMP_DIR="$(dirname -- "$SECCOMP_PATH")"
BIN_DIR="${SEKIRA_HOST_BIN_DIR:-/usr/local/bin}"
CONTAINERS_CONF="${SEKIRA_HOST_CONTAINERS_CONF:-/etc/containers/containers.conf}"
RUNSC_BIN="${SEKIRA_HOST_RUNSC_BIN:-$BIN_DIR/runsc}"
RUNSC_RELEASE="${SEKIRA_HOST_RUNSC_RELEASE:-release-20261214.0}"
RUNSC_SHA256="${SEKIRA_HOST_RUNSC_SHA256:-b5bd0807826324586e85176de56cecbcd19ef8504fa406f063336c91921c191e}"
RUNSC_URL="${SEKIRA_HOST_RUNSC_URL:-https://github.com/gvisor/gvisor/releases/download/${RUNSC_RELEASE}/gvisor-x86_64.tar.bz2}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required to install/verify host sandbox profiles" >&2
  exit 1
fi
if ! python3 -c 'import sys, tomllib; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
  echo "python3 >= 3.11 with tomllib is required to update containers.conf" >&2
  exit 1
fi
if ! command -v apparmor_parser >/dev/null 2>&1; then
  echo "apparmor_parser is required to load deploy/sandbox/apparmor-profile" >&2
  exit 1
fi

install -d -m 0755 "$SECCOMP_DIR"
install -m 0644 "$ROOT/deploy/sandbox/seccomp.json" "$SECCOMP_PATH"
apparmor_parser -r "$ROOT/deploy/sandbox/apparmor-profile"

existing_runsc=""
if [ -x "$RUNSC_BIN" ]; then
  existing_runsc="$RUNSC_BIN"
elif command -v runsc >/dev/null 2>&1; then
  existing_runsc="$(command -v runsc)"
fi

RUNTIME_PATH="$RUNSC_BIN"
if [ -n "$existing_runsc" ] && "$existing_runsc" --version 2>&1 | grep -F "$RUNSC_RELEASE" >/dev/null 2>&1; then
  RUNTIME_PATH="$existing_runsc"
else
  if ! command -v curl >/dev/null 2>&1; then
    echo "curl is required to install host runsc ${RUNSC_RELEASE}" >&2
    exit 1
  fi
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM
  archive="$tmp_dir/gvisor.tar.bz2"
  curl -fsSL "$RUNSC_URL" -o "$archive"
  printf '%s  %s\n' "$RUNSC_SHA256" "$archive" | sha256sum -c -
  install -d -m 0755 "$BIN_DIR"
  python3 - "$archive" "$BIN_DIR" <<'PY'
import sys
import tarfile

archive, bin_dir = sys.argv[1], sys.argv[2]
with tarfile.open(archive) as bundle:
    for member in ("runsc", "containerd-shim-runsc-v1"):
        handle = bundle.extractfile(member)
        if handle is None:
            raise SystemExit(f"missing archive member: {member}")
        target = f"{bin_dir}/{member}"
        with open(target, "wb") as output:
            output.write(handle.read())
PY
  chmod 0755 "$BIN_DIR/runsc" "$BIN_DIR/containerd-shim-runsc-v1"
  rm -rf "$tmp_dir"
  trap - EXIT HUP INT TERM
  RUNTIME_PATH="$BIN_DIR/runsc"
fi

RUNTIME_PATH="$RUNTIME_PATH" CONTAINERS_CONF="$CONTAINERS_CONF" python3 - <<'PY'
import os
from pathlib import Path
import tomllib

conf_path = Path(os.environ["CONTAINERS_CONF"])
runtime_path = os.environ["RUNTIME_PATH"]
conf_path.parent.mkdir(parents=True, exist_ok=True)
lines = conf_path.read_text(encoding="utf-8").splitlines() if conf_path.exists() else []

start = None
for index, line in enumerate(lines):
    if line.strip() == "[engine.runtimes]":
        start = index
        break
new_entry = f'runsc = ["{runtime_path}"]'
if start is None:
    if lines and lines[-1].strip():
        lines.append("")
    lines.extend(["[engine.runtimes]", new_entry])
else:
    end = len(lines)
    for index in range(start + 1, len(lines)):
        if lines[index].strip().startswith("["):
            end = index
            break
    block: list[str] = []
    index = start + 1
    while index < end:
        stripped = lines[index].strip()
        if stripped.startswith("runsc") and "=" in stripped:
            depth = stripped.count("[") - stripped.count("]")
            index += 1
            while depth > 0 and index < end:
                depth += lines[index].count("[") - lines[index].count("]")
                index += 1
            continue
        block.append(lines[index])
        index += 1
    lines[start + 1 : end] = [*block, new_entry]

rendered = "\n".join(lines).rstrip() + "\n"
# Verify the merged file is valid TOML before atomically replacing it.
tomllib.loads(rendered)
tmp_path = conf_path.with_name(f".{conf_path.name}.tmp")
tmp_path.write_text(rendered, encoding="utf-8")
os.replace(tmp_path, conf_path)
PY

echo "Installed seccomp profile at $SECCOMP_PATH"
echo "Loaded AppArmor profile sekira-sandbox"
echo "Verified gVisor runtime at $RUNTIME_PATH ($RUNSC_RELEASE)"
echo "Registered runsc runtime in $CONTAINERS_CONF"
