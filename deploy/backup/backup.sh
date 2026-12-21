#!/usr/bin/env bash
# Back up PostgreSQL (logical dump) plus the object-store and OpenBao volumes.
#
# Usage:
#   ./deploy/backup/backup.sh [BACKUP_DIR]
#
# The stack must be running. API/worker/objectstore/OpenBao are briefly stopped
# around the volume export so the object bytes and Raft state are consistent.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_CMD="${COMPOSE_CMD:-podman-compose}"
CONTAINER_CMD="${CONTAINER_CMD:-podman}"
PROJECT="${SEKIRA_COMPOSE_PROJECT:-sekira}"
COMPOSE_FILE="${COMPOSE_FILE:-$ROOT/deploy/compose/compose.yaml}"
COMPOSE_ENV="${COMPOSE_ENV:-$ROOT/deploy/compose/.env}"
BACKUP_DIR="${1:-${BACKUP_DIR:-$ROOT/backups}}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
TARGET="$BACKUP_DIR/$STAMP"
SERVICES_STOPPED=0

if [[ ! -f "$COMPOSE_ENV" ]]; then
  echo "compose env file not found: $COMPOSE_ENV" >&2
  exit 2
fi

compose() {
  "$COMPOSE_CMD" -p "$PROJECT" --env-file "$COMPOSE_ENV" -f "$COMPOSE_FILE" "$@"
}

volume_name() {
  printf '%s_%s' "$PROJECT" "$1"
}

restart_services() {
  if [[ "$SERVICES_STOPPED" -eq 1 ]]; then
    compose start openbao objectstore worker api >/dev/null || true
  fi
}
trap restart_services EXIT

umask 077
mkdir -p "$TARGET"

echo "Backing up PostgreSQL to $TARGET/postgres.dump"
compose exec -T postgres sh -c \
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner --no-privileges' \
  >"$TARGET/postgres.dump"

echo "Stopping stateful services for volume export"
compose stop api worker objectstore openbao >/dev/null
SERVICES_STOPPED=1

echo "Exporting SeaweedFS object-store volume"
"$CONTAINER_CMD" volume export "$(volume_name objectstore_data)" \
  -o "$TARGET/objectstore.tar"

echo "Exporting OpenBao Raft volume"
"$CONTAINER_CMD" volume export "$(volume_name openbao_data)" \
  -o "$TARGET/openbao.tar"

echo "Restarting services"
compose start openbao objectstore worker api >/dev/null
SERVICES_STOPPED=0

(
  cd "$TARGET"
  sha256sum postgres.dump objectstore.tar openbao.tar >SHA256SUMS
)

echo "Backup complete: $TARGET"
echo "Verify with: (cd $TARGET && sha256sum -c SHA256SUMS)"
echo "Restore with: $ROOT/deploy/backup/restore.sh $TARGET"