#!/usr/bin/env bash
# Restore a backup produced by deploy/backup/backup.sh.
#
# Usage:
#   ./deploy/backup/restore.sh BACKUP_DIR
#
# Verification is fail-closed: SHA256SUMS must validate before PostgreSQL or any
# volume is touched. API/worker are stopped during the restore and restarted on
# exit (including failures).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
COMPOSE_CMD="${COMPOSE_CMD:-podman-compose}"
CONTAINER_CMD="${CONTAINER_CMD:-podman}"
PROJECT="${SEKIRA_COMPOSE_PROJECT:-sekira}"
COMPOSE_FILE="${COMPOSE_FILE:-$ROOT/deploy/compose/compose.yaml}"
COMPOSE_ENV="${COMPOSE_ENV:-$ROOT/deploy/compose/.env}"
BACKUP_DIR="${1:-${BACKUP_DIR:-}}"
SERVICES_STOPPED=0

if [[ -z "$BACKUP_DIR" ]]; then
  echo "usage: $0 BACKUP_DIR" >&2
  exit 2
fi
if [[ ! -f "$COMPOSE_ENV" ]]; then
  echo "compose env file not found: $COMPOSE_ENV" >&2
  exit 2
fi
if [[ ! -f "$BACKUP_DIR/SHA256SUMS" ]]; then
  echo "invalid backup: $BACKUP_DIR/SHA256SUMS is missing" >&2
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
    compose start openbao objectstore postgres worker api >/dev/null || true
  fi
}
trap restart_services EXIT

echo "Verifying backup checksums"
(cd "$BACKUP_DIR" && sha256sum -c SHA256SUMS)

echo "Stopping API and worker"
compose stop api worker >/dev/null
SERVICES_STOPPED=1

echo "Restoring PostgreSQL"
compose exec -T postgres sh -c \
  'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists --no-owner --no-privileges' \
  <"$BACKUP_DIR/postgres.dump"

echo "Stopping PostgreSQL, object store, and OpenBao for volume import"
compose stop postgres objectstore openbao >/dev/null

for volume in objectstore_data openbao_data; do
  name="$(volume_name "$volume")"
  archive="$BACKUP_DIR/${volume%%_*}.tar"
  echo "Restoring $name from $archive"
  "$CONTAINER_CMD" volume rm -f "$name" >/dev/null 2>&1 || true
  "$CONTAINER_CMD" volume create "$name" >/dev/null
  "$CONTAINER_CMD" volume import "$name" "$archive"
done

echo "Restarting services"
compose start openbao objectstore postgres worker api >/dev/null
SERVICES_STOPPED=0
echo "Restore complete from $BACKUP_DIR"