#!/bin/sh
set -eu

cd /app/apps/api

# Migrations are idempotent. A few retries absorb PostgreSQL readiness races
# when the compose healthcheck and API container start close together.
attempt=0
until alembic upgrade head; do
  attempt=$((attempt + 1))
  if [ "${attempt}" -ge 10 ]; then
    echo "Alembic migration failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "Alembic migration attempt ${attempt} failed; retrying in 2s" >&2
  sleep 2
done

# Existing volumes may have the runtime role without LOGIN after the hardening
# migration. Ensure it can authenticate before dropping owner/migration secrets
# from the serving process environment.
if [ -n "${SEKIRA_APP_DATABASE_PASSWORD:-}" ]; then
  python -m sekira.role_bootstrap
fi
unset SEKIRA_MIGRATION_DATABASE_URL SEKIRA_APP_DATABASE_PASSWORD

exec uvicorn sekira.main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips="${SEKIRA_FORWARDED_ALLOW_IPS:-127.0.0.1}"
