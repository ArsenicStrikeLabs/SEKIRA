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

exec uvicorn sekira.main:app \
  --host 0.0.0.0 \
  --port 8000 \
  --proxy-headers \
  --forwarded-allow-ips="*"