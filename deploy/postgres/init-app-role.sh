#!/bin/sh
# Create the least-privilege runtime role for the application. Migrations run
# as the PostgreSQL owner/superuser and grant only the required privileges.
set -eu

if [ -z "${POSTGRES_APP_PASSWORD:-}" ]; then
  echo "POSTGRES_APP_PASSWORD is required" >&2
  exit 1
fi

psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-sekira}" --dbname "${POSTGRES_DB:-sekira}" <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sekira_app') THEN
    CREATE ROLE sekira_app LOGIN PASSWORD '${POSTGRES_APP_PASSWORD}';
  ELSE
    ALTER ROLE sekira_app LOGIN PASSWORD '${POSTGRES_APP_PASSWORD}';
  END IF;
END
\$\$;
SQL
