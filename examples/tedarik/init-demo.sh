#!/usr/bin/env bash
# Runs once inside the demo PostgreSQL container (docker-entrypoint-initdb.d).
# tedarik:         the synthetic "production" database
# tedarik_staging: same schema, no rows, the target for masked copies
set -euo pipefail
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "CREATE DATABASE tedarik" -c "CREATE DATABASE tedarik_staging"
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d tedarik -f /seed/source.sql > /dev/null
pg_dump --schema-only --no-owner -U "$POSTGRES_USER" -d tedarik | psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d tedarik_staging > /dev/null
