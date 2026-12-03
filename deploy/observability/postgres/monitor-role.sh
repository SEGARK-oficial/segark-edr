#!/bin/sh
# One-shot job of the observability overlay (service postgres-monitor-role, postgres image, UID 70,
# no capabilities). Creates or re-keys `openedr_monitor`, the login postgres_exporter uses: member of
# the built-in pg_monitor role only (statistics views, no table data), read-only transactions, at
# most 3 connections. Idempotent; it runs on every `up`, so changing OPENEDR_MONITOR_DB_PASSWORD
# in .env and re-running `up` rotates the password. The password is never printed or logged.
set -eu
: "${PGPASSWORD:?the owner password (POSTGRES_PASSWORD) is required}"
: "${OPENEDR_MONITOR_DB_PASSWORD:?OPENEDR_MONITOR_DB_PASSWORD is required (deploy/.env.example)}"
if [ "${#OPENEDR_MONITOR_DB_PASSWORD}" -lt 32 ]; then
  echo "OPENEDR_MONITOR_DB_PASSWORD must have at least 32 characters (openssl rand -hex 32)" >&2
  exit 2
fi
CONN="host=postgres port=5432 dbname=openedr user=openedr connect_timeout=5 application_name=openedr-monitor-role"
i=0
until pg_isready -q -d "$CONN"; do
  i=$((i + 1)); [ "$i" -ge 60 ] && { echo "PostgreSQL is not reachable" >&2; exit 1; }
  sleep 2
done
# psql variables are not expanded inside a DO block: format(%L) + \gexec quotes the password.
psql "$CONN" -X -q -At -v ON_ERROR_STOP=1 <<'SQL'
SET client_min_messages = warning;
\getenv monitor_pw OPENEDR_MONITOR_DB_PASSWORD
SELECT 'CREATE ROLE openedr_monitor' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openedr_monitor') \gexec
SELECT format('ALTER ROLE openedr_monitor WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 3 PASSWORD %L', :'monitor_pw') \gexec
GRANT pg_monitor TO openedr_monitor;
ALTER ROLE openedr_monitor SET default_transaction_read_only = on;
ALTER ROLE openedr_monitor SET statement_timeout = '10s';
SQL
echo "role openedr_monitor: ready (pg_monitor, read-only)"
