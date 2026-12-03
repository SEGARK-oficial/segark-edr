#!/bin/sh
# One-shot job of the HA overlay (compose service postgres-ha-init, postgres image, UID 70, no
# capabilities). On the node that currently accepts writes it:
#   * creates or re-keys the replication role openedr_replicator (REPLICATION, nothing else) with
#     OPENEDR_PG_REPLICATION_PASSWORD; re-running it after changing .env rotates the password;
#   * creates the physical replication slot the standby streams from (only while `postgres` is the
#     primary: after a failover the slot would retain WAL for a standby that does not exist yet).
# Idempotent; it runs on every `docker compose up`. The password is never printed or logged.
set -eu
: "${PGPASSWORD:?the owner password (POSTGRES_PASSWORD) is required}"
: "${OPENEDR_PG_REPLICATION_PASSWORD:?OPENEDR_PG_REPLICATION_PASSWORD is required (deploy/.env.example)}"
if [ "${#OPENEDR_PG_REPLICATION_PASSWORD}" -lt 32 ]; then
  echo "OPENEDR_PG_REPLICATION_PASSWORD must have at least 32 characters (generate it, see docs/OPERATIONS.md)" >&2
  exit 2
fi
SLOT=${OPENEDR_PG_REPLICATION_SLOT:-openedr_replica}
case "$SLOT" in *[!a-z0-9_]*|'') echo "invalid slot name" >&2; exit 2 ;; esac

# target_session_attrs=read-write: whichever node is the primary right now.
CONN="host=postgres,postgres-replica port=5432,5432 dbname=openedr user=openedr connect_timeout=5 target_session_attrs=read-write application_name=openedr-ha-init"
i=0
until pg_isready -q -d "$CONN"; do
  i=$((i + 1)); [ "$i" -ge 60 ] && { echo "no PostgreSQL primary reachable" >&2; exit 1; }
  sleep 2
done

# psql variables are not expanded inside the DO block: the password travels through a
# transaction-local setting (same pattern as `openedr provision-roles`).
psql "$CONN" -X -q -At -v ON_ERROR_STOP=1 -v slot="$SLOT" <<'SQL'
\getenv reppw OPENEDR_PG_REPLICATION_PASSWORD
BEGIN;
SELECT set_config('openedr.reppw', :'reppw', true) \g /dev/null
\unset reppw
DO $$
DECLARE
  attrs text := 'LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS CONNECTION LIMIT 5';
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openedr_replicator') THEN
    EXECUTE format('ALTER ROLE openedr_replicator WITH %s PASSWORD %L', attrs, current_setting('openedr.reppw'));
  ELSE
    EXECUTE format('CREATE ROLE openedr_replicator WITH %s PASSWORD %L', attrs, current_setting('openedr.reppw'));
  END IF;
END $$;
COMMIT;
\echo 'openedr-ha: replication role openedr_replicator ready on' :HOST
SELECT :'HOST' = 'postgres' AS on_postgres \gset
\if :on_postgres
SELECT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = :'slot') AS slot_exists \gset
\if :slot_exists
SELECT 'openedr-ha: replication slot ' || slot_name || ' present, wal_status ' || coalesce(wal_status, '?') ||
       CASE WHEN wal_status = 'lost' THEN ' (WAL already removed: run deploy/ha/pg-rebuild.sh replica)' ELSE '' END
FROM pg_replication_slots WHERE slot_name = :'slot';
\else
SELECT 'openedr-ha: replication slot ' || slot_name || ' created' FROM pg_create_physical_replication_slot(:'slot');
\endif
\else
\echo 'openedr-ha: the primary is' :HOST '(failed over): run deploy/ha/pg-rebuild.sh failback to restore a standby'
\endif
SQL
