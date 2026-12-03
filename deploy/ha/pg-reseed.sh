#!/bin/sh
# Runs in the postgres-reseed tool container (compose.ha.yml, profile ha-tools) with the `postgres`
# service's data volume mounted, while that service is stopped:
#   pg-reseed.sh <source service> <slot>
# Replaces the volume's content with a pg_basebackup of <source> taken through <slot>, configured as
# a standby of <source>. The `postgres` service runs the stock entrypoint (no tmpfs passfile), so
# the replication password goes into a 0600 passfile inside the data directory for the duration of
# the fail-back; deploy/ha/pg-rebuild.sh deletes it and resets primary_conninfo after the switchover.
set -eu
SRC=${1:?source host}
SLOT=${2:?replication slot}
: "${PGDATA:?}" "${OPENEDR_PG_REPLICATION_PASSWORD:?OPENEDR_PG_REPLICATION_PASSWORD is required}"
case "$SLOT" in *[!a-z0-9_]*) echo "invalid slot name" >&2; exit 2 ;; esac
umask 077
PASSFILE=$PGDATA/openedr-failback.pgpass
escaped=$(printf '%s' "$OPENEDR_PG_REPLICATION_PASSWORD" | sed 's/[\\:]/\\&/g')
printf '%s:5432:*:openedr_replicator:%s\n' "$SRC" "$escaped" > /tmp/reseed.pgpass
export PGPASSFILE=/tmp/reseed.pgpass
[ -d "$PGDATA" ] || { echo "no data volume at $PGDATA" >&2; exit 1; }
echo "openedr-ha: wiping $PGDATA and cloning $SRC (slot $SLOT)"
find "$PGDATA" -mindepth 1 -delete
pg_basebackup -h "$SRC" -p 5432 -U openedr_replicator -w -D "$PGDATA" -X stream -S "$SLOT" \
  --checkpoint=fast --label=openedr-failback
printf '%s:5432:*:openedr_replicator:%s\n' "$SRC" "$escaped" > "$PASSFILE"
unset escaped
touch "$PGDATA/standby.signal"
sed -i '/^primary_conninfo/d; /^primary_slot_name/d' "$PGDATA/postgresql.auto.conf"
printf "primary_conninfo = 'host=%s port=5432 user=openedr_replicator passfile=%s application_name=openedr_failback connect_timeout=5'\nprimary_slot_name = '%s'\n" \
  "$SRC" "$PASSFILE" "$SLOT" >> "$PGDATA/postgresql.auto.conf"
echo "openedr-ha: clone of $SRC complete; standby of $SRC on slot $SLOT"
