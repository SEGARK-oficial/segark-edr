#!/bin/sh
# Entrypoint of postgres-replica (postgres image, UID 70, no capabilities, read-only root).
#   first start (no completed clone in the volume): pg_basebackup of the primary through the
#   replication slot, then run as a hot standby that streams from it;
#   later starts: run the data directory as it is: a standby, or a primary once
#   deploy/ha/pg-failover.sh promoted it (standby.signal is never re-created here).
# The replication password comes from the environment into a passfile on tmpfs: it is not written
# to the volume and not visible in the server's settings.
set -eu
: "${PGDATA:?}" "${OPENEDR_PG_PRIMARY_HOST:?}"
: "${OPENEDR_PG_REPLICATION_PASSWORD:?OPENEDR_PG_REPLICATION_PASSWORD is required (deploy/.env.example)}"
PRIMARY=$OPENEDR_PG_PRIMARY_HOST
REPL_USER=openedr_replicator
SLOT=${OPENEDR_PG_REPLICATION_SLOT:-openedr_replica}
APP_NAME=${OPENEDR_PG_APPLICATION_NAME:-openedr_replica}
VOLUME=$(dirname "$PGDATA")          # PGDATA is a sub-directory, the marker lives next to it
DONE="$VOLUME/openedr-clone-complete"
PASSFILE=/tmp/openedr-replication.pgpass

umask 077
# .pgpass format: host:port:database:user:password, with ':' and '\' escaped.
escaped=$(printf '%s' "$OPENEDR_PG_REPLICATION_PASSWORD" | sed 's/[\\:]/\\&/g')
printf '%s:5432:*:%s:%s\n' "$PRIMARY" "$REPL_USER" "$escaped" > "$PASSFILE"
unset escaped
export PGPASSFILE=$PASSFILE

if [ ! -f "$DONE" ]; then
  # No completed clone (new volume, or a pg_basebackup that was interrupted): start over.
  echo "openedr-ha: cloning $PRIMARY (slot $SLOT) into $PGDATA"
  rm -rf "$PGDATA"
  i=0
  until pg_isready -q -h "$PRIMARY" -p 5432; do
    i=$((i + 1)); [ "$i" -ge 90 ] && { echo "openedr-ha: $PRIMARY unreachable" >&2; exit 1; }
    sleep 2
  done
  pg_basebackup -h "$PRIMARY" -p 5432 -U "$REPL_USER" -w -D "$PGDATA" -X stream -S "$SLOT" \
    --checkpoint=fast --label=openedr-replica
  touch "$PGDATA/standby.signal"
  touch "$DONE"
  echo "openedr-ha: clone complete, starting as a hot standby"
fi

# primary_conninfo / primary_slot_name only matter while standby.signal exists. The other settings
# keep a promoted replica configured like the primary of compose.ha.yml.
set -- postgres \
  -c hba_file=/etc/openedr/ha/pg_hba.conf \
  -c "primary_conninfo=host=$PRIMARY port=5432 user=$REPL_USER passfile=$PASSFILE application_name=$APP_NAME connect_timeout=5" \
  -c "primary_slot_name=$SLOT" \
  -c hot_standby=on \
  -c wal_log_hints=on \
  -c "max_slot_wal_keep_size=${OPENEDR_PG_MAX_SLOT_WAL_KEEP_SIZE:-4GB}"
# The primary's WAL-archiving wrapper (deploy/backup/pg-entrypoint.sh) appends the same
# archive_mode/archive_command, into the same archive volume. With archive_mode=on a standby does
# not archive; once promoted, this node continues the archive on its new timeline (PITR survives
# a failover). The wrapper then runs the image's entrypoint, which only execs postgres here (its
# "chmod: /var/run/postgresql: Operation not permitted" is harmless: that tmpfs is already 1777).
if [ -f /usr/local/bin/openedr-pg-entrypoint.sh ]; then
  exec /bin/sh /usr/local/bin/openedr-pg-entrypoint.sh "$@"
fi
exec "$@"
