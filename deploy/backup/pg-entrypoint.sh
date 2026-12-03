#!/bin/sh
# Entrypoint of the `postgres` service (mounted read-only by deploy/docker-compose.yml). It turns on
# WAL archiving for point-in-time recovery, then runs the image's own docker-entrypoint.sh with the
# same arguments, so the server starts exactly as before otherwise.
#
# * Docker creates the archive volume's mount point owned by root: hand it to the postgres user.
# * The archive flags are APPENDED to the command, whatever `command:` an overlay sets
#   (ha/compose.ha.yml replaces it), so archiving cannot be dropped by accident.
# * archive_command gzips every segment into /var/lib/postgresql/wal-archive/<name>.gz and never
#   overwrites a file: an existing file with identical content counts as archived (a retry after
#   a crash), different content fails the command; PostgreSQL then keeps the segment, retries, and
#   pg_stat_archiver.failed_count grows (alert OpenEDRPostgresWalArchivingFailing). The copy is
#   written to <name>.gz.part, fsynced, then renamed, so a crash never leaves a truncated file.
#
# OPENEDR_PG_ARCHIVE=off disables archiving; OPENEDR_PG_ARCHIVE_TIMEOUT (seconds, default 60)
# bounds how old the newest archived change can be on an idle-ish server (the PITR data-loss window).
set -eu
ARCHIVE=/var/lib/postgresql/wal-archive

if [ "$(id -u)" = 0 ] && [ -d "$ARCHIVE" ]; then
  chown postgres:postgres "$ARCHIVE"
  chmod 0700 "$ARCHIVE"
fi

if [ "${1:-}" = postgres ] && [ "${OPENEDR_PG_ARCHIVE:-on}" = on ]; then
  timeout=${OPENEDR_PG_ARCHIVE_TIMEOUT:-60}
  case "$timeout" in '' | *[!0-9]*) echo "OPENEDR_PG_ARCHIVE_TIMEOUT must be a number of seconds" >&2; exit 2 ;; esac
  # wal_level stays at its PostgreSQL 15 default (replica), which archiving requires.
  set -- "$@" \
    -c archive_mode=on \
    -c "archive_timeout=$timeout" \
    -c "archive_command=test -f $ARCHIVE/%f.gz && gzip -dc $ARCHIVE/%f.gz | cmp -s - %p || { test ! -f $ARCHIVE/%f.gz && gzip -1 -c %p > $ARCHIVE/%f.gz.part && sync $ARCHIVE/%f.gz.part && mv $ARCHIVE/%f.gz.part $ARCHIVE/%f.gz && sync $ARCHIVE; }"
fi

exec docker-entrypoint.sh "$@"
