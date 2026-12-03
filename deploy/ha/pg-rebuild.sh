#!/usr/bin/env bash
# Restore PostgreSQL redundancy.
#
#   deploy/ha/pg-rebuild.sh replica    postgres is the primary; postgres-replica is lost, lagging
#                                      behind a removed WAL segment (slot wal_status=lost) or
#                                      corrupt: re-clone it from scratch.
#   deploy/ha/pg-rebuild.sh failback   after deploy/ha/pg-failover.sh (postgres-replica is the
#                                      primary): rebuild postgres as a standby of postgres-replica,
#                                      switch back (a few seconds of 503 + retry), then re-clone
#                                      postgres-replica. Ends in the normal topology.
#
# Destructive for the volume it rebuilds (by design: that copy is stale or diverged). Needs
# OPENEDR_PG_REPLICATION_PASSWORD in .env. Same Compose context as the other deploy/ha scripts.
set -euo pipefail
# shellcheck source=common.sh
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

received_up_to() {
  [ "$(sql postgres "select pg_wal_lsn_diff(pg_last_wal_receive_lsn(), '$1') >= 0")" = t ]
}

rebuild_replica() {
  running postgres && [ "$(in_recovery postgres)" = f ] || die "postgres must be the running primary"
  log "re-cloning postgres-replica from postgres"
  dc rm -sf postgres-replica >/dev/null 2>&1 || true
  local vol
  vol=$(volume_of pg-replica-data)
  [ -n "$vol" ] && docker volume rm "$vol" >/dev/null
  # A fresh slot: an old one may be invalidated (wal_status=lost) or pin far too much WAL.
  sql postgres "select pg_drop_replication_slot(slot_name) from pg_replication_slots
      where slot_name in ('$SLOT', '$FAILBACK_SLOT') and not active" >/dev/null
  # postgres-ha-init (dependency) re-keys the role and creates the slot; the entrypoint clones.
  dc up -d --no-build --wait postgres-replica >/dev/null
  until_ok 300 "postgres-replica to stream from postgres" standby_caught_up postgres "$SLOT"
  log "$(replication_status postgres)"
}

failback() {
  running postgres-replica && [ "$(in_recovery postgres-replica)" = f ] \
    || die "postgres-replica is not the primary: nothing to fail back (for a lost standby: $0 replica)"
  if running postgres; then
    [ "$(in_recovery postgres)" = t ] || die "postgres and postgres-replica both accept writes: resolve by hand"
    dc stop -t 60 postgres >/dev/null
  fi
  # 1. postgres becomes a standby of the current primary.
  sql postgres-replica "select pg_create_physical_replication_slot('$FAILBACK_SLOT')
      where not exists (select 1 from pg_replication_slots where slot_name = '$FAILBACK_SLOT')" >/dev/null
  log "1/4 re-seeding the postgres volume from postgres-replica"
  dc --profile ha-tools run --rm --no-deps -T postgres-reseed postgres-replica "$FAILBACK_SLOT"
  dc up -d --no-deps --no-build postgres >/dev/null
  until_ok 300 "postgres to stream from postgres-replica" standby_caught_up postgres-replica "$FAILBACK_SLOT"
  log "2/4 postgres is a standby: $(replication_status postgres-replica)"
  # 2. Switchover: a clean stop sends every committed transaction to the standby before exiting.
  local last
  last=$(sql postgres-replica "select pg_current_wal_lsn()")
  log "3/4 switchover: stopping postgres-replica at $last, promoting postgres"
  dc stop -t 60 postgres-replica >/dev/null
  until_ok 60 "postgres to receive up to $last" received_up_to "$last"
  [ "$(sql postgres "select pg_promote(true, 60)")" = t ] || die "pg_promote() on postgres failed"
  # Drop the temporary standby settings and the passfile pg-reseed.sh left in the data directory.
  sql postgres "alter system reset primary_conninfo" >/dev/null
  sql postgres "alter system reset primary_slot_name" >/dev/null
  sql postgres "select pg_reload_conf()" >/dev/null
  # shellcheck disable=SC2016 # expanded inside the container
  dc exec -T postgres sh -c 'rm -f "$PGDATA/openedr-failback.pgpass"'
  log "postgres is the primary again: $(sql postgres "select 'wal_lsn=' || pg_current_wal_lsn()")"
  # 3. postgres-replica: a new clone of postgres.
  log "4/4 re-cloning postgres-replica"
  rebuild_replica
}

case "${1:-}" in
  replica) rebuild_replica ;;
  failback) failback ;;
  *) echo "usage: $0 replica|failback" >&2; exit 2 ;;
esac
log "done"
