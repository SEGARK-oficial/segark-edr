#!/usr/bin/env bash
# Promote postgres-replica to primary after the loss of postgres, then fence the old primary.
#
#   deploy/ha/pg-failover.sh                 postgres is down (crashed, host lost): promote now
#   deploy/ha/pg-failover.sh --stop-primary  planned switchover: stop postgres cleanly first (every
#                                            committed transaction reaches the standby before it exits)
#
# Refuses to run while postgres is still running without --stop-primary (two primaries). gateway,
# api, migrate and signer follow on their own: their URLs list both nodes with
# target_session_attrs=read-write. The old primary is fenced: standby.signal is written into its
# data volume, so if it is started again (docker compose up) it comes up read-only and is skipped.
# On several hosts you must fence it yourself before it can rejoin (see docs/OPERATIONS.md).
# Next step, to get a standby again: deploy/ha/pg-rebuild.sh failback.
set -euo pipefail
# shellcheck source=common.sh
. "$(cd "$(dirname "$0")" && pwd)/common.sh"

stop_primary=0
case "${1:-}" in
  --stop-primary) stop_primary=1 ;;
  "") ;;
  *) echo "usage: $0 [--stop-primary]" >&2; exit 2 ;;
esac

if running postgres; then
  if [ "$stop_primary" = 1 ]; then
    log "planned switchover: stopping postgres cleanly"
    dc stop -t 60 postgres >/dev/null
  else
    die "postgres is still running: refusing to create a second primary (use --stop-primary for a switchover)"
  fi
fi
running postgres-replica || die "postgres-replica is not running: nothing to promote"

if [ "$(in_recovery postgres-replica)" = t ]; then
  log "standby before promotion: $(sql postgres-replica "select 'receive_lsn=' || coalesce(pg_last_wal_receive_lsn()::text, '-')
      || ' replay_lsn=' || coalesce(pg_last_wal_replay_lsn()::text, '-')
      || ' last_replayed_commit=' || coalesce(pg_last_xact_replay_timestamp()::text, '-')")"
  [ "$(sql postgres-replica "select pg_promote(true, 60)")" = t ] || die "pg_promote() did not complete in 60 s"
else
  log "postgres-replica is already the primary"
fi
[ "$(in_recovery postgres-replica)" = f ] || die "postgres-replica is still in recovery"
log "postgres-replica promoted: $(sql postgres-replica "select 'timeline=' || ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::int
    || ' wal_lsn=' || pg_current_wal_lsn()")"

# Fence the old primary's data directory (the container is stopped, so the volume is free).
# shellcheck disable=SC2016 # expanded inside the container
if dc run --rm --no-deps -T --user 70:70 --entrypoint sh postgres \
     -c 'test -f "$PGDATA/PG_VERSION" && touch "$PGDATA/standby.signal"' >/dev/null 2>&1; then
  log "old primary fenced (standby.signal in its volume: it can only restart read-only)"
else
  log "WARNING: could not fence the old primary's volume; do not start postgres before pg-rebuild.sh failback"
fi
log "done; restore redundancy with: deploy/ha/pg-rebuild.sh failback"
