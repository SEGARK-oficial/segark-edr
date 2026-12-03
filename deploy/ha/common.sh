# shellcheck shell=bash
# Sourced by the deploy/ha scripts (bash 3.2+). The Compose context comes from the environment:
#   COMPOSE_PROJECT_NAME (default openedr), COMPOSE_FILE (default docker-compose.yml +
#   ha/compose.ha.yml), COMPOSE_ENV_FILES (default: deploy/.env, read by Compose itself).
HA_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEPLOY_DIR=$(dirname "$HA_DIR")
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-openedr}
export COMPOSE_FILE=${COMPOSE_FILE:-$DEPLOY_DIR/docker-compose.yml:$HA_DIR/compose.ha.yml}
case ":$COMPOSE_FILE:" in
  *compose.ha.yml:*) ;;
  *) echo "COMPOSE_FILE must include ha/compose.ha.yml" >&2; exit 2 ;;
esac
# shellcheck disable=SC2034 # used by the scripts that source this file
SLOT=openedr_replica
# shellcheck disable=SC2034
FAILBACK_SLOT=openedr_failback

dc() { docker compose "$@"; }
log() { printf '%s openedr-ha: %s\n' "$(date -u +%H:%M:%S)" "$*"; }
die() { printf 'openedr-ha: %s\n' "$*" >&2; exit 1; }
# psql as the owner through the container's Unix socket (trust inside the container only).
sql() { dc exec -T "$1" psql -U openedr -d openedr -X -qAt -v ON_ERROR_STOP=1 -c "$2"; }
running() { [ -n "$(dc ps -q --status running "$1" 2>/dev/null)" ]; }
in_recovery() { sql "$1" "select pg_is_in_recovery()"; }
volume_of() {
  docker volume ls -q --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" \
    --filter "label=com.docker.compose.volume=$1"
}
# until_ok <seconds> <description> <command...>
until_ok() {
  local deadline=$((SECONDS + $1)) what=$2; shift 2
  until "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -ge "$deadline" ] && die "timed out waiting for $what"
    sleep 1
  done
}
# standby_caught_up <primary service> <slot>: the standby on that slot streams, replay lag < 1 MiB.
standby_caught_up() {
  [ "$(sql "$1" "select count(*) from pg_stat_replication r join pg_replication_slots s on s.active_pid = r.pid
      where s.slot_name = '$2' and r.state = 'streaming'
      and pg_wal_lsn_diff(pg_current_wal_lsn(), r.replay_lsn) < 1048576")" = 1 ]
}
replication_status() {
  sql "$1" "select 'pg_stat_replication: ' || application_name || ' state=' || state || ' sync=' || sync_state ||
      ' sent=' || sent_lsn || ' replay=' || replay_lsn ||
      ' lag_bytes=' || pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn) from pg_stat_replication"
}
