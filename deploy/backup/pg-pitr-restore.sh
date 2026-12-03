#!/usr/bin/env bash
# Point-in-time recovery of PostgreSQL into a NEW, isolated container and volume; the running stack
# is not touched. A base backup (pg-basebackup.sh) is unpacked into a fresh volume, the WAL archive
# is replayed up to <target-time>, the server is promoted, and the audit hash chain of the result
# is verified with `openedr verify-audit` (backend image), then the recovered server is left running
# for inspection or export.
#
# usage: pg-pitr-restore.sh [--decrypt-with <key.pem>] [--anchor <id>:<sha256>]... \
#            <base-backup dir | .tar.cms> <wal-archive dir | docker volume> <target-time>
#   <target-time>   e.g. "2026-10-21 14:05:00+00" (UTC when no offset is given). Replay stops just
#                   before the first transaction that committed after it.
#   <wal-archive>   a directory filled by pg-wal-export.sh (copied into volume <name>-wal, so file
#                   ownership on the host does not matter), or the archive volume itself (e.g.
#                   openedr_pg-wal-archive), mounted read-only.
# Environment: PITR_NAME (default <project>-pitr: container <name>, volumes <name>-data and
#   <name>-wal, internal network <name>-net), PITR_PG_IMAGE (default: the postgres image of deploy/docker-compose.yml),
#   PITR_BACKEND_IMAGE (default openedr/backend:${OPENEDR_VERSION:-dev}; empty or missing = SQL
#   summary instead of verify-audit), PITR_TIMEOUT_S (default 900), PITR_KEEP_ON_FAILURE=1.
# Run from deploy/.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/lib.sh"
usage() {
  echo "usage: $0 [--decrypt-with <key.pem>] [--anchor <id>:<sha256>]... <base-backup> <wal-archive> <target-time>" >&2
  exit 2
}
KEY="" ANCHORS=() ARGS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --decrypt-with) [[ $# -ge 2 ]] || usage; KEY=$2; shift 2 ;;
    --anchor) [[ $# -ge 2 ]] || usage; ANCHORS+=(--anchor "$2"); shift 2 ;;
    -h | --help | -*) usage ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[[ ${#ARGS[@]} -eq 3 ]] || usage
BASE=${ARGS[0]%/} WAL=${ARGS[1]%/} TARGET=${ARGS[2]}
re='^[0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}(:[0-9]{2}(\.[0-9]{1,6})?)?( ?(Z|UTC|[+-][0-9]{2}(:?[0-9]{2})?))?$'
[[ $TARGET =~ $re ]] || die "target time '$TARGET' is not 'YYYY-MM-DD HH:MM[:SS[.ffffff]][+HH[:MM]]'"

PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
NAME=${PITR_NAME:-$PROJECT-pitr}
VOL=$NAME-data
WALVOL=$NAME-wal
NET=$NAME-net
PG_IMAGE=${PITR_PG_IMAGE:-$(sed -n 's/^ *image: \(postgres:[^ ]*\) *$/\1/p' "$HERE/../docker-compose.yml" | head -n 1)}
BACKEND_IMAGE=${PITR_BACKEND_IMAGE-openedr/backend:${OPENEDR_VERSION:-dev}}
TIMEOUT=${PITR_TIMEOUT_S:-900}
HARDEN=(--cap-drop ALL --security-opt no-new-privileges:true)
[[ -n $PG_IMAGE ]] || die "cannot find the postgres image (set PITR_PG_IMAGE)"
docker container inspect "$NAME" >/dev/null 2>&1 && die "container $NAME already exists (remove it or set PITR_NAME)"
docker volume inspect "$VOL" >/dev/null 2>&1 && die "volume $VOL already exists (remove it or set PITR_NAME)"
docker volume inspect "$WALVOL" >/dev/null 2>&1 && die "volume $WALVOL already exists (remove it or set PITR_NAME)"
docker network inspect "$NET" >/dev/null 2>&1 && die "network $NET already exists (remove it or set PITR_NAME)"

WORK="" ENVF="" CREATED=""
cleanup() {
  local status=$?
  [[ -z $WORK ]] || rm -rf "$WORK"
  [[ -z $ENVF ]] || rm -f "$ENVF"
  if [[ $status -ne 0 && -n $CREATED && ${PITR_KEEP_ON_FAILURE:-0} != 1 ]]; then
    echo "pitr: failed; removing $NAME, $VOL, $WALVOL and $NET (PITR_KEEP_ON_FAILURE=1 keeps them)" >&2
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker volume rm -f "$VOL" "$WALVOL" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# 1. The base backup (decrypted into a 0700 staging directory if needed) and its manifest.
if [[ -f $BASE ]]; then
  [[ -n $KEY ]] || die "$BASE is encrypted: pass --decrypt-with <key.pem>"
  verify_encrypted "$BASE"
  WORK=$(decrypt_workdir "$BASE")
  decrypt_to_dir "$BASE" "$KEY" "$WORK"
  BASE=$WORK
fi
manifest_verify "$BASE" || die "base backup manifest does not verify; aborting"
[[ -f $BASE/base.tar.gz ]] || die "$BASE/base.tar.gz is missing (not a pg-basebackup.sh backup?)"

[[ -d $WAL ]] || docker volume inspect "$WAL" >/dev/null 2>&1 || die "$WAL is neither a directory nor a docker volume"

# 2. A new volume with the base backup and recovery.signal (streamed from this host, so the
#    files end up owned by the container's postgres user whatever their owner here).
CREATED=1
docker volume create --label "openedr.pitr=$NAME" "$VOL" >/dev/null
pg_version=$(docker run --rm -i --network none --user postgres "${HARDEN[@]}" --entrypoint sh \
  -v "$VOL:/var/lib/postgresql/data" "$PG_IMAGE" -c '
    set -e
    tar -xzf - -C /var/lib/postgresql/data
    chmod 0700 /var/lib/postgresql/data
    touch /var/lib/postgresql/data/recovery.signal
    cat /var/lib/postgresql/data/PG_VERSION' < "$BASE/base.tar.gz")
image_major=$(docker run --rm --network none --entrypoint postgres "$PG_IMAGE" --version | sed -n 's/.* \([0-9][0-9]*\)\..*/\1/p')
[[ $pg_version == "$image_major" ]] || die "base backup is PostgreSQL $pg_version but $PG_IMAGE is $image_major"

# 3. The WAL archive, read-only. A host directory is copied into volume $WALVOL first.
if [[ -d $WAL ]]; then
  docker volume create --label "openedr.pitr=$NAME" "$WALVOL" >/dev/null
  # COPYFILE_DISABLE: no AppleDouble files from macOS tar.
  ( cd "$WAL" && COPYFILE_DISABLE=1 tar -cf - . ) | docker run --rm -i --network none --user postgres "${HARDEN[@]}" \
    --entrypoint sh -v "$WALVOL:/var/lib/postgresql/data" "$PG_IMAGE" -c 'tar -xf - -C /var/lib/postgresql/data'
  WAL_MOUNT="$WALVOL:/wal-archive:ro"
  echo "pitr: WAL archive $WAL copied into volume $WALVOL ($(find "$WAL" -name '*.gz' -type f | wc -l | tr -d ' ') files)"
else
  WAL_MOUNT="$WAL:/wal-archive:ro"
fi

# 4. Replay up to the target on an internal network of its own, then promote.
docker network create --internal --label "openedr.pitr=$NAME" "$NET" >/dev/null
docker run -d --name "$NAME" --label "openedr.pitr=$NAME" --label "openedr.pitr.target=$TARGET" \
  --network "$NET" --user postgres "${HARDEN[@]}" --memory 2g -e TZ=UTC -e PGTZ=UTC \
  -v "$VOL:/var/lib/postgresql/data" -v "$WAL_MOUNT" "$PG_IMAGE" \
  postgres -c archive_mode=off \
    -c "restore_command=test -f /wal-archive/%f.gz && gzip -dc /wal-archive/%f.gz > %p" \
    -c "recovery_target_time=$TARGET" -c recovery_target_action=promote -c recovery_target_timeline=latest \
  >/dev/null
psql_pitr() { docker exec -i "$NAME" psql -h /var/run/postgresql -U openedr -d openedr -XtAq -v ON_ERROR_STOP=1 "$@"; }
deadline=$((SECONDS + TIMEOUT))
while :; do
  if [[ $(docker inspect -f '{{.State.Running}}' "$NAME") != true ]]; then
    docker logs --tail 30 "$NAME" >&2 || true
    die "the recovery server stopped (log above): target outside the archived WAL, a missing segment, or a mismatched base backup"
  fi
  state=$(psql_pitr -c 'SELECT pg_is_in_recovery()' </dev/null 2>/dev/null || true)
  [[ $state == f ]] && break
  [[ $SECONDS -lt $deadline ]] || die "recovery did not finish within ${TIMEOUT}s (PITR_TIMEOUT_S)"
  sleep 2
done
stop=$(docker logs "$NAME" 2>&1 | grep -E 'recovery stopping (before|after)' | tail -n 1 | sed 's/^.*LOG: *//' || true)
echo "pitr: $NAME recovered to '$TARGET' and promoted"
echo "pitr: ${stop:-no transaction after the target was replayed (stop point = end of the replayed WAL before it)}"

# 5. Verify the audit trail of the recovered database.
if [[ -n $BACKEND_IMAGE ]] && docker image inspect "$BACKEND_IMAGE" >/dev/null 2>&1; then
  # A throw-away read-only login (random password, never printed, dropped afterwards).
  pw=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
  chpw=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
  psql_pitr <<SQL
\set pw '$pw'
SELECT format('CREATE ROLE openedr_pitr_verify LOGIN PASSWORD %L IN ROLE pg_read_all_data', :'pw') \gexec
SQL
  ENVF=$(mktemp "${TMPDIR:-/tmp}/openedr-pitr-env.XXXXXX")
  printf 'OPENEDR_DATABASE_URL=postgresql+psycopg://openedr_pitr_verify:%s@%s:5432/openedr\nOPENEDR_CLICKHOUSE_URL=http://clickhouse.invalid:8123\nOPENEDR_CLICKHOUSE_PASSWORD=%s\n' \
    "$pw" "$NAME" "$chpw" > "$ENVF"
  verify_status=0
  docker run --rm --network "$NET" --env-file "$ENVF" "${HARDEN[@]}" --read-only "$BACKEND_IMAGE" \
    python -m openedr.cli verify-audit ${ANCHORS[@]+"${ANCHORS[@]}"} || verify_status=$?
  rm -f "$ENVF"; ENVF=""
  psql_pitr -c 'DROP ROLE openedr_pitr_verify' </dev/null
  [[ $verify_status -eq 0 ]] || die "verify-audit FAILED on the recovered database (it is left running: $NAME)"
else
  echo "pitr: backend image '${BACKEND_IMAGE:-<none>}' not available: SQL summary instead of verify-audit" >&2
  psql_pitr -F ' ' -c "SELECT 'audit_event rows=' || count(*), 'last_id=' || coalesce(max(id), 0), 'last_at=' || coalesce(max(at)::text, '-') FROM audit_event" </dev/null
fi

cat <<EOF
pitr: the recovered server keeps running (network $NET only). Next steps:
  inspect : docker exec -it $NAME psql -h /var/run/postgresql -U openedr -d openedr
  export  : docker exec $NAME pg_dump -h /var/run/postgresql -U openedr -d openedr --format=custom --no-owner > pitr.dump
  remove  : docker rm -f $NAME && docker volume rm $VOL$( [[ -d $WAL ]] && echo " $WALVOL") && docker network rm $NET
EOF
