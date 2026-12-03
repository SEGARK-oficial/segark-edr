#!/usr/bin/env bash
# Restore a backup made by backup.sh into an EMPTY stack (fresh volumes, after `migrate`). Refuses
# a backup whose manifest does not verify. Views are dropped first (they reference their target
# tables by id and would double every restored row), tables are restored, views are re-created.
# usage: restore.sh [--decrypt-with <key.pem>] [--expect-sha256 <hex>] <dir | backup.tar.cms>
#        (run from deploy/)
# An encrypted backup (backup.sh --encrypt-to) needs the recipient's private key: the file's
# SHA-256 is checked against <file>.sha256 and --expect-sha256 (the digest recorded off the host),
# it is decrypted into a 0700 staging directory next to it (BACKUP_WORK_DIR overrides), the manifest
# is verified as for a plain backup, and the clear copy is removed when the script exits.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
usage() { echo "usage: $0 [--decrypt-with <key.pem>] [--expect-sha256 <hex>] <dir | backup.tar.cms>" >&2; exit 2; }
KEY="" EXPECT="" ARGS=()
while [[ $# -gt 0 ]]; do
  case $1 in
    --decrypt-with) [[ $# -ge 2 ]] || usage; KEY=$2; shift 2 ;;
    --expect-sha256) [[ $# -ge 2 ]] || usage; EXPECT=$2; shift 2 ;;
    -h | --help | -*) usage ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
[[ ${#ARGS[@]} -eq 1 ]] || usage
IN=${ARGS[0]%/}
PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
dc() { docker compose -p "$PROJECT" "$@"; }
if [[ -f $IN ]]; then
  [[ -n $KEY ]] || die "$IN is an encrypted backup: pass --decrypt-with <key.pem>"
  verify_encrypted "$IN" "$EXPECT"
  WORK=$(decrypt_workdir "$IN")
  trap 'rm -rf "$WORK"' EXIT
  decrypt_to_dir "$IN" "$KEY" "$WORK"
  IN=$WORK
elif [[ -n $KEY || -n $EXPECT ]]; then
  die "--decrypt-with/--expect-sha256 apply to an encrypted backup file, not to a directory"
fi
manifest_verify "$IN" || { echo "manifest does not verify; aborting" >&2; exit 1; }
dc exec -T postgres pg_restore -U openedr -d openedr --clean --if-exists --no-owner < "$IN/postgres.dump"
chq() { dc exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" "$@"' _ "$@"; }
chq -q "CREATE DATABASE IF NOT EXISTS openedr"
for view in $(chq -q "SELECT name FROM system.tables WHERE database = 'openedr' AND engine = 'MaterializedView' FORMAT TSV"); do
  chq -q "DROP VIEW IF EXISTS openedr.${view} SYNC"
done
for ddl in "$IN"/clickhouse/*.sql; do
  table=$(basename "$ddl" .sql)
  chq -q "DROP TABLE IF EXISTS openedr.${table} SYNC"
  chq --multiquery < "$ddl"
  [[ -s "$IN/clickhouse/${table}.native" ]] || continue   # empty table: nothing to insert
  chq -q "INSERT INTO openedr.${table} FORMAT Native" < "$IN/clickhouse/${table}.native"
done
for ddl in "$IN"/clickhouse/views/*.sql; do
  [[ -e $ddl ]] || continue
  chq --multiquery < "$ddl"
done
# ClickHouse users are not part of the restored tables: recreate the gateway's ingest user and one
# pinned reader per tenant of the PostgreSQL just restored (idempotent; owner credentials).
dc run --rm --no-deps -T migrate python -m openedr.cli provision-roles
echo "restore finished from ${ARGS[0]}"
