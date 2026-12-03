#!/usr/bin/env bash
# Physical base backup of PostgreSQL for point-in-time recovery. Together with the WAL archive
# (volume pg-wal-archive, filled by backup/pg-entrypoint.sh; export it with pg-wal-export.sh) it
# rebuilds the database as of any moment after the backup (pg-pitr-restore.sh).
#
# usage: pg-basebackup.sh [--encrypt-to <recipient-cert.pem>] [--copy-to <dir|[user@]host:/path>] <dir>
#        (run from deploy/, the stack must be up)
#   <dir>/base.tar.gz      pg_basebackup -Ft of the data directory (the WAL that makes it consistent
#                          comes from the archive: -X none, pg_basebackup waits until it is archived)
#   <dir>/backup.json      label, start time, first WAL segment needed, server version
#   <dir>/MANIFEST.sha256  SHA-256 of base.tar.gz
# --encrypt-to/--copy-to behave as in backup.sh (BACKUP_RECIPIENT_CERT, BACKUP_COPY_TO).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
usage() { echo "usage: $0 [--encrypt-to <recipient-cert.pem>] [--copy-to <dir|[user@]host:/path>] <dir>" >&2; exit 2; }
parse_backup_options "$@" || usage
[[ ${#ARGS[@]} -eq 1 ]] || usage
OUT=${ARGS[0]%/}
PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
dc() { docker compose -p "$PROJECT" "$@"; }
psql_owner() { dc exec -T postgres psql -U openedr -d openedr -XtAq -c "$1" </dev/null; }
umask 077
[[ ! -e $OUT && ! -e $OUT.tar.cms ]] || die "$OUT already exists"
mode=$(psql_owner "SHOW archive_mode")
[[ $mode == on ]] || die "archive_mode is '$mode' on postgres: without the WAL archive a base backup cannot be rolled forward"
# shellcheck disable=SC2154  # status is assigned inside the trap itself
trap 'status=$?; [[ $status -eq 0 ]] || rm -rf "$OUT"' EXIT
mkdir -p "$OUT"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
label="openedr-$PROJECT-$(date -u +%Y%m%dT%H%M%SZ)"
# One tar on stdout (the platform uses no extra tablespace); local socket, owner role (replication).
dc exec -T postgres pg_basebackup -U openedr -D - -Ft -X none --checkpoint=fast --label="$label" </dev/null \
  | gzip -1 > "$OUT/base.tar.gz"
start_wal=$(gzip -dc "$OUT/base.tar.gz" | tar -xOf - backup_label \
  | sed -n 's/^START WAL LOCATION: .*(file \([0-9A-F]\{24\}\)).*/\1/p')
[[ -n $start_wal ]] || die "base.tar.gz has no readable backup_label"
version=$(psql_owner "SHOW server_version")
manifest_write "$OUT"
printf '{"kind":"pg_basebackup","label":"%s","started":"%s","finished":"%s","project":"%s","start_wal":"%s","server_version":"%s"}\n' \
  "$label" "$started" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PROJECT" "$start_wal" "$version" > "$OUT/backup.json"
echo "base backup written to $OUT (label $label, first WAL segment $start_wal)"
echo "WAL older than $start_wal is needed only by older base backups; once those are deleted:"
echo "  docker compose exec postgres pg_archivecleanup -x .gz /var/lib/postgresql/wal-archive $start_wal"
if [[ -n $ENCRYPT_TO ]]; then
  encrypt_dir "$OUT" "$ENCRYPT_TO"
  [[ -z $COPY_TO ]] || copy_off_host "$OUT.tar.cms" "$COPY_TO"
fi
