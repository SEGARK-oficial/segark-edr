#!/usr/bin/env bash
# Consistent backup of both stores into <dir>: PostgreSQL (pg_dump custom format) and every
# ClickHouse table of the platform database (Native format, with its DDL), plus a SHA-256 manifest.
# Materialized views are saved as DDL only (their data lives in the target tables).
# usage: backup.sh [--encrypt-to <recipient-cert.pem>] [--copy-to <dir | [user@]host:/path>] <dir>
#        (run from deploy/, the stack must be up; with external databases it dumps them over the network)
# Without options the output is the plain directory <dir>, exactly as before.
# --encrypt-to (or BACKUP_RECIPIENT_CERT): once the manifest is written, <dir> is packed and
#   encrypted with `openssl cms` to <dir>.tar.cms (+ <dir>.tar.cms.sha256) for the holder of the
#   private key, and the clear copy is removed. Only the CERTIFICATE is on this host
#   (gen-backup-recipient.sh, run offline, makes the pair). See lib.sh for the algorithms.
# --copy-to (or BACKUP_COPY_TO; needs --encrypt-to): copy the encrypted file off the host, to a
#   local directory (another disk, a network mount) or [user@]host:/path over ssh, then verify it by
#   SHA-256. BACKUP_RECIPIENT_CERT and BACKUP_COPY_TO may also be set in deploy/.env.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
usage() { echo "usage: $0 [--encrypt-to <recipient-cert.pem>] [--copy-to <dir|[user@]host:/path>] <dir>" >&2; exit 2; }
parse_backup_options "$@" || usage
[[ ${#ARGS[@]} -eq 1 ]] || usage
OUT=${ARGS[0]%/}
PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
dc() { docker compose -p "$PROJECT" "$@"; }
umask 077
if [[ -n $ENCRYPT_TO ]]; then
  [[ ! -e "$OUT.tar.cms" ]] || die "$OUT.tar.cms already exists"
  # A failed run must not leave a clear partial copy behind.
  # shellcheck disable=SC2154  # status is assigned inside the trap itself
  trap 'status=$?; [[ $status -eq 0 ]] || rm -rf "$OUT"' EXIT
fi
mkdir -p "$OUT/clickhouse/views"
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
# External databases (compose.banco-externo.yml, docs/BANCO-EXTERNO.md): the same backup, over the network.
PG_HOST=$(env_or_dotenv OPENEDR_PG_HOST)
if [[ -n $PG_HOST && $PG_HOST != postgres ]]; then
  PG_PORT=$(env_or_dotenv OPENEDR_PG_PORT); CH_URL=$(env_or_dotenv OPENEDR_CH_URL)
  [[ -n $CH_URL ]] || die "OPENEDR_PG_HOST is set but OPENEDR_CH_URL is not"
  # pg_dump must be as new as the server: the client image follows the newest supported PostgreSQL.
  PG_CLIENT_IMAGE=$(env_or_dotenv OPENEDR_PG_CLIENT_IMAGE)
  PG_CLIENT_IMAGE=${PG_CLIENT_IMAGE:-postgres:17-alpine@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73}
  PGPASSWORD=$(env_or_dotenv POSTGRES_PASSWORD) docker run --rm --network host -e PGPASSWORD -e PGSSLMODE=prefer \
    "$PG_CLIENT_IMAGE" pg_dump -h "$PG_HOST" -p "${PG_PORT:-5432}" -U openedr -d openedr --format=custom --no-owner \
    > "$OUT/postgres.dump"
  CH_AUTH="openedr:$(env_or_dotenv CLICKHOUSE_PASSWORD)"
  chq() { [[ $1 == -q ]] || die "chq: -q expected"; curl -sS --fail-with-body -u "$CH_AUTH" --data-binary "$2" "${CH_URL%/}/"; }
else
  dc exec -T postgres pg_dump -U openedr -d openedr --format=custom --no-owner > "$OUT/postgres.dump"
  chq() { dc exec -T clickhouse sh -c 'clickhouse-client --user "$CLICKHOUSE_USER" --password="$CLICKHOUSE_PASSWORD" "$@"' _ "$@"; }
fi
# The table list is read on fd 3: `docker compose exec` inherits stdin and would swallow it.
while IFS=$'\t' read -r table engine <&3; do
  if [[ $engine == MaterializedView ]]; then
    chq -q "SHOW CREATE TABLE openedr.${table} FORMAT TSVRaw" > "$OUT/clickhouse/views/${table}.sql"
  else
    chq -q "SHOW CREATE TABLE openedr.${table} FORMAT TSVRaw" > "$OUT/clickhouse/${table}.sql"
    chq -q "SELECT * FROM openedr.${table} FORMAT Native" > "$OUT/clickhouse/${table}.native"
  fi
done 3< <(chq -q "SELECT name, engine FROM system.tables WHERE database = 'openedr' AND NOT is_temporary ORDER BY name FORMAT TSV" </dev/null)
manifest_write "$OUT"
printf '{"started":"%s","finished":"%s","project":"%s"}\n' "$started" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PROJECT" > "$OUT/backup.json"
echo "backup written to $OUT"
if [[ -n $ENCRYPT_TO ]]; then
  encrypt_dir "$OUT" "$ENCRYPT_TO"
  [[ -z $COPY_TO ]] || copy_off_host "$OUT.tar.cms" "$COPY_TO"
fi
