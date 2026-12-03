#!/usr/bin/env bash
# Copy the PostgreSQL WAL archive out of the pg-wal-archive volume into <dir> (another disk, or a
# directory you synchronise off the host), incrementally: files already in <dir> are skipped,
# nothing is ever overwritten, and every new file is checked (gzip -t and SHA-256 against the
# volume) in a staging directory before it is moved into place. Run it from cron as often as your
# recovery point objective demands (the archive itself gets a segment at least every
# OPENEDR_PG_ARCHIVE_TIMEOUT seconds while the database is written to).
# usage: pg-wal-export.sh <dir>   (run from deploy/, the stack must be up)
set -euo pipefail
. "$(dirname "$0")/lib.sh"
[[ $# -eq 1 && $1 != -* ]] || { echo "usage: $0 <dir>" >&2; exit 2; }
DEST=${1%/}
PROJECT=${COMPOSE_PROJECT_NAME:-openedr}
dc() { docker compose -p "$PROJECT" "$@"; }
ARCHIVE=/var/lib/postgresql/wal-archive
umask 077
mkdir -p "$DEST"
# Completed archive files only (<name>.gz); in-flight copies are <name>.gz.part.
all=$(dc exec -T postgres sh -c "cd $ARCHIVE && ls -1" </dev/null \
  | grep -E '^[0-9A-F]{8}([0-9A-F]{16}(\.[0-9A-F]{8}\.backup|\.partial)?|\.history)\.gz$' || true)
new=()
for f in $all; do [[ -e "$DEST/$f" ]] || new+=("$f"); done
total=$(printf '%s\n' "$all" | grep -c . || true)
if [[ ${#new[@]} -eq 0 ]]; then echo "wal export: $DEST is up to date ($total files)"; exit 0; fi
stage=$(mktemp -d "$DEST/.incoming.XXXXXX")
trap 'rm -rf "$stage"' EXIT
printf '%s\n' "${new[@]}" > "$stage/.list"
dc exec -T postgres sh -c "cd $ARCHIVE && tar -cf - -T -" < "$stage/.list" | tar -xf - -C "$stage"
dc exec -T postgres sh -c "cd $ARCHIVE && xargs sha256sum" < "$stage/.list" > "$stage/.sums"
( cd "$stage" && $SHA256 -c .sums --quiet ) || die "copied WAL files do not match the archive"
for f in "${new[@]}"; do
  gzip -t "$stage/$f" || die "$f is not a valid gzip file"
  [[ ! -e "$DEST/$f" ]] || die "$DEST/$f appeared meanwhile; refusing to overwrite"
  mv "$stage/$f" "$DEST/$f"
done
echo "wal export: ${#new[@]} new file(s) copied to $DEST ($total in the archive)"
