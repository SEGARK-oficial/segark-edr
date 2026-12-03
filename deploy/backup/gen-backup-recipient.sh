#!/usr/bin/env bash
# Create the key pair that backups are encrypted to. Run it OFFLINE, on the operator's workstation
# or the machine that will restore, NEVER on the platform host:
#
#   gen-backup-recipient.sh [--no-passphrase] <out-dir> [<common name>]
#
#   <out-dir>/backup-recipient.key  private key (RSA 4096, PKCS#8, AES-256 passphrase unless
#                                   --no-passphrase). Keep it offline (password manager, HSM/token,
#                                   offline media in a safe); it is the only way to read a backup.
#   <out-dir>/backup-recipient.crt  certificate (public). Copy ONLY this file to the platform host and
#                                   pass it to backup.sh --encrypt-to (or BACKUP_RECIPIENT_CERT).
#
# The passphrase is prompted for (twice for the key, once more to self-sign), unless
# BACKUP_KEY_PASSOUT names an openssl pass source (env:VAR, file:path). Losing the key or the
# passphrase loses every backup made for it: keep two copies in separate places. To rotate, create
# a new pair, switch BACKUP_RECIPIENT_CERT, and keep the old key as long as its backups are retained.
# OPENSSL selects the openssl binary (LibreSSL and OpenSSL 3 both work).
set -euo pipefail
OPENSSL=${OPENSSL:-openssl}
usage() { echo "usage: $0 [--no-passphrase] <out-dir> [<common name>]" >&2; exit 2; }
CIPHER=-aes-256-cbc
if [[ ${1:-} == --no-passphrase ]]; then CIPHER=""; shift; fi
[[ $# -ge 1 && $# -le 2 && ${1:-} != -* ]] || usage
OUT=$1
CN=${2:-SEGARK EDR backup recipient}
KEY=$OUT/backup-recipient.key
CRT=$OUT/backup-recipient.crt
[[ ! -e $KEY && ! -e $CRT ]] || { echo "$KEY or $CRT already exists; refusing to overwrite" >&2; exit 1; }
umask 077
mkdir -p "$OUT"
passout=() passin=()
if [[ -n $CIPHER && -n ${BACKUP_KEY_PASSOUT:-} ]]; then
  passout=(-pass "$BACKUP_KEY_PASSOUT"); passin=(-passin "$BACKUP_KEY_PASSOUT")
fi
# shellcheck disable=SC2086
"$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 $CIPHER ${passout[@]+"${passout[@]}"} -out "$KEY"
"$OPENSSL" req -new -x509 -key "$KEY" ${passin[@]+"${passin[@]}"} -sha256 -days 3650 -subj "/CN=$CN" \
  -addext "keyUsage=critical,keyEncipherment" -addext "basicConstraints=critical,CA:FALSE" -out "$CRT"
chmod 600 "$KEY"
chmod 644 "$CRT"
echo "private key : $KEY (keep it OFFLINE; never copy it to the platform host)"
echo "certificate : $CRT (copy this one to the platform host)"
echo "fingerprint : $("$OPENSSL" x509 -in "$CRT" -noout -fingerprint -sha256 | sed 's/^.*=//')"
echo "              (backup.sh prints it on every encrypted backup: compare them)"
