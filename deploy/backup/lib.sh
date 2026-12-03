# shellcheck shell=bash
# Shared helpers of the backup scripts (sourced, never executed). bash >= 3.2 (macOS) and Linux.
#
# Encryption is public-key CMS (`openssl cms -encrypt`): the platform host only ever holds the
# recipient CERTIFICATE; the private key stays offline (gen-backup-recipient.sh). Key transport is
# RSA-OAEP/SHA-256; content encryption is AES-256-GCM (authenticated) when $OPENSSL is OpenSSL >= 3,
# else AES-256-CBC (LibreSSL writes AES-GCM CMS files that nothing can decrypt, seen with LibreSSL
# 3.3.6 on macOS). With CBC, integrity comes from the SHA-256 manifest inside the archive and the
# SHA-256 of the encrypted file (<file>.sha256, and the digest you record off the host).
#
# Environment: OPENSSL (openssl binary, e.g. /opt/homebrew/opt/openssl@3/bin/openssl on macOS),
# BACKUP_CMS_CIPHER (aes-256-gcm|aes-256-cbc, forces the content cipher), BACKUP_KEY_PASSIN
# (openssl -passin source for an encrypted private key, e.g. env:VAR or file:path; default: prompt),
# BACKUP_WORK_DIR (where a decrypted backup is staged; default: next to the encrypted file).

OPENSSL=${OPENSSL:-openssl}

die() { echo "$(basename "$0"): $*" >&2; exit 1; }

# SHA-256 tool: shasum (macOS, most Linux) or sha256sum (coreutils/busybox). Same output format.
if command -v shasum >/dev/null 2>&1; then SHA256="shasum -a 256"; else SHA256="sha256sum"; fi

sha256_of() { $SHA256 "$1" | awk '{print $1}'; }

# MANIFEST.sha256 of every file under <dir> (paths relative to it, sorted), as before.
manifest_write() {
  ( cd "$1" && find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 $SHA256 > MANIFEST.sha256 )
}

manifest_verify() {
  [[ -f "$1/MANIFEST.sha256" ]] || return 1
  ( cd "$1" && $SHA256 -c MANIFEST.sha256 --quiet )
}

# Optional settings may also come from the stack's env file: BACKUP_ENV_FILE, else the first entry of
# COMPOSE_ENV_FILES, else deploy/.env. Only the keys asked for are read from it.
env_or_dotenv() {  # <VAR>: value from the environment, else from the env file
  local name=$1 file value
  file=${BACKUP_ENV_FILE:-${COMPOSE_ENV_FILES:-.env}}
  file=${file%%,*}
  eval "value=\${$name:-}"
  if [[ -z $value && -f $file ]]; then
    value=$(sed -n "s/^${name}=//p" "$file" | tail -n 1)
    value=${value%\"}; value=${value#\"}
  fi
  printf '%s' "$value"
}

openssl_is_v3() {
  case $("$OPENSSL" version 2>/dev/null) in "OpenSSL 3."* | "OpenSSL 4."*) return 0 ;; *) return 1 ;; esac
}

cms_cipher() {
  local cipher=${BACKUP_CMS_CIPHER:-}
  if [[ -z $cipher ]]; then
    if openssl_is_v3; then cipher=aes-256-gcm; else cipher=aes-256-cbc; fi
  fi
  case $cipher in
    aes-256-gcm) openssl_is_v3 || die "AES-256-GCM needs OpenSSL >= 3 (found: $("$OPENSSL" version)); set OPENSSL or BACKUP_CMS_CIPHER=aes-256-cbc" ;;
    aes-256-cbc) ;;
    *) die "BACKUP_CMS_CIPHER must be aes-256-gcm or aes-256-cbc" ;;
  esac
  printf '%s' "$cipher"
}

# The recipient file must be a certificate and nothing else: a private key never belongs here.
check_recipient_cert() {
  local cert=$1
  [[ -f $cert && -r $cert ]] || die "recipient certificate $cert is not a readable file"
  if grep -q 'PRIVATE KEY' "$cert"; then
    die "$cert contains a PRIVATE KEY: give the backup scripts only the recipient certificate; the key stays offline"
  fi
  "$OPENSSL" x509 -in "$cert" -noout >/dev/null 2>&1 || die "$cert is not a PEM X.509 certificate"
  "$OPENSSL" x509 -in "$cert" -noout -checkend 0 >/dev/null 2>&1 \
    || echo "warning: recipient certificate $cert has expired (encryption still works; plan a new key pair)" >&2
}

cert_fingerprint() { "$OPENSSL" x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//'; }

# bsdtar (macOS) would add AppleDouble files and xattr headers; GNU tar knows neither flag.
tar_create_flags() {
  if tar --version 2>/dev/null | grep -q bsdtar; then printf '%s' "--no-mac-metadata --no-xattrs --no-acls"; fi
}

# encrypt_dir <dir> <recipient-cert>: <dir>.tar.cms + <dir>.tar.cms.sha256, then removes <dir>.
# The tar stream goes straight into openssl: no plaintext archive is ever written.
encrypt_dir() {
  local dir=${1%/} cert=$2 cipher out
  cipher=$(cms_cipher)
  out="$dir.tar.cms"
  [[ ! -e $out ]] || die "$out already exists"
  # shellcheck disable=SC2046
  ( cd "$dir" && COPYFILE_DISABLE=1 tar $(tar_create_flags) -cf - . ) \
    | "$OPENSSL" cms -encrypt -binary -stream "-$cipher" -outform DER -out "$out.part" \
        -recip "$cert" -keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 \
    || { rm -f "$out.part"; die "encryption failed"; }
  mv "$out.part" "$out"
  ( cd "$(dirname "$out")" && $SHA256 "$(basename "$out")" > "$(basename "$out").sha256" )
  rm -rf "$dir"
  echo "encrypted: $out (cms $cipher, rsa-oaep-sha256, recipient sha256 fingerprint $(cert_fingerprint "$cert"))"
  echo "sha256: $(sha256_of "$out")  (record it off the host: restore.sh --expect-sha256)"
}

# verify_encrypted <file> [expected-sha256]: the sidecar <file>.sha256 (if present) and the digest
# recorded off the host (if given) must both match.
verify_encrypted() {
  local file=$1 expect=${2:-} got side
  got=$(sha256_of "$file")
  if [[ -f "$file.sha256" ]]; then
    side=$(awk '{print $1}' "$file.sha256")
    [[ $side == "$got" ]] || die "$file does not match $file.sha256: altered or corrupted; aborting"
  elif [[ -z $expect ]]; then
    echo "warning: no $file.sha256 and no --expect-sha256: relying on the inner manifest only" >&2
  fi
  if [[ -n $expect ]]; then
    [[ $(printf '%s' "$expect" | tr 'A-F' 'a-f') == "$got" ]] || die "$file sha256 $got differs from the expected $expect; aborting"
  fi
}

# Only plain files and directories with ordinary relative names may come out of a backup archive
# (anyone holding the public certificate can produce a validly encrypted file).
check_archive_members() {
  local tarfile=$1 bad
  bad=$(tar -tvf "$tarfile" | awk '{print substr($1,1,1)}' | grep -v '^[-d]$' | head -n 1 || true)
  [[ -z $bad ]] || die "archive contains a link or special file; refusing it"
  bad=$(tar -tf "$tarfile" | grep -Ev '^(\./)?([A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]*$' | head -n 1 || true)
  [[ -z $bad ]] || die "archive contains an unexpected member name; refusing it"
  if tar -tf "$tarfile" | grep -Eq '(^|/)\.\.(/|$)'; then die "archive contains '..'; refusing it"; fi
}

# decrypt_to_dir <file.tar.cms> <key.pem> <out-dir>: decrypts, checks the members, extracts.
decrypt_to_dir() {
  local file=$1 key=$2 out=$3
  [[ -f $key && -r $key ]] || die "private key $key is not readable"
  # shellcheck disable=SC2086
  "$OPENSSL" cms -decrypt -binary -inform DER -in "$file" -inkey "$key" \
      ${BACKUP_KEY_PASSIN:+-passin "$BACKUP_KEY_PASSIN"} -out "$out/.payload.tar" 2>"$out/.openssl.err" \
    || { sed 's/^/  openssl: /' "$out/.openssl.err" | head -n 3 >&2; die "decryption failed: wrong key, or the file was altered"; }
  rm -f "$out/.openssl.err"
  check_archive_members "$out/.payload.tar"
  tar -xf "$out/.payload.tar" -C "$out"
  rm -f "$out/.payload.tar"
}

# Staging directory for a decrypted backup (0700), removed on exit by the caller's trap.
decrypt_workdir() {
  local base=${BACKUP_WORK_DIR:-$(dirname "$1")}
  mktemp -d "$base/.openedr-decrypted.XXXXXX"
}

valid_dest() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9_.@:/+-]+$'; }

# copy_off_host <file> <dest>: <dest> is a local directory (e.g. a mount of other storage) or an
# ssh destination [user@]host:/path (rsync over ssh). Never overwrites; verified by SHA-256 after
# the copy (on the remote side through ssh).
copy_off_host() {
  local file=$1 dest=${2%/} base want got host path
  base=$(basename "$file")
  want=$(sha256_of "$file")
  valid_dest "$dest" || die "--copy-to: unsupported characters in $dest"
  case $dest in
    /* | ./* | ../*) host="" ;;
    *:*) host=${dest%%:*}; path=${dest#*:}; [[ -n $path ]] || path=. ;;
    *) host="" ;;
  esac
  if [[ -z $host ]]; then
    mkdir -p "$dest"
    [[ ! -e "$dest/$base" ]] || die "$dest/$base already exists; refusing to overwrite"
    cp "$file" "$dest/$base.part" && mv "$dest/$base.part" "$dest/$base"
    [[ ! -f "$file.sha256" ]] || cp "$file.sha256" "$dest/$base.sha256"
    got=$(sha256_of "$dest/$base")
  else
    command -v rsync >/dev/null 2>&1 || die "rsync is required for an ssh destination"
    rsync -t --ignore-existing --chmod=F600 -e ssh -- "$file" "$file.sha256" "$host:$path/" \
      || die "rsync to $dest failed"
    got=$(ssh -- "$host" "sha256sum -- '$path/$base' 2>/dev/null || shasum -a 256 -- '$path/$base'" | awk '{print $1}')
  fi
  [[ $got == "$want" ]] || die "off-host copy $dest/$base does not match (sha256 $got, expected $want)"
  echo "copied to $dest/$base (sha256 verified)"
}

# Common options of backup.sh and pg-basebackup.sh; sets ENCRYPT_TO, COPY_TO and ARGS (positional).
parse_backup_options() {
  ENCRYPT_TO=$(env_or_dotenv BACKUP_RECIPIENT_CERT)
  COPY_TO=$(env_or_dotenv BACKUP_COPY_TO)
  ARGS=()
  while [[ $# -gt 0 ]]; do
    case $1 in
      --encrypt-to) [[ $# -ge 2 ]] || return 2; ENCRYPT_TO=$2; shift 2 ;;
      --encrypt-to=*) ENCRYPT_TO=${1#*=}; shift ;;
      --copy-to) [[ $# -ge 2 ]] || return 2; COPY_TO=$2; shift 2 ;;
      --copy-to=*) COPY_TO=${1#*=}; shift ;;
      --) shift; while [[ $# -gt 0 ]]; do ARGS+=("$1"); shift; done ;;
      -h | --help) return 2 ;;
      -*) return 2 ;;
      *) ARGS+=("$1"); shift ;;
    esac
  done
  if [[ -n $COPY_TO && -z $ENCRYPT_TO ]]; then
    die "--copy-to needs --encrypt-to (or BACKUP_RECIPIENT_CERT): backups never leave the host in clear"
  fi
  [[ -z $ENCRYPT_TO ]] || check_recipient_cert "$ENCRYPT_TO"
  [[ -z $ENCRYPT_TO ]] || cms_cipher >/dev/null
  return 0
}
