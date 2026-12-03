#!/usr/bin/env bash
# Creates (once) a private CA and the gateway/console TLS certificate, plus a RESERVE key whose pin
# is distributed to agents in advance. Renewing keeps the current key, so the agents' SPKI pin
# (tls.spki_pins in agentd.json) stays valid. Rotating to the reserve key is a deliberate step
# (see docs/OPERATIONS.md#tls-and-pins).
#
# usage: gen-server-cert.sh <out-dir> <dns-name> [ip]
set -euo pipefail
OUT=${1:?out dir}; DNS=${2:?dns name}; IP=${3:-}
umask 077
mkdir -p "$OUT"
cd "$OUT"
if [[ ! -f ca.key ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=SEGARK EDR Platform CA" -out ca.crt
fi
[[ -f server.key ]] || openssl ecparam -name prime256v1 -genkey -noout -out server.key
[[ -f reserve.key ]] || openssl ecparam -name prime256v1 -genkey -noout -out reserve.key
SAN="DNS:${DNS}"
[[ -n "$IP" ]] && SAN="${SAN},IP:${IP}"
openssl req -new -key server.key -subj "/CN=${DNS}" -out server.csr
printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n' "$SAN" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 397 -sha256 \
  -extfile server.ext -out server.crt
rm -f server.csr server.ext
chmod 0644 ca.crt server.crt
pin() { openssl pkey -in "$1" -pubout -outform DER | openssl dgst -sha256 -hex | awk '{print $NF}'; }  # OpenSSL prints 'SHA256(stdin)= <hex>', LibreSSL just '<hex>'
echo "spki_pin_primary=$(pin server.key)"
echo "spki_pin_reserve=$(pin reserve.key)"
echo "CA certificate for agents: $OUT/ca.crt (never ship ca.key)"
