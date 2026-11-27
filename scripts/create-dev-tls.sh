#!/usr/bin/env bash
# Explicit operator action: create a fresh, isolated development TLS keypair.
# Does not install trust, bind a port, modify an existing certificate, or deploy.
set -euo pipefail
umask 077
[[ $# == 1 && $1 = /* ]] || { echo "usage: $0 NEW_ABSOLUTE_DIRECTORY" >&2; exit 2; }
D=$1
[[ ! -e $D && ! -L $D ]] || { echo 'Destination already exists; preserving it' >&2; exit 1; }
mkdir -m 0700 -- "$D"
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 7 -subj '/CN=ISOC local development' \
  -addext 'subjectAltName=IP:127.0.0.1' -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature,keyEncipherment' -addext 'extendedKeyUsage=serverAuth' \
  -keyout "$D/server.key" -out "$D/server.crt" 2>/dev/null
chmod 0600 "$D/server.key"
chmod 0644 "$D/server.crt"
openssl x509 -in "$D/server.crt" -noout -fingerprint -sha256 -dates
printf 'Certificate: %s/server.crt\nPrivate key remains on the development server.\n' "$D"
