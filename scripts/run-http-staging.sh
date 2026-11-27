#!/usr/bin/env bash
# Candidate only: no ingress, DNS, issuer, or persistent service changes.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ISOC_STATE_DIR:?private state directory required}"
: "${ISOC_SITES_FILE:?reviewed site configuration required}"
: "${ISOC_BASE_URL:?public HTTPS origin required}"
: "${ISOC_OAUTH_ISSUER:?trusted OAuth issuer required}"
: "${ISOC_OAUTH_PUBLIC_KEY:?trusted issuer signing key file required}"
: "${ISOC_OAUTH_KEY_ID:?trusted issuer signing key id required}"
: "${ISOC_TLS_CERT:?backend certificate with public origin DNS SAN required}"
: "${ISOC_TLS_KEY:?private TLS key required}"
: "${ISOC_BACKEND_PORT:?unallocated loopback port required}"
[[ $ISOC_BACKEND_PORT =~ ^[0-9]+$ ]] || exit 2
[[ -f $ISOC_TLS_CERT && -f $ISOC_TLS_KEY && ! -L $ISOC_TLS_KEY && $(stat -c %a "$ISOC_TLS_KEY") == 600 ]] || { echo 'Missing or unsafe TLS keypair' >&2; exit 1; }
export ISOC_HTTP_STAGING_ONLY=1
exec .venv/bin/python -m uvicorn isoc_web.http_app:from_staging_env --factory --host 127.0.0.1 --port "$ISOC_BACKEND_PORT" --ssl-certfile "$ISOC_TLS_CERT" --ssl-keyfile "$ISOC_TLS_KEY" --no-proxy-headers --no-access-log --workers 1
