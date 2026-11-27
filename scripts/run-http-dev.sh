#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ISOC_STATE_DIR:?private absolute local state directory required}"
: "${ISOC_SITES_FILE:?operator reviewed site config required}"
: "${ISOC_BASE_URL:?https://127.0.0.1:PORT required}"
: "${ISOC_TLS_CERT:?trusted development server certificate required}"
: "${ISOC_TLS_KEY:?private development server key required}"
[[ $ISOC_BASE_URL =~ ^https://127\.0\.0\.1:([0-9]+)$ ]] || { echo 'Only direct local HTTPS development is allowed' >&2; exit 1; }
PORT=${BASH_REMATCH[1]}
[[ -f $ISOC_TLS_CERT && -f $ISOC_TLS_KEY && ! -L $ISOC_TLS_KEY ]] || { echo 'TLS certificate/key missing or unsafe' >&2; exit 1; }
[[ $(stat -c %a "$ISOC_TLS_KEY") == 600 ]] || { echo 'TLS key must be mode 0600' >&2; exit 1; }
export ISOC_HTTP_DEV_ONLY=1
exec .venv/bin/python -m uvicorn isoc_web.http_app:from_env --factory --host 127.0.0.1 --port "$PORT" --ssl-certfile "$ISOC_TLS_CERT" --ssl-keyfile "$ISOC_TLS_KEY" --no-proxy-headers --no-access-log --workers 1
