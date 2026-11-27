#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
: "${ISOC_STATE_DIR:?private absolute local state directory required}"
: "${ISOC_SITES_FILE:?operator reviewed site config required}"
: "${ISOC_BASE_URL:?http://127.0.0.1:PORT required}"
[[ $ISOC_BASE_URL =~ ^http://127\.0\.0\.1:([0-9]+)$ ]] || { echo 'Only local development is allowed' >&2; exit 1; }
PORT=${BASH_REMATCH[1]}
export ISOC_HTTP_DEV_ONLY=1
exec .venv/bin/python -m uvicorn isoc_web.http_app:from_env --factory --host 127.0.0.1 --port "$PORT" --no-proxy-headers --no-access-log --workers 1
