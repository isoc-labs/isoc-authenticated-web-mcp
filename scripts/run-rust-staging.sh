#!/usr/bin/env bash
set -euo pipefail
: "${ISOC_BASE_URL:?required}"
: "${ISOC_BIND:?required loopback address}"
: "${ISOC_STATE_DIR:?required private state directory}"
: "${ISOC_SITES_FILE:?required explicit site config}"
: "${ISOC_SERVER_BIN:?required qualified Rust binary}"
umask 077
exec "$ISOC_SERVER_BIN"
