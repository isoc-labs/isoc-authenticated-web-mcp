#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -x .venv/bin/python ]]; then PY=.venv/bin/python; else PY=python3; fi
if [[ -z ${ISOC_TEST_CHROMIUM:-} ]]; then
  ISOC_TEST_CHROMIUM=$("$PY" -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()')
  export ISOC_TEST_CHROMIUM
fi
if [[ $# -eq 0 ]]; then set -- tests; fi
exec "$PY" -m pytest -q "$@"
