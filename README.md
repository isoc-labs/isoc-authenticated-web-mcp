# ISOC Authenticated Web MCP

Self-hosted AI access to web documentation under each user's own authorized session. No shared operator credentials, manual member registry, hosted-browser subscription or LLM API. Intended user flow: add the remote MCP URL; ask the AI to authenticate a website; follow a private login link; then ask ordinary questions. Reauthenticate when the website expires its session.

## Development status

0.1.0.dev0: **local synthetic fixture only**, not an Internet-facing service. Uses official MCP SDK Streamable HTTP and Playwright, with encrypted subject-bound profiles, HTTP-first authenticated search/fetch for the local fixture, and a separate sandboxed Chromium process for human login and browser fallback. The prototype intentionally rejects external websites. No real OAuth server or actual external AI client certification yet. Do not expose through a proxy or use real website passwords in this build.

Tools: `authenticate(website)`, `auth_status(website)`, `search(website, query)`, `fetch(url)`, `logout(website)`. Search returns source URLs and titles; fetch returns text and provenance. Logout deletes local state, not the upstream site's server-side session. Credentials belong in the human-operated login view, not MCP arguments.

## Reproduce development tests

Python 3.12; install pinned dependencies in a project virtualenv. Chromium sandbox support is required. Existing browser executable can be selected using `ISOC_TEST_CHROMIUM`. If Playwright's bundled Node has a missing runtime library, use the documented `PLAYWRIGHT_NODEJS_PATH` override with a compatible Node installation.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m playwright install chromium
bash scripts/test.sh
```

The test suite starts its own local mock website and MCP listener, uses actual browser clicks in the login view, exercises two independent MCP client connections and stops the listeners. It does not require actual site credentials. `docs/DESIGN.md`, `docs/ROADMAP.md`, `docs/USER_ACCEPTANCE.md` describe the remaining trust boundaries and production gates.

For a local-only development service with an operator-controlled synthetic fixture, use `ISOC_LOCAL_FIXTURE_ONLY=1`, `ISOC_STATE_DIR`, `ISOC_FIXTURE_ORIGIN`, `ISOC_CHROMIUM`, `ISOC_BASE_URL`, and `uvicorn isoc_web.app:from_env --factory --host 127.0.0.1 --port PORT --no-proxy-headers --no-access-log`. The base URL and port must match. Test token generation: `.venv/bin/python -m isoc_web.app dev-provision PRIVATE_STATE_DIR` with the service stopped; output is sensitive and must not be logged. Production provisioning is not implemented. See `docs/OPERATIONS.md` for state backup and limitations.
