# ISOC Authenticated Web MCP

> Normative scope: docs/PRODUCT_SPEC.md (owner-approved HTTP-only Rust). Existing Python examples are migration-reference material until replaced; all server-side browser fallback and external identity-provider plans are superseded. Real user-browser approval and authentication remain in scope.


Self-hosted AI access to web documentation under each user's own authorized session. No shared operator credentials, manual member registry, hosted-browser subscription or LLM API. Intended user flow: add the remote MCP URL; ask the AI to authenticate a website; follow a private login link; then ask ordinary questions. Reauthenticate when the website expires its session.

## Development status

0.1.0.dev0: **original browser fixture application remains synthetic-only**, not an Internet-facing service. Uses official MCP SDK Streamable HTTP and Playwright, with encrypted subject-bound profiles, HTTP-first authenticated search/fetch for the local fixture, and a separate sandboxed Chromium process for human login and browser fallback. The original browser prototype intentionally rejects external websites; a separate local HTTP site adapter app is described below. No real OAuth server or actual external AI client certification yet. Do not expose through a proxy or use real website passwords in this build.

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

## HTTP site adapter development (second candidate)

The `isoc_web.http_app` ASGI app implements the same five MCP tools with configured HTTPS sites, real HTTP login forms, encrypted per-subject/site cookies, direct human multi-stage form handoff and a 20-active-subject limit. The development listener remains loopback-only, now requiring direct HTTPS for real-site mode (`scripts/run-http-dev.sh`). It does not expose the earlier fixture browser fallback to arbitrary external sites. Site definitions are operator-reviewed configuration, not arbitrary URLs supplied by MCP users. `config/sites.example.json` is the Stellar Cyber 7.1 MadCap adapter; actual single-user OTP and HTTP search/fetch have been verified. External OAuth connection and named user acceptance remain pending. `python scripts/probe_stellar.py` performs a real pre-auth HTTPS probe only; it never starts an email challenge. No protected content or credentials are copied from existing accounts.

Site definitions include exact origin, login prefix, protected probe, document prefix, content marker, optional verified search endpoint. If no search endpoint is defined, bounded linked-document search returns `partial_search`, not a site-wide success claim. JS-only sites need a qualified browser worker or a supported search API. HTTP egress validates every URL/redirect and resolves and pins public IP at connection, retains original TLS hostname/certificate verification, rejects private destinations and cross-origin redirects. No raw HTTP proxy or arbitrary browser control exposed.

Local launch: use `scripts/create-dev-tls.sh NEW_ABSOLUTE_DIRECTORY` to create a fresh short-lived certificate and private key, set `ISOC_STATE_DIR`, `ISOC_SITES_FILE`, `ISOC_BASE_URL=https://127.0.0.1:PORT`, `ISOC_TLS_CERT` and `ISOC_TLS_KEY`, then `bash scripts/run-http-dev.sh`. See `docs/OPERATIONS.md` for SSH forwarding and verification of the exact certificate. Local dev tokens are provisioned by the stopped-state CLI described above. Optional external OAuth verification: configure `ISOC_OAUTH_ISSUER`, `ISOC_OAUTH_PUBLIC_KEY`, `ISOC_OAUTH_KEY_ID` with a trusted issuer that issues RS256 RFC 9068 access tokens (`typ=at+jwt`, exact resource audience and `web:read` scope); real issuer registration, HTTPS service and key rotation are not configured or qualified. Stable subject derives from verified issuer+sub; no manual member database. Never publish this local HTTP listener or enter actual credentials until a private, TLS-protected test path has been approved and verified. No production deployment performed.

The optional staging entrypoint `scripts/run-http-staging.sh` requires a configured public HTTPS origin and the accountless connection authorization provider. It still listens only on loopback with backend TLS. `config/nginx-staging.example.conf` is an inactive example with verified backend TLS, exact Host and no trusted forwarded headers. The existing development ingress remains closed until accountless authorization is qualified. No production change is performed by these scripts. `ISOC_RUN_LIVE_PREAUTH=1` opts in to a test of the live Stellar login form through the MCP and private TLS handoff; it never submits email or OTP.

MadCap search reads the site-provided index data (exact word AND, up to 12 words, maximum 20 distinct document URLs, title match prioritized), not executable JavaScript. Each request checks live authentication, and retrieves bounded index chunks within the same HTTPS origin. It does not mirror documents or promise the browser search ranking/stemming. Long documents return a truncated flag when applicable.

Accountless connection: see docs/OAUTH_INTEGRATION.md. No Google Cloud account, external identity provider, member registration or separate email verification is required. A human confirms a new AI connection without entering personal information. Each authorization creates a different random subject; OAuth access/refresh tokens protect that connection, not a human account. Actual AI client E2E and new-provider qualification remain pending.

HTTP fetch returns at most 20,000 Unicode characters per response, with total_characters, next_offset and revision. To continue, use the same URL, next_offset and revision; if document_changed is returned, restart at offset zero. The current HTML response size limit remains 2 MiB. No document corpus is persisted.
