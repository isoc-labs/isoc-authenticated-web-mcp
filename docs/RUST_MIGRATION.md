# Rust Core Engine migration

Owner direction 2026-11-27: Rust becomes the primary engine; Python remains only as the reference during migration and, if JavaScript rendering is needed, as a minimal Playwright worker. Nothing here is deployed; `https://browser.isoc.ooo/mcp` stays fail-closed (HTTP 503) until the new engine passes its gates.

Status legend used below: **verified** = observed by an executed test in this repository; **unverified** = not executed; **design** = decision, not yet implemented.

## Phase 1 — independent audit of the Python reference

Reference baseline: `main` @ `e2f7e4a`, 55 passed / 1 skipped (opt-in live probe) on dev-atlas with Chromium 1255. The Python results are **not** evidence for the Rust engine.

New reference suite `tests/test_connection_oauth.py` (17 tests: real MCP SDK client + real OAuth endpoints in-process under the staging Host/TLS policy, plus real Chromium). Result against Python: 11 pass, 6 fail. The failures are defects in the reference, recorded here so Rust does not inherit them.

### Defects confirmed by executed tests

| # | Defect | Evidence | Rust requirement |
|---|--------|----------|------------------|
| D1 | The consent form can never be approved in a real browser. Chromium sends `Origin: null` on the form POST because the page is served with `Referrer-Policy: no-referrer`; `consent_submit` accepts only `Origin == issuer` and returns 403. Mocked clients hid this. | `test_real_chromium_consent_screen_…` (Chromium request log: `POST /connect origin=null`) | Consent pages use `Referrer-Policy: same-origin`. CSRF defence is the request-bound random id + `__Host-` HttpOnly SameSite=Strict cookie + `Sec-Fetch-Site`/`Origin` check that treats `null` as acceptable only together with a valid cookie binding. Covered by a real-browser test. |
| D2 | Anonymous registration exhaustion is permanent: cap of 200 clients, every client lives 90 days even if it never connects, so 200 anonymous POSTs lock registration for 90 days. | `test_registration_flood_…` | Unconnected clients expire in about one hour; connected clients are not counted against the anonymous cap; flood never affects connected users. |
| D3 | Connections are unbounded: one registered client can mint unlimited connections through scripted consent. | `test_live_connections_are_bounded_…` | Hard cap on live connections enforced at authorization time (before consent) and at token exchange; revocation frees capacity at once. |
| D4 | Connections that never made an MCP call live 30 days. | `test_connections_never_used_…` | Never-used connections are reclaimed after 24 h; used ones keep the 30-day absolute lifetime. |
| D5 | Public clients cannot revoke: the SDK revocation model requires a `client_secret` field, so a standard RFC 7009 request from a public client returns 400 and the connection stays alive. | `test_revoked_connection_…` | `client_secret` optional for `token_endpoint_auth_method=none`. |
| D6 | The ingress example has no rate limits for the public OAuth endpoints. | `test_staging_launcher_and_ingress_example_…` | Rust applies in-process per-endpoint limits and the nginx unit ships `limit_req`. The live vhost is not touched without operator approval. |

### Additional design problems found by reading the code (not yet proven by a test)

* **Parallel tool calls are rejected.** `HttpService.operation` raises `Busy` when the same subject already has any operation active, so an AI client issuing two `fetch` calls at once gets an error. Rust: per-subject bounded concurrency (semaphore) while keeping the 20 active-subject admission limit and a retryable overload response for the 21st subject.
* **Consent screen identifies the client only by callback hostname.** `client_name` is dropped at registration and an attacker can register their own ChatGPT callback and send the victim a consent link. Website logins are issued as links, so a link obtained by an attacker's connection can be sent to a victim ("login phishing"). Design: show only the facts the server can verify, add a visible warning that approval lets this AI connection use the user's later website sign-ins, and keep per-connection login grants single use and short lived. Residual risk is documented, not removed.
* **Global mutable state in one process** (`pending`, `grants`, `logins` dictionaries; single ASGI worker). Rust: explicit state machines per object with bounded, typed tables.
* **Text offsets are Unicode characters** in the `fetch` contract. Rust must count `char`s, not bytes, and keep the 20,000-character window and SHA-256 revision semantics.
* **Revision and login state are derived from heuristic HTML signals** (`content_marker`, form shapes). Kept as configuration, but the form handling becomes an explicit state machine (`LoginForm` → `AwaitingCode` → `Authenticated`).

### Properties the Python reference already satisfies (verified; Rust must match)

Discovery metadata and protected-resource metadata; DCR restricted to ChatGPT callbacks plus an exact-HTTPS operator allowlist; PKCE S256 only; resource audience, scope and redirect validation; codes are single use, client and redirect bound, 90 s lifetime, concurrency-safe (4 parallel redemptions: exactly one succeeds); consent request bound to the first browser, single use, 5 minute lifetime, deny path with `iss`; 15 minute access tokens, rotating refresh tokens, 30 day absolute connection lifetime that refresh does not extend; revocation by a different client does nothing; independent random subject per approval even for one client; sessions isolated between connections; restart restores tokens, codes and encrypted website profiles; website expiry and logout are per connection; no token, code, secret, OTP, email or website cookie appears in logs or in plaintext state files; bounded `/authorize` pending table with recovery.

### Not verified (do not claim)

Real ChatGPT/Claude connection, real Stellar Cyber login and search through the new path, mobile login screen restoration, Claude's callback URL allowlisting, 20-user capacity on this host, browser fallback isolation, backup/restore of the new store, performance comparison.

## Feature migration matrix

| Python module | Responsibility | Rust target | Disposition |
|---------------|----------------|-------------|-------------|
| `https_transport.py` | public-origin check, URL ambiguity rules, public-IP classification, DNS pinning | `isoc-net` | redesign: typed `HttpsOrigin`/`SiteUrl`, resolver hook that returns only validated public addresses, manual redirect handling |
| `site_http.py` | site config, HTML extraction, form login, fetch, search | `isoc-site` | redesign: typed form state machine, `scraper`/html5ever extraction, same MCP result shapes |
| `madcap.py` | data-only MadCap index reader | `isoc-site::madcap` | port semantics, new tokenizer, fuzz target, same size budgets |
| `http_service.py` | admission, login grants, logins, queries, logout | `isoc-core` | redesign: per-subject concurrency, explicit grant/login lifecycle |
| `connection_oauth.py` | accountless OAuth provider | `isoc-oauth` | redesign with D1–D6 fixed; implemented in-house on audited primitives (see below) |
| `state.py`, `backup.py` | encrypted profiles, identity DB, offline backup | `isoc-store` | new format (AEAD bound to subject and origin); existing Fernet profiles are not migrated, the user signs in again |
| `http_app.py`, `handoff_http.py` | MCP tools, login handoff UI, middleware | `isoc-server` | axum + rmcp; static handoff UI kept |
| `oauth.py`, keycloak scripts/config, `trial_app.py`, `http_engine.py`, `app.py`, `browser.py` | external IdP, one-off trial, fixture-only paths | none | retire in Phase 5 (Git history preserves them) |
| Playwright usage | browser fallback | `worker/` (Python, later) | only for JavaScript-required sites, supervised by Rust |

Each reference test maps to a Rust test of the same behaviour; the Python tests are never counted as Rust results.

## Rust design decisions

* Toolchain pinned by `rust-toolchain.toml`; dependencies pinned in `Cargo.lock`; `cargo audit`, `cargo deny`, `clippy -D warnings`, `rustfmt --check` are CI gates.
* Library review (crates.io, 2026-11-27): tokio 1.54, axum 0.8, hyper 1.13, reqwest 0.13, rustls 0.23, rmcp 3.12 (official SDK, updated 2026-11-26), rusqlite 0.43, aes-gcm / chacha20poly1305 0.11 (RustCrypto), sha2 0.11, scraper 0.29, hickory-resolver 0.26, proptest 1.12. `oauth2` is client-only and `oxide-auth` has had no release since 2024-06, so the authorization server endpoints (DCR, consent, token, revoke) are written in-house, strictly limited to the standards RFC 6749, 7636, 7591, 7009, 8707, 9207, using only vetted primitives for hashing, constant-time comparison and randomness. No custom cryptography.
* Make invalid states unrepresentable: `SiteUrl` can only be built by the network policy; resolved addresses are a distinct type that only contains public addresses; connection state is an enum (`Pending → Active → Revoked | Expired`).
* No unbounded queues or task spawning; every table has a capacity and an expiry; no `unsafe`.

## Test and CI policy (owner decision 2026-11-28)

* **Development CI is for functional checks; production security checks run on the release candidate.** Test infrastructure is not the product, so it stays small.
* **Chromium sandbox.** Mock-site, mock-credential browser tests may run without the Chromium sandbox only inside the isolated one-shot GitHub Actions environment (`scripts/test.sh` sets `ISOC_TEST_NO_SANDBOX`, and the tests honour it only when `GITHUB_ACTIONS=true`). Local runs keep the sandbox. Production code (`src/isoc_web/browser.py`, and the Rust-managed browser worker) always runs the browser sandboxed and per-user isolated, and any environment handling real credentials or real sites keeps both.
* **Independent pipelines.** Rust has its own native workflow (`.github/workflows/rust.yml`: quality and supply-chain jobs, own runners, no Python). The Python suites stay in the shared Engineering System job. A Python or browser-environment failure cannot stop Rust CI, and the reverse.
* **Legacy removal.** A Python feature, its tests and its code are removed only after the Rust replacement has passed an equivalent functional check. Nothing is deleted or skipped before that. `tests/test_connection_oauth.py` is a requirements spec for Rust, not a Python CI gate (it is not in any scenario command).
* **Supply chain.** `cargo-deny`/`cargo-audit` run as pinned, hash-verified release binaries.
