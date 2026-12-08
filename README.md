# ISOC Authenticated Web MCP

AI access to authenticated technical documentation using each connection's own authorized website session. The normative scope is [PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md).

- MCP endpoint: https://browser.isoc.ooo/mcp (production; OAuth compatibility update deployed 2026-11-30).
- Five tools: authenticate, auth_status, search, fetch, logout.
- Accountless OAuth consent; website login through a short-lived private link.
- HTTP-only Rust runtime; no server-side browser or external identity provider.
- Candidate: user-selected protected HTTPS URLs, without a required site/vendor configuration file.
- Candidate: origin-wide authorized fetch and context-specific published-index discovery (MadCap), with explicitly partial linked-page search when no supported index is found. Legacy native search adapters remain compatible.

## Build and test

Use the pinned Rust toolchain, a C build toolchain, and OpenSSL for the local synthetic HTTPS fixture. Run `bash scripts/ci/rust-quality.sh` and `bash scripts/ci/rust-supply-chain.sh`. The service executable is `target/release/isoc-server`. See [MCP_CLIENTS.md](docs/MCP_CLIENTS.md) / [한국어](docs/MCP_CLIENTS.ko.md) for the production multi-client connection guide and qualification status. See [OPERATIONS.md](docs/OPERATIONS.md) for deployment and [USER_ACCEPTANCE.md](docs/USER_ACCEPTANCE.md) for real-client testing.

The Python prototype and its product dependencies and browser tests have been retired. Historical evidence remains in Git history. Python tooling used by Engineering System or the standalone protocol smoke is not a product runtime dependency.

ChatGPT, Claude, Claude Code 2.1.332 and Codex 0.172.0 passed scoped actual-client E2E on runtime source 70dfaff, now deployed in production. Existing production ChatGPT authentication and search/fetch survived the update. See the client guides and operations record for the distinction between scoped operational acceptance and the outstanding formal product release gates.
