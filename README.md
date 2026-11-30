# ISOC Authenticated Web MCP

AI access to authenticated technical documentation using each connection's own authorized website session. The normative scope is [PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md).

- MCP endpoint: https://browser.isoc.ooo/mcp (development acceptance; not production).
- Five tools: authenticate, auth_status, search, fetch, logout.
- Accountless OAuth consent; website login through a short-lived private link.
- HTTP-only Rust runtime; no server-side browser or external identity provider.
- Configured HTTPS sites; initial supported site is Stellar Cyber documentation.
- Native site search, MadCap exact-word search, or explicitly partial linked-page search. Fetch returns source URL and revision-checked text pages.

## Build and test

Use the pinned Rust toolchain, a C build toolchain, and OpenSSL for the local synthetic HTTPS fixture. Run `bash scripts/ci/rust-quality.sh` and `bash scripts/ci/rust-supply-chain.sh`. The service executable is `target/release/isoc-server`. See [MCP_CLIENTS.md](docs/MCP_CLIENTS.md) / [한국어](docs/MCP_CLIENTS.ko.md) for the candidate multi-client connection guide and qualification status. See [OPERATIONS.md](docs/OPERATIONS.md) for deployment and [USER_ACCEPTANCE.md](docs/USER_ACCEPTANCE.md) for real-client testing.

The Python prototype and its product dependencies and browser tests have been retired. Historical evidence remains in Git history. Python tooling used by Engineering System or the standalone protocol smoke is not a product runtime dependency.

The actual ChatGPT and Claude development acceptance flow has succeeded on commit c43f11f. Do not treat that as approval for a different candidate or a production release.
