# Active roadmap — HTTP-only Rust product

Implementer: CHATGPT_CHAT. Host: DEV DR Atlas. Repository: isoc-labs/isoc-authenticated-web-mcp, rust-core, PR #1. Normative scope: PRODUCT_SPEC.md. Earlier roadmap and prototype records are retained in Git history.

- [x] Product specification and Rust network, HTTP, storage, OAuth, site, core and MCP modules.
- [x] Actual ChatGPT and Claude connection and Stellar Cyber OTP/search/fetch on c43f11f, owner confirmation plus server status logs (2 successful sign-ins, 2 profiles, 6 search OK, 14 fetch OK). All 6 applicable CI checks and release build PASS on that candidate.
- [x] Bounded same-site read queue implementation and focused tests/clippy PASS, commit 319088c. New candidate requires CI and integration qualification before deployment.
- [x] Inactive persistent service template and current Rust documentation; retired Keycloak PoC scripts and config. Preserve current user sessions.
- [ ] Rust offline backup/restore tooling and graceful service lifecycle; combined write request was safety-blocked, not executed. Retry normally in a later authorized turn; do not bypass. Existing Python backup is incompatible.
- [ ] 20-client authenticated document workload and second authorized site (existing 20-client status/grant/restart and 21st admission tests passed). Complete remaining parity evidence.
- [ ] Remove remaining Python reference implementation and legacy test setup once equivalent in-scope tests qualify. Update Engineering System test mapping accordingly.
- [ ] Final exact-candidate CI/release, user-surface reconciliation and complete actual user E2E, preserve sessions on restart, merge and separately approved persistent deployment.

Current live acceptance service: transient debug c43f11f at https://browser.isoc.ooo/mcp, starts 2026-11-27 16:04:44 UTC, 24h limit. No production change authorized. Do not interrupt the two real connected sessions during development. Prior development acceptance evidence: PR #1 comment 7222924384. User confirmed both clients. Do not claim full release acceptance from these partial gates.

Next action: qualify the queued read candidate, finish safe backup/restore and authenticated concurrency evidence, retire replaced reference, then obtain required approval for cutover. No browser runtime or additional product features.
