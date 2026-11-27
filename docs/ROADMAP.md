# Active roadmap — HTTP-only Rust product

Implementer: CHATGPT_CHAT. Host: DEV DR Atlas. Repository: isoc-labs/isoc-authenticated-web-mcp, rust-core, PR #1. Normative scope: PRODUCT_SPEC.md. Earlier roadmap and prototype records are retained in Git history.

- [x] Product specification and Rust network, HTTP, storage, OAuth, site, core and MCP modules.
- [x] Actual ChatGPT and Claude connection and Stellar Cyber OTP/search/fetch on c43f11f, owner confirmation plus server status logs (2 successful sign-ins, 2 profiles, 6 search OK, 14 fetch OK). All 6 applicable CI checks and release build PASS on that candidate.
- [x] Bounded same-site read queue implementation and focused tests/clippy PASS, commit 319088c. Full workspace 66 PASS, 0 fail, 1 opt-in live test ignored; release build and isolated release smoke PASS for ef64baf. Latest test-only addition passes focused Clippy and authenticated HTTPS concurrency test. Current candidate adoption check still fails because Rust backup/restore is blocked.
- [x] Persistent development service, current Rust documentation and retired Keycloak PoC scripts/config. Removed 24h limit, enabled boot startup and on-failure restart; retained original binary, state and HTTPS URL. Actual ChatGPT MCP auth_status, search (4 Azure vTAP results) and fetch (38,925 chars, pagination) passed after service restart; both profile files retained.
- [ ] Rust offline backup/restore tooling and graceful service lifecycle; combined write request was safety-blocked, not executed. Retry normally in a later authorized turn; do not bypass. Existing Python backup is incompatible.
- [x] 20 independent synthetic HTTPS sessions authenticated and executed 20 search/fetch pairs concurrently (1.035 s read phase), no errors; separate 20-client MCP status/grant/restart and 21st admission tests passed. Not 20 simultaneous real Stellar users or one integrated 20-client authenticated MCP load test.
- [ ] Second real authorized site and remaining complete acceptance evidence.
- [ ] Remove remaining Python reference implementation and legacy test setup once equivalent in-scope tests qualify. Update Engineering System test mapping accordingly.
- [ ] Final exact-candidate CI/release, user-surface reconciliation and complete actual user E2E, preserve sessions on restart, merge and separately approved persistent deployment.

Current live development service: isoc-web-development.service, enabled, active, RuntimeMaxUSec=infinity, Restart=on-failure. Same c43f11f debug binary, same private state and HTTPS endpoint https://browser.isoc.ooo/mcp. No production release or data migration. Actual ChatGPT connection works without reauthentication after restart. Two profiles preserved; unrelated Parser Studio and Exporter return 200. Prior real-client evidence: PR #1 comment 7222924384.

Next action: user explicitly excluded the safety-blocked backup/restore work for this turn. Remaining dependent work (complete parity/legacy removal, adoption compliance, final candidate deployment and merge) must not bypass the gate. Complete backup/restore and graceful lifecycle when authorized to resume, verify the second authorized site and same-candidate real acceptance, then qualify and apply the release binary. Do not create a new feature scope.
