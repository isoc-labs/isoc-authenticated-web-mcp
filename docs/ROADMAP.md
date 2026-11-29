# Active roadmap — HTTP-only Rust product

Implementer: CHATGPT_CHAT. Host: DEV DR Atlas. Repository: isoc-labs/isoc-authenticated-web-mcp, rust-core, PR #1. Normative scope: PRODUCT_SPEC.md. Earlier roadmap and prototype records are retained in Git history.

- [x] Product specification and Rust network, HTTP, storage, OAuth, site, core and MCP modules.
- [x] Actual ChatGPT and Claude connection and Stellar Cyber OTP/search/fetch on c43f11f, owner confirmation plus server status logs (2 successful sign-ins, 2 profiles, 6 search OK, 14 fetch OK). All 6 applicable CI checks and release build PASS on that candidate.
- [x] Bounded same-site read queue implementation and focused tests/clippy PASS, commit 319088c. Full workspace 66 PASS, 0 fail, 1 opt-in live test ignored; release build and isolated release smoke PASS for ef64baf. Latest test-only addition passes focused Clippy and authenticated HTTPS concurrency test. Prior adoption failure was missing Rust backup/restore. Commands registered; 666ac3f local adoption and GitHub adoption PASS, 68 workspace tests PASS; local release build PASS. Final Rust-only candidate pending.
- [x] Persistent development service, current Rust documentation and retired Keycloak PoC scripts/config. Removed 24h limit, enabled boot startup and on-failure restart; retained original binary, state and HTTPS URL. Actual ChatGPT MCP auth_status, search (4 Azure vTAP results) and fetch (38,925 chars, pagination) passed after service restart; both profile files retained.
- [x] Rust offline backup/restore and graceful service lifecycle implemented after normal retry succeeded. Synthetic persistent OAuth/profile backup/restore PASS, active lock/overwrite/invalid manifest refused. Actual deployed service still predates locking; no live state copied.
- [x] 20 independent synthetic HTTPS sessions authenticated and executed 20 search/fetch pairs concurrently (1.035 s read phase), no errors; separate 20-client MCP status/grant/restart and 21st admission tests passed. Not 20 simultaneous real Stellar users or one integrated 20-client authenticated MCP load test.
- [ ] Second real authorized site and remaining complete acceptance evidence.
- [x] Two-site synthetic HTTPS authentication, native/partial search, per-site logout, grant replacement/expiry, and origin isolation tests passed. Retired Python product source, dependencies, legacy test setup and old launchers; native Rust CI now covers the in-scope scenarios. Real-user full acceptance remains separate.
- [ ] Final exact-candidate CI/release, user-surface reconciliation and complete actual user E2E, preserve sessions on restart, merge and separately approved persistent deployment.

Current live development service: isoc-web-development.service, enabled, active, RuntimeMaxUSec=infinity, Restart=on-failure. Same c43f11f debug binary, same private state and HTTPS endpoint https://browser.isoc.ooo/mcp. No production release or data migration. Actual ChatGPT connection works without reauthentication after restart. Two profiles preserved; unrelated Parser Studio and Exporter return 200. Prior real-client evidence: PR #1 comment 7222924384.

Next action: qualify the final Rust-only candidate, prepare and verify the development Release upgrade while preserving the existing sessions, then finish actual acceptance including a second authorized site and separately approved production release. No new product features.


## Follow-up: document quality
- [x] Reproduce real ChatGPT/Claude navigation noise, ranking limitations and runtime-label ambiguity.
- [x] Implement structured document extraction, bounded metadata/body ranking and Rust implementation label; focused extraction, ranking, fallback, authentication and concurrency regression tests pass.
- [ ] Exact-candidate full regression, CI, release build, live development acceptance against the same real Stellar queries and production-quality gates.
- [ ] Final user acceptance (including remaining second authorized site and real authentication lifecycle) and formal release.


## Authenticated files (active)
- [x] Owner requested extension; design and public contract recorded.
- [x] Implement typed source retrieval, HTML assets, MCP binary content and protected download.
- [ ] Exact-candidate deterministic regression and independent review, client file-to-document E2E, CI. A prior development iteration passed integrated protocol/file reassembly and actual authoring (1280x720 PNG, 542863 bytes, SHA-256 6e19cc394729b62a5d3a6de15d3d72b344f48d4608c953ac3f25fcc06abe95eb, Word and PowerPoint embedded media identical).
- [ ] Actual AI client file acquisition and document-authoring evidence; update public guide.

## Client file usability (2026-11-29)
- [x] Owner requested reducing manual transfer/assembly. Preserve existing five tools, 512 KiB payload and 16 MiB source limit, OAuth isolation.
- [x] Add payload naming and continuation metadata, AI guidance, local verified assembly helper and fail-closed tests, scoped skin filtering and typed errors/retry hint.
- [ ] Exact-candidate CI, integration and live-client acceptance on updated service; do not confuse prior live evidence with this candidate.
- Owner-reported real-client evidence on prior deployed service: PNG/GIF and 3 PDF attachments, multi-chunk SHA-256, Word/PPT media equality, logout denial and reauthentication PASS. JPEG/SVG real sources and live bearer HTTP unverified; existing synthetic MIME/HTTP coverage retained. Used grant replay to be tested synthetically, not by reusing a real human link.
