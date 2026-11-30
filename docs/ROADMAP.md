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

Historical development checkpoint (superseded by the production record below): isoc-web-development.service, enabled, active, RuntimeMaxUSec=infinity, Restart=on-failure. Same c43f11f debug binary, same private state and HTTPS endpoint https://browser.isoc.ooo/mcp. No production release or data migration. Actual ChatGPT connection works without reauthentication after restart. Two profiles preserved; unrelated Parser Studio and Exporter return 200. Prior real-client evidence: PR #1 comment 7222924384.

Historical next action (superseded): qualify the final Rust-only candidate, prepare and verify the development Release upgrade while preserving the existing sessions, then finish actual acceptance including a second authorized site and separately approved production release. No new product features.


## Follow-up: document quality
- [x] Reproduce real ChatGPT/Claude navigation noise, ranking limitations and runtime-label ambiguity.
- [x] Implement structured document extraction, bounded metadata/body ranking and Rust implementation label; focused extraction, ranking, fallback, authentication and concurrency regression tests pass.
- [ ] Exact-candidate full regression, CI, release build, live development acceptance against the same real Stellar queries and production-quality gates.
- [ ] Final user acceptance (including remaining second authorized site and real authentication lifecycle) and formal release.


## Authenticated files (implemented and live-client qualified)
- [x] Owner requested extension; design and public contract recorded.
- [x] Implement typed source retrieval, HTML assets, MCP binary content and protected download.
- [x] Exact-candidate deterministic regression and CI; actual ChatGPT and owner-reported Claude file-to-document E2E on 9f53833; live completion-field regression on 1703be9. See production acceptance below; this does not constitute the complete project gate.
- [x] Actual AI client file acquisition and document-authoring evidence recorded; public guide previously updated (portal PR #5, comment 7242056873).

## Client file usability (2026-11-29)
- [x] Owner requested reducing manual transfer/assembly. Preserve existing five tools, 512 KiB payload and 16 MiB source limit, OAuth isolation.
- [x] Add payload naming and continuation metadata, AI guidance, local verified assembly helper and fail-closed tests, scoped skin filtering and typed errors/retry hint.
- [x] Exact-candidate CI, integration and actual ChatGPT/Claude file-to-document acceptance on deployed 9f53833 (see below). This is not the complete project user-acceptance gate.
- Owner-reported real-client evidence on prior deployed service: PNG/GIF and 3 PDF attachments, multi-chunk SHA-256, Word/PPT media equality, logout denial and reauthentication PASS. JPEG/SVG real sources and live bearer HTTP unverified; existing synthetic MIME/HTTP coverage retained. Used grant replay to be tested synthetically, not by reusing a real human link.

## Production file usability acceptance — 2026-11-29
- Deployed source revision: `9f53833991b674b1b81343d9fb0ad5dbbdf8059a`; running release binary SHA-256 `49c813535e0a5aab615bd987e722f8130a00747aae2ff7111c60723d875e86a1`; main CI run 46244640842 passed. Approved cutover preserved 3/3 encrypted profiles and verified an offline backup and prior executable.
- ChatGPT direct actual-client evidence: 2/2 original PNGs materialized, 2/2 embedded media matched in each of DOCX/PPTX, four rendered pages inspected; Photon-160 PDF 1,342,268 bytes, three named chunks verified, final SHA-256 f8e8252d9d6a172db433268cdee2b57001a603ec9f36ddfe4f2aa0eb9611fad3, six pages. Logout denied search/HTML/PNG/PDF; owner reauthenticated and same connection recovered with identical bytes. Live missing source returned source_not_found.
- Claude actual-client report supplied by owner: five original PNGs saved and verified, DOCX/PPTX embedded media 5/5 matched in each, Photon-250 PDF 1,477,657 bytes in three chunks reassembled with matching revision and opened with pdfinfo/pdftotext. Same connection recovered after logout and human login; image and first PDF chunk compared equal by SHA-256 and cmp. Both nonexistent document and image returned source_not_found; earlier contrary report withdrawn. Wrong revision rejected by client reassembly script. Owner-confirmed login UI/favicon and denial of reopening used link. Timing of link replay was not independently captured, so expiry versus consumption is not independently distinguished. Claude evidence is reported, not independently inspected by ChatGPT; no credentials or source attachments stored in repository.
- [x] Address ambiguous transfer completion metadata, preserving compatibility: PR #8, main merge `3dc06ab2f788168819002dc00410cb8b9de8cf00`, all six applicable PR checks passed; new payload_complete and is_final_chunk. Separately approved deployment and dual-client live completion-field acceptance completed on 1703be9 (below).
- [x] Isolated HTTPS fixture returns upstream HTTP 503, MCP reports source_request_failed without file metadata and preserves authentication; focused MCP integration PASS. Actual upstream 5xx is not intentionally induced.
- [ ] Actual upstream transport/5xx error classification, SVG real source, bearer HTTP from a supported real client, second authorized real site, complete formal Surface Reconciliation and Full User E2E. Existing synthetic coverage must not be conflated with real-client acceptance. External Codex review is not a completion requirement (owner decision); required direct code inspection and synthetic/actual user tests remain.

### Completion-field production follow-up — 2026-11-29
- [x] Approved deployment of source `1703be9f8cb9e493ade9dca687a33ea5f499b613`; CI 46248432630 PASS, archive SHA-256 306fbf418f9dcaf431ab5843fff71586fc2199ebc518c9af11bcf58b2375fc7a, running release executable SHA-256 3cf1152cc0a7e54aa2cf961409136d1346d9ffede920002af723156336205812. Offline backup verified five files; 3/3 profiles preserved; HTTPS, favicon, anonymous MCP rejection and DRLink unaffected. Current code-equivalent main a0eb6d9c03227d5a9578dc26005cea315dd94338 (test/docs-only delta), CI 46249128698 PASS.
- [x] ChatGPT direct and Claude owner-reported live completion flags: whole PNG (true,true,null); PDF first/middle (false,false,next); final (false,true,null). Legacy transfer_complete remains unchanged. Both clients retained authentication without reconnect/re-login, verified actual local PNG and three PDF chunks, and reconstructed original PDF with matching whole SHA-256. Claude additionally reports Photon-250 PDF 1,477,657 bytes, four pages, revision prefix 97e752f1, byte-identical via cmp to previous version. Claude artifacts not independently inspected by ChatGPT.
- [x] Actual JPEG materialization on 9f53833: dms-select-successful-login-after.jpg, 17,922 bytes, 576x153, SHA-256 8674d2a7e0e45110fa003c66c2041d1ff71fa7708d884607d8c5e515d187bccd; verified local bytes. No new server defect reported. Arbitrary temporary names remain a Claude host constraint.
- File usability workstream accepted; no new deployment or repeated authoring tests warranted. Full project acceptance remains separate: only one configured authorized origin exists; do not induce a real outage, invent a second site or assume unsupported host bearer access. Optional performance POCs are not current work.

### Disposition of Claude improvement suggestions
- Asset SHA-256/size before download: defer eager metadata by default. HTML asset discovery currently performs no per-image GET; strong content hashes require authenticated retrieval of the original bytes. Optional metadata discovery must prove benefit versus extra source requests and authorization checks.
- Whole-file chunk hash list: defer; per-chunk hash, offset, continuation and full SHA-256 already validate the assembly. A chunk count can be derived from total size and the chunk limit for aligned sequential fetches without changing the wire contract.
- Batch file responses: evaluate only in a bounded compatibility POC with both hosts, aggregate bytes and per-item errors; no increase in server limits or unauthenticated endpoints. Not a blocker for original authoring acceptance.
- Suppress inline image preview: candidate opt-in compatibility POC for file-only workflows; actual binary materialization and MIME handling in both hosts are required before shipping. No promise of lower tokens solely from a changed MCP content block.
- Host-local temporary filenames: client-owned behavior; use actual path, reported filename, and hash-verified copy/assembly. No server filesystem or token export workaround.

## Universal MCP OAuth compatibility — 2026-11-30 (Issue #14)
Owner-approved development scope; no production changes without separate approval.
- [x] P1: Native loopback DCR, legacy web regressions, variable port only at authorization, exact token redirect binding, consent CSP and malicious URI tests. Focused OAuth tests 33/33 PASS, Clippy and formatting PASS; isolated Chromium native callback and MCP lifecycle now PASS (4/4); actual CLI and full workspace CI remain pending (P4/P5).
- [x] P2: Shared registry and configurable HTTPS trust policy; retain legacy SQLite rows and tokens without schema migration. Focused OAuth tests 36/36 and Clippy PASS; real-client requalification pending.
- [x] P3: Pre-registration and public-client CIMD (MCP 2026-07-28 / IETF draft-03), bounded exact-origin HTTPS discovery, public DNS/IP filtering, metadata identity and redirect validation, cache and consent metadata-domain display. OAuth/net/HTTP tests 52/52 PASS including seeded valid-metadata router lifecycle; public metadata transport and actual client qualification pending P5. DCR remains available.
- [ ] P4: Security fixes implemented: durable issuer/resource identity, refresh resource validation, spent-token family revocation and cleanup, additive legacy DB adoption. All seven workspace packages passed separately (89 tests, 1 opt-in live test ignored), workspace Clippy/fmt/diff checks PASS. Final exact-HEAD CI, release build and review remain pending.
- [ ] P5: Real-client matrix: ChatGPT, Claude, Claude Code, Codex, Cursor, VS Code, Gemini CLI and MCP Inspector. Isolated Chromium 4/4 passes localhost, IPv4, IPv6 and pre-registered IPv4. Fixed IPv6 CSP navigation defect, supported portless registration and exact mixed Cursor web/native callback registration. Actual named clients and public CIMD transport still pending; synthetic tests do not certify them.
- [ ] P6: EN/KR candidate connection guides written; exact-candidate acceptance, backup/rollback and separately approved deployment.
Standards: RFC 8252, RFC 9700, RFC 7591 and MCP 2026-07-28. Preserve all existing authorization and data isolation controls. No arbitrary HTTP, wildcard callbacks or mandatory API key.
