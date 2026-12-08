# ISOC Authenticated Web MCP — owner-approved product specification

Status: normative product scope, approved 2026-11-28; configuration-free onboarding requested 2026-12-08 (candidate; not yet deployed). Supersedes earlier browser-worker and hybrid-engine plans.

## Purpose
Connect AI clients (ChatGPT, Claude, Claude Code, Codex and compatible MCP clients) to authenticated documentation and knowledge-base websites so users can search and retrieve current source material using their existing website access rights. Stellar Cyber technical documentation is the first real acceptance target.

## User journey
1. Register one MCP URL: https://browser.isoc.ooo/mcp.
2. Approve the connection without a service account, membership, Google login, or administrator approval.
3. Ask a natural-language documentation question.
4. If a site session is missing or expired, the AI presents a short-lived login link. The human provides a protected HTTPS URL and completes its discovered same-origin HTTP authentication flow in their normal browser.
5. Search and fetch through the authenticated HTTPS session. Return document titles, original URLs and source text for the AI to answer with citations.
6. Reuse the valid session in subsequent chats using the same MCP connection. Reauthenticate on expiry; allow explicit logout and deletion.

## Functional scope
- Exactly five MCP tools: authenticate, auth_status, search, fetch, logout.
- Accountless OAuth capability per connection; no separate human identity provider. AI client manages tokens.
- Discovered same-origin HTTP form and email OTP authentication for user-selected HTTPS sites; cookie persistence and expiration detection.
- Per-connection and per-site isolation, bounded one-time human login requests, encrypted session storage. Never move a profile to another connection.
- Discover a published search index from the selected document context (initially MadCap exact-word AND); support legacy native search; explicitly label bounded linked-page search as partial, not exhaustive.
- HTML text extraction, original URLs/titles, revision-checked Unicode-character pagination (20,000 characters per response). Retain explicit size limits and report unsupported content rather than inventing results. Extract in-scope image and attachment references. The same fetch tool retrieves supported binary formats without transformation, providing MCP image/embedded resource, resource link and authenticated HTTPS attachment download.
- Multiple user-selected sites in one MCP connection. No mandatory vendor, site, or version-specific configuration file. Legacy configuration is optional for migration of existing sessions.
- 20 simultaneously active distinct connections; bounded resources and retryable overload.
- Read-only document operations; logout deletes local site session.

## Architecture and exclusions
Single Rust service, MCP over HTTPS, accountless connection management, HTTP site authentication, encrypted session storage, search and fetch. Use validated HTTPS origins, DNS/IP policy, TLS verification and explicit redirect checks. The small human login/consent web pages remain; the user uses their normal browser.

NO server-side browser runtime, browser worker, fallback, Chromium, Playwright, browser sandbox, Python product runtime, JavaScript execution, CAPTCHA bypass, identity provider, membership system, portal, own LLM, Vector DB, RAG, document mirror, content modification, or access-control bypass. Sites requiring browser execution are unsupported and return a clear status. Development tooling is not a runtime dependency. Manual user-browser acceptance is not browser automation in the product.

## Authentication and trust
Human submits site authentication details only through the dedicated handoff page, never the AI conversation. The service relays inputs to observed same-origin login form endpoints and encrypts stored session cookies. No password/OTP persistence or sensitive logging. Explain that the operator controls the server and encryption does not make operator access impossible. Connection consent is not human identity verification. Logout/revocation must invalidate associated grants and stored sessions; do not claim upstream logout unless verified.

## Acceptance
- Real external AI MCP registration and approval without separate service credentials.
- Actual Stellar Cyber email OTP login, source search and document fetch with correct references.
- Valid-session reuse across subsequent chats on same connection, restart persistence, expiry, reauthentication and logout.
- Two independent connections cannot access each other; at least one additional authorized HTTP-authenticated site verified.
- 20 active users and explicit overload behavior.
- Rust service runs without Python or browser runtime; remove displaced legacy code and dependencies after equivalent in-scope tests pass. Retire out-of-scope browser-only scenarios explicitly, not as false passes.
- Functional tests, CI, and real-user acceptance distinguished; no release claim before applicable gates. Public deployment requires separate approval.

## Current status
The Rust HTTP-only service is live in production. Scoped actual-client E2E for ChatGPT, Claude, Claude Code and Codex passed on runtime source 70dfaff, deployed with owner approval on 2026-11-30. Remaining whole-product acceptance requirements above are unchanged; this operational update is not a formal product release certification.

## Configuration-free onboarding candidate (2026-12-08)
Owner-requested development change: a new installation starts without a site file; fetch uses the requested resource and the authorized origin independently of the original login seed. Search accepts a full document URL to select a different index or bounded crawl seed. Unsupported browser-only authentication remains outside scope. Candidate changes are not evidence of production deployment or real-site acceptance.
