# HTTP-only Rust design

[PRODUCT_SPEC.md](PRODUCT_SPEC.md) defines all supported capabilities and exclusions.

## Components
- isoc-net: exact HTTPS origins and public-routable address validation.
- isoc-http: pinned DNS resolver, TLS verification, no proxy or implicit redirects.
- isoc-store: atomic ChaCha20-Poly1305 profiles bound to connection subject and origin.
- isoc-oauth: accountless OAuth provider, explicit consent, PKCE, scoped opaque tokens, rotation and revocation.
- isoc-site: HTTP forms, cookie jar, protected-page probe, literal MadCap index parsing, bounded search and revision pagination.
- isoc-core: 20 active distinct subjects, independent site scopes, bounded one-use grants and login lifecycle.
- isoc-server: official Rust MCP SDK, authenticated stateless Streamable HTTP, small human consent/login pages and loopback service behind HTTPS ingress.

## Consistency and capacity
Document operations on a single connection/site are serialized so rotated cookies cannot be overwritten by stale snapshots. Ordinary concurrent reads wait for admission rather than fail immediately; the wait is bounded to 35 seconds, 4 queued requests per subject and 80 overall. Active admission permits 20 distinct subjects and up to 4 different sites per subject. Saturation returns busy. Different subjects are not serialized behind network I/O.

Site login inputs are relayed only to configured authentication paths. Stored profiles never move between connections or sites. Search/fetch enforce configured document paths, verify live authentication, validate redirects and bound responses. Content is untrusted data. Logout and revoke remove local profiles; no claim of upstream logout. No passwords or OTP persistence.

No browser runtime, Python service runtime, arbitrary proxy, distributed queue, external identity provider, or document mirror. Unsupported site mechanisms return an explicit error.


## Document quality and search relevance
Fetch prefers a unique MadCap content landmark or semantic main/article element, then falls back to the body. Structural navigation chrome is excluded; actual paragraph boundaries, list items, table row/cell separators and preformatted whitespace are retained. Extraction is plain structured text, not an exact visual reconstruction of arbitrary HTML tables. Authentication markers and login-form detection retain their independent whole-page contract. Revision hashes cover the extracted text, so continuations from an older extraction algorithm may correctly require restarting at offset zero.

MadCap retains exact-word AND recall. Ranking uses whole-word title/filename matches and phrase adjacency, deduplicates URLs and suppresses same-title microcontent when a full document is available. Up to 16 metadata-ranked candidates receive bounded lexical body ranking in batches of four, with at most six additional seconds within the existing search timeout. If enrichment is incomplete, deterministic metadata ordering is retained. This is a bounded reranking of candidates, not full-corpus relevance scoring. Results report ranking_mode, ranking_pages_examined and implementation=rust, while engine=http remains the compatible transport indicator. No persisted document corpus or external inference is introduced.


## Authenticated file retrieval — owner-requested extension
Goal: preserve actual source bytes, MIME and resolution for AI document authoring, while leaving HTML pagination and the five tool names compatible. HTML fetch adds bounded, deduplicated image and attachment references. A MIME-dispatched fetch uses the same authenticated GET, exact origin/document prefix, redirect/DNS/TLS rules and profile lock; no new site permissions. PNG/JPEG/GIF/WebP can be inline MCP image content; SVG/PDF and other allowlisted files are embedded binary resources, not executed or rendered by the server. Every binary result includes filename, MIME, length, SHA-256, source URL, resource URI and protected download URL. Resource reads and HTTPS attachment downloads require the existing connection OAuth bearer and its own live site profile; re-fetch and verify digest to prevent changed bytes being returned under an old revision. URI is a reference, never a bearer capability. No file persistence, public sharing, cookie export, browser runtime, or format conversion. Fixed 16 MiB maximum source file, 2 MiB inline/resource-read budget; four concurrent binary reads, bounded time, retryable busy. Oversize returns explicit limit, large resources use authenticated binary GET. MIME allowlist and signature checks, safe filenames, attachment-only disposition, no-store/nosniff. SVG/PDF are untrusted bytes, not sanitized or executed. A client must actually support MCP content/resource ingestion or authenticated HTTP to save a file; never imply every AI client exposes original file bytes to its document tools. Browser clicking a protected URL without OAuth is intentionally rejected. No state migration. Acceptance: actual original binary hash/size, HTML reference discovery, allowed MIME signatures, wrong revision, cross-origin/path, missing session, logout/revocation, oversize, concurrent admission, MCP wire image/resource, protected HTTP exact bytes, client-side DOCX/PPTX image insertion with ZIP media SHA equality; actual ChatGPT/Claude ingestion separately verified rather than inferred from a generic client. Public development cutover and formal production release remain subject to existing gates.
