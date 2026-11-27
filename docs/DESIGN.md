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
