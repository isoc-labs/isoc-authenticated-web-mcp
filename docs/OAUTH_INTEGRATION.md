# OAuth provider integration (development candidate)
The authenticated website session and MCP caller identity are separate trust domains. Every MCP call requires an access token for the exact resource https://browser.isoc.ooo/mcp. Subject derives from verified issuer and subject claim. Do not copy the trial's encrypted profile into another identity. Users authenticate each website under their own MCP subject after connecting.

## Provider choice
Use an established OAuth authorization server, not a custom issuer. Keycloak 26.8.2 with Temurin Java 21.0.13.1 was downloaded into a private, separate development directory on dev-atlas. Archive SHA-256 digests from official release metadata:
- Keycloak tar.gz: dd124787283918bc597628887168333465ee2a811a389e0003569e52be7e487f
- Temurin JRE tar.gz: 18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0

References:
- https://developers.openai.com/plugins/build/auth
- https://www.keycloak.org/securing-apps/mcp-authz-server
- https://github.com/keycloak/keycloak/blob/26.8.2/server-spi-private/src/main/java/org/keycloak/protocol/oidc/OIDCConfigAttributes.java

## Synthetic interoperability probe
The independent test Realm is not production. Its only two users have generated synthetic passwords. The local test issuer is https://127.0.0.1:18643/realms/isoc-poc, with loopback-only listener and exact certificate verification. Keycloak dev mode can also bind an HTTP listener: no public ingress or credentials, and tests use HTTPS only. Use the template config/keycloak-poc-realm.example.json and scripts/prepare_keycloak_poc.py PRIVATE_POC_ROOT to generate a new private import (never overwrite existing state). scripts/probe_keycloak.py PRIVATE_POC_ROOT performs authorization-code PKCE against a running local test instance, not a real user login. The template deliberately disables self-registration, direct access grants, implicit flow and client credentials. It uses one fixed client and an exact redirect URI, a 120-second token, a web:read scope with audience mapper, explicit built-in subject mapper and RFC9068 header attribute access.token.header.type.rfc9068=true. The fixed client_id mapper is appropriate only for this exact preregistered synthetic client; do not use a hardcoded client identifier for dynamic client registration.

## Remaining actual integration gates
- Choose a real trusted identity provider with existing user accounts (e.g. Google or Microsoft), broker it in a dedicated realm so users are provisioned automatically at first login; no manual membership, no shared credentials, no separate password account required. Actual provider application registration and secret entry must be authorized and done securely. Do not assume an existing Atlas realm is authorized or suitable.
- Use the exact ChatGPT client metadata / redirect URI shown by the MCP management UI. Prefer established CIMD support; Keycloak documents CIMD and Resource Indicators as experimental. Validate actual capability, exact redirect and resource allowlist, PKCE S256, refresh, token type, issuer, audience and scope. For preregistered clients, scope-based exact audience binding is supported; do not describe that as RFC8707 enforcement.
- Qualify discovery and token lifecycle, signing-key rotation/revocation, resource use and security for intended ingress. Existing verifier pins a signing key; it must not silently trust a new key or accept ID tokens.
- Activate public MCP only when the actual issuer, user authentication, registration restrictions and HTTPS have been verified. Existing production Atlas auth is not modified. Browser.isoc.ooo currently denies MCP at ingress.
- Real ChatGPT/Claude/Gemini connection depends on client capabilities and plan. Do not claim external client compatibility from an MCP SDK-only probe.

## Verified result (2026-11-27)
Real Keycloak 26.8.2 issued signed at+jwt access tokens accepted by the existing strict verifier. Two synthetic subjects were distinct, ID tokens were denied, both actual issued access tokens initialized the SDK MCP client and listed five tools and called auth_status, refresh preserved subject identity, incorrect PKCE and reused authorization code were denied. Corrected import configuration: RFC9068 option exact key access.token.header.type.rfc9068=true, explicit oidc-sub-mapper for the subject; verifier was not weakened. Development issuer stopped after test. No public IdP or external client registration activated.
