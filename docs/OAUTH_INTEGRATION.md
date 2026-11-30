# Accountless OAuth

The AI registers the MCP URL and discovers resource and authorization-server metadata. It registers an approved HTTPS callback, initiates authorization with S256 PKCE, and the human approves a connection without creating a service account. Each successful authorization code exchange creates a fresh random connection subject; tokens are managed by the AI client.

The Rust provider accepts the supported ChatGPT and Claude callbacks and reviewed exact additional callbacks. Consent is bound to a one-use request and Secure HttpOnly SameSite cookie; an Origin of null is accepted only with the valid request-bound cookie and applicable fetch-metadata checks. Codes, scopes, callback and resource are validated. Access tokens are short-lived, refresh rotates tokens, and connections expire. Revocation and expiry trigger profile cleanup. Public ingress bounds request rates and sizes.

Website authentication is independent of connection consent. The human enters site credentials only in the private handoff page. Never put a password, OTP, login grant or token in chat or logs. The operator controls the service and its encryption key; this is not zero-knowledge storage.

ChatGPT and Claude real-client registration and authenticated search are confirmed for development candidate c43f11f. Further changes must receive applicable acceptance checks before release. No Google or Keycloak configuration is required.

### Native loopback compatibility (development candidate)
Dynamic registration accepts strict HTTP loopback callbacks for localhost, 127.0.0.1 and [::1], with an explicit nonzero port and simple absolute path. The authorization request can vary only the port; token exchange must match the actual authorization redirect exactly. Explicit web application_type cannot register loopback callbacks; omitted application_type is accepted for legacy CLI clients. External HTTP, userinfo, fragments, query strings, escaped or ambiguous paths remain rejected by this initial profile. Existing reviewed HTTPS callback policy is unchanged. Native consent uses the exact validated HTTP origin in form-action. Production and real-client qualification remain pending.

### Registry policy and pre-registration (development candidate)
The bundled default compatibility policy is data, not client-specific program logic. `ISOC_CALLBACK_POLICY` optionally replaces the default JSON object (keys `exact_https`, `https_path_id_prefixes`); the prefix rule permits only one bounded ASCII ID suffix, never arbitrary wildcard paths. Existing `ISOC_EXTRA_CALLBACKS` remains additive. Policies apply to new dynamic registrations, not retroactively to existing clients or tokens.
`ISOC_STATIC_CLIENTS` is an optional JSON array of public clients, e.g. `[{"client_id":"s_example_ide","redirect_uris":["http://127.0.0.1:8765/oauth/callback"]}]`. Reserved `s_` IDs cannot collide with dynamic `c_` IDs. No client secret is required; PKCE S256 and consent remain mandatory. Removing a configured registration prevents new grants; revoke existing connections separately if needed. No SQLite schema migration is required. Never change live policy or configuration without operator approval.
