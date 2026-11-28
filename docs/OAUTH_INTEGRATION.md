# Accountless OAuth

The AI registers the MCP URL and discovers resource and authorization-server metadata. It registers an approved HTTPS callback, initiates authorization with S256 PKCE, and the human approves a connection without creating a service account. Each successful authorization code exchange creates a fresh random connection subject; tokens are managed by the AI client.

The Rust provider accepts the supported ChatGPT and Claude callbacks and reviewed exact additional callbacks. Consent is bound to a one-use request and Secure HttpOnly SameSite cookie; an Origin of null is accepted only with the valid request-bound cookie and applicable fetch-metadata checks. Codes, scopes, callback and resource are validated. Access tokens are short-lived, refresh rotates tokens, and connections expire. Revocation and expiry trigger profile cleanup. Public ingress bounds request rates and sizes.

Website authentication is independent of connection consent. The human enters site credentials only in the private handoff page. Never put a password, OTP, login grant or token in chat or logs. The operator controls the service and its encryption key; this is not zero-knowledge storage.

ChatGPT and Claude real-client registration and authenticated search are confirmed for development candidate c43f11f. Further changes must receive applicable acceptance checks before release. No Google or Keycloak configuration is required.
