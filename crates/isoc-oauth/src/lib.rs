//! Accountless OAuth authorization server core (clients, consent, codes, tokens, connections).
#![allow(clippy::missing_errors_doc)]

/// Source of unix time in seconds.
pub trait Clock: Send + Sync {
    /// Current unix time in seconds.
    fn now(&self) -> i64;
}

/// Wall clock.
#[derive(Debug, Clone, Copy)]
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }
}

/// OAuth failure, mapped to RFC 6749 error codes by the HTTP layer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OAuthError {
    /// `invalid_request`.
    #[error("invalid_request: {0}")]
    InvalidRequest(&'static str),
    /// `invalid_client`.
    #[error("invalid_client")]
    InvalidClient,
    /// `invalid_grant`.
    #[error("invalid_grant: {0}")]
    InvalidGrant(&'static str),
    /// `invalid_scope`.
    #[error("invalid_scope")]
    InvalidScope,
    /// `invalid_target` (RFC 8707).
    #[error("invalid_target")]
    InvalidTarget,
    /// `unsupported_response_type`.
    #[error("unsupported_response_type")]
    UnsupportedResponseType,
    /// `access_denied`.
    #[error("access_denied: {0}")]
    AccessDenied(&'static str),
    /// `temporarily_unavailable` (capacity).
    #[error("temporarily_unavailable: {0}")]
    Busy(&'static str),
    /// Internal failure; details are logged, never returned.
    #[error("server_error")]
    Internal,
}

/// Capacity and lifetime limits.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Registered clients that never connected.
    pub max_unconnected_clients: usize,
    /// Lifetime of a client that never connected, seconds.
    pub unconnected_client_ttl: i64,
    /// Lifetime of a connected client after its last connection, seconds.
    pub connected_client_ttl: i64,
    /// Pending consent requests.
    pub max_pending: usize,
    /// Consent request lifetime, seconds.
    pub pending_ttl: i64,
    /// Authorization code lifetime, seconds.
    pub code_ttl: i64,
    /// Access token lifetime, seconds.
    pub access_ttl: i64,
    /// Absolute connection lifetime, seconds.
    pub connection_ttl: i64,
    /// A connection that never made an authenticated call is reclaimed after this, seconds.
    pub unused_connection_ttl: i64,
    /// Live connections.
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_unconnected_clients: 200,
            unconnected_client_ttl: 3600,
            connected_client_ttl: 90 * 86400,
            max_pending: 80,
            pending_ttl: 300,
            code_ttl: 90,
            access_ttl: 900,
            connection_ttl: 30 * 86400,
            unused_connection_ttl: 86400,
            max_connections: 500,
        }
    }
}

mod registry;
pub use registry::{CallbackPolicy, StaticClient};

/// Provider configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Public issuer origin, e.g. `https://browser.isoc.ooo`.
    pub issuer: String,
    /// Protected resource (the MCP URL).
    pub resource: String,
    /// Configurable compatibility policy for dynamic registration.
    pub callback_policy: CallbackPolicy,
    /// Operator-provisioned public clients.
    pub static_clients: Vec<StaticClient>,
    /// Extra exact HTTPS callback URLs (legacy config compatibility).
    pub extra_callbacks: Vec<String>,
    /// Limits.
    pub limits: Limits,
}

impl Config {
    /// Default configuration for an issuer and resource.
    #[must_use]
    pub fn new(issuer: &str, resource: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            resource: resource.to_owned(),
            callback_policy: CallbackPolicy::default(),
            static_clients: Vec::new(),
            extra_callbacks: Vec::new(),
            limits: Limits::default(),
        }
    }
}

/// A registered client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// Client id.
    pub client_id: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
}

/// Parameters of an authorization request.
#[derive(Debug, Clone, Default)]
pub struct AuthorizeRequest {
    /// `client_id`.
    pub client_id: String,
    /// `redirect_uri`.
    pub redirect_uri: String,
    /// `response_type`.
    pub response_type: String,
    /// `code_challenge`.
    pub code_challenge: String,
    /// `code_challenge_method`.
    pub code_challenge_method: String,
    /// `scope`.
    pub scope: Option<String>,
    /// `state`.
    pub state: Option<String>,
    /// `resource`.
    pub resource: Option<String>,
}

/// What the consent page shows and which cookie to set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentView {
    /// Host of the callback that will receive the result.
    pub callback_host: String,
    /// Exact validated callback origin for the consent form policy.
    pub callback_origin: String,
    /// Metadata document host, only for CIMD clients (not proof of process identity).
    pub metadata_host: Option<String>,
    /// Secret to place in the browser-binding cookie; set on the first view only.
    pub new_browser_secret: Option<String>,
}

/// Redirect target after a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    /// Full URL to send the browser to.
    pub url: String,
}

/// Authorization code exchange.
#[derive(Debug, Clone, Default)]
pub struct CodeExchange {
    /// `client_id`.
    pub client_id: String,
    /// `code`.
    pub code: String,
    /// `redirect_uri`.
    pub redirect_uri: String,
    /// `code_verifier`.
    pub code_verifier: String,
    /// `resource`.
    pub resource: Option<String>,
}

/// Refresh token exchange.
#[derive(Debug, Clone, Default)]
pub struct RefreshExchange {
    /// `client_id`.
    pub client_id: String,
    /// `refresh_token`.
    pub refresh_token: String,
    /// Optional RFC 8707 resource; omission uses the sole configured resource.
    pub resource: Option<String>,
}

/// Issued tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenPair {
    /// Access token.
    pub access_token: String,
    /// Refresh token.
    pub refresh_token: String,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    /// Granted scope.
    pub scope: String,
}

mod cimd;
mod http;
mod provider;
mod util;

pub use http::{EndedHook, router, router_with};
pub use provider::Provider;

impl std::fmt::Debug for dyn Clock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Clock")
    }
}
