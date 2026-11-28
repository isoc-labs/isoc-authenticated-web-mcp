//! Outbound HTTPS client pinned to one origin.
#![allow(clippy::missing_errors_doc)]

mod resolve;

pub use resolve::{Lookup, LookupFuture, PinnedResolver, ResolveError, SystemLookup};

use isoc_net::HttpsOrigin;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::sync::Arc;
use std::time::Duration;

/// Tunables for the client; all bounded.
#[derive(Debug, Clone)]
pub struct ClientSettings {
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Whole-request timeout.
    pub request_timeout: Duration,
}

impl Default for ClientSettings {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(8),
            request_timeout: Duration::from_secs(30),
        }
    }
}

/// Client construction failed.
#[derive(Debug, thiserror::Error)]
#[error("HTTP client could not be built")]
pub struct ClientError(#[source] pub reqwest::Error);

/// Build a client for one origin using the system resolver.
pub fn build_client(
    origin: &HttpsOrigin,
    settings: &ClientSettings,
) -> Result<reqwest::Client, ClientError> {
    build_client_with(origin, settings, SystemLookup)
}

/// Build a client with an injected name lookup. The address policy is not injectable.
///
/// The client uses no proxy, speaks HTTPS only, never follows redirects (callers re-check
/// every `Location` against the origin policy) and resolves names only through
/// [`PinnedResolver`].
pub fn build_client_with<L: Lookup + 'static>(
    origin: &HttpsOrigin,
    settings: &ClientSettings,
    lookup: L,
) -> Result<reqwest::Client, ClientError> {
    configured_builder(origin, settings, lookup)
        .build()
        .map_err(ClientError)
}

/// Build an exact-origin client using a caller-owned cookie store.
pub fn build_cookie_client<C: reqwest::cookie::CookieStore + 'static>(
    origin: &HttpsOrigin,
    settings: &ClientSettings,
    cookies: Arc<C>,
) -> Result<reqwest::Client, ClientError> {
    configured_builder(origin, settings, SystemLookup)
        .cookie_provider(cookies)
        .build()
        .map_err(ClientError)
}

fn configured_builder<L: Lookup + 'static>(
    origin: &HttpsOrigin,
    settings: &ClientSettings,
    lookup: L,
) -> reqwest::ClientBuilder {
    let resolver = Arc::new(ReqwestResolver(Arc::new(PinnedResolver::new(
        origin.host(),
        lookup,
    ))));
    reqwest::Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(settings.connect_timeout)
        .timeout(settings.request_timeout)
        .pool_max_idle_per_host(2)
        .pool_idle_timeout(Duration::from_secs(30))
        .user_agent(concat!("isoc-web-mcp/", env!("CARGO_PKG_VERSION")))
        .dns_resolver(resolver)
}

struct ReqwestResolver<L>(Arc<PinnedResolver<L>>);

impl<L: Lookup + 'static> Resolve for ReqwestResolver<L> {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = Arc::clone(&self.0);
        Box::pin(async move {
            let addrs = resolver
                .resolve_public(name.as_str())
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}
