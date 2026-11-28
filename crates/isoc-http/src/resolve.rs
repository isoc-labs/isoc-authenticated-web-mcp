//! DNS resolution that can only yield public addresses for the pinned host.

use isoc_net::public_ip;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::time::Duration;

/// Most addresses handed to the connector for one name.
const MAX_ADDRESSES: usize = 8;
/// Longest a single DNS lookup may take.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a name could not be resolved to safe addresses.
#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The name is not the pinned host.
    #[error("host is not the configured origin")]
    HostMismatch,
    /// The resolver failed.
    #[error("DNS lookup failed")]
    Lookup(#[source] io::Error),
    /// No addresses came back.
    #[error("no address")]
    NoAddress,
    /// An address was not public.
    #[error(transparent)]
    Policy(#[from] isoc_net::PolicyError),
}

/// Future returned by a lookup.
pub type LookupFuture<'a> = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// A source of raw DNS answers.
pub trait Lookup: Send + Sync {
    /// Resolve a host name.
    fn lookup<'a>(&'a self, host: &'a str) -> LookupFuture<'a>;
}

/// The operating-system resolver, with a timeout.
#[derive(Debug, Clone, Copy)]
pub struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup<'a>(&'a self, host: &'a str) -> LookupFuture<'a> {
        Box::pin(async move {
            let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0)))
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            Ok(found.map(|a| a.ip()).collect())
        })
    }
}

/// Resolver pinned to one host.
#[derive(Debug)]
pub struct PinnedResolver<L> {
    host: String,
    lookup: L,
}

impl<L: Lookup> PinnedResolver<L> {
    /// Create a resolver for `host`.
    pub fn new(host: &str, lookup: L) -> Self {
        Self {
            host: host.to_owned(),
            lookup,
        }
    }

    /// Resolve `name`, returning only validated public addresses.
    ///
    /// A name other than the pinned host is refused before any DNS query. If any answer is
    /// not public the whole answer is rejected, so a mixed public/private record set cannot
    /// be used to reach an internal address.
    pub async fn resolve_public(&self, name: &str) -> Result<Vec<SocketAddr>, ResolveError> {
        if name != self.host {
            return Err(ResolveError::HostMismatch);
        }
        let answers = self
            .lookup
            .lookup(name)
            .await
            .map_err(ResolveError::Lookup)?;
        let mut safe: Vec<IpAddr> = Vec::new();
        for ip in answers {
            let ip = public_ip(ip)?;
            if !safe.contains(&ip) {
                safe.push(ip);
            }
        }
        safe.truncate(MAX_ADDRESSES);
        if safe.is_empty() {
            return Err(ResolveError::NoAddress);
        }
        Ok(safe.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
    }
}
