//! Resolver and client policy tests. No real network is used.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use isoc_http::{ClientSettings, Lookup, PinnedResolver, ResolveError, build_client_with};
use isoc_net::HttpsOrigin;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone)]
struct Fixed {
    answer: Result<Vec<IpAddr>, io::ErrorKind>,
    calls: Arc<AtomicUsize>,
}

impl Fixed {
    fn ips(list: &[&str]) -> Self {
        Self {
            answer: Ok(list.iter().map(|s| s.parse().unwrap()).collect()),
            calls: Arc::default(),
        }
    }
    fn failing(kind: io::ErrorKind) -> Self {
        Self {
            answer: Err(kind),
            calls: Arc::default(),
        }
    }
    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Lookup for Fixed {
    fn lookup<'a>(&'a self, _host: &'a str) -> isoc_http::LookupFuture<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.clone().map_err(io::Error::from);
        Box::pin(async move { answer })
    }
}

const HOST: &str = "docs.example.com";

#[tokio::test]
async fn foreign_host_is_refused_without_any_dns_query() {
    let lookup = Fixed::ips(&["93.184.216.34"]);
    let r = PinnedResolver::new(HOST, lookup.clone());
    assert!(matches!(
        r.resolve_public("evil.example.com").await,
        Err(ResolveError::HostMismatch)
    ));
    assert!(matches!(
        r.resolve_public("DOCS.example.com.").await,
        Err(ResolveError::HostMismatch)
    ));
    assert_eq!(lookup.count(), 0);
}

#[tokio::test]
async fn mixed_public_and_private_answers_are_rejected_entirely() {
    let r = PinnedResolver::new(HOST, Fixed::ips(&["93.184.216.34", "127.0.0.1"]));
    assert!(matches!(
        r.resolve_public(HOST).await,
        Err(ResolveError::Policy(_))
    ));
}

#[tokio::test]
async fn every_non_public_class_is_rejected() {
    for ip in [
        "10.0.0.1",
        "169.254.169.254",
        "::1",
        "::ffff:10.0.0.1",
        "fd00::1",
        "64:ff9b::a00:1",
    ] {
        let r = PinnedResolver::new(HOST, Fixed::ips(&[ip]));
        assert!(
            matches!(r.resolve_public(HOST).await, Err(ResolveError::Policy(_))),
            "{ip}"
        );
    }
}

#[tokio::test]
async fn public_answers_are_deduplicated_and_unported() {
    let r = PinnedResolver::new(
        HOST,
        Fixed::ips(&[
            "93.184.216.34",
            "93.184.216.34",
            "2606:2800:220:1:248:1893:25c8:1946",
        ]),
    );
    let got = r.resolve_public(HOST).await.unwrap();
    let want: Vec<SocketAddr> = vec![
        "93.184.216.34:0".parse().unwrap(),
        "[2606:2800:220:1:248:1893:25c8:1946]:0".parse().unwrap(),
    ];
    assert_eq!(got, want);
}

#[tokio::test]
async fn empty_answer_and_lookup_errors_are_errors_not_panics() {
    let r = PinnedResolver::new(HOST, Fixed::ips(&[]));
    assert!(matches!(
        r.resolve_public(HOST).await,
        Err(ResolveError::NoAddress)
    ));
    let r = PinnedResolver::new(HOST, Fixed::failing(io::ErrorKind::TimedOut));
    assert!(matches!(
        r.resolve_public(HOST).await,
        Err(ResolveError::Lookup(_))
    ));
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(" | ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

#[tokio::test]
async fn client_never_connects_to_a_private_answer() {
    let lookup = Fixed::ips(&["127.0.0.1"]);
    let origin = HttpsOrigin::parse("https://docs.example.com").unwrap();
    let client = build_client_with(&origin, &ClientSettings::default(), lookup.clone()).unwrap();
    let err = client
        .get("https://docs.example.com/a")
        .send()
        .await
        .unwrap_err();
    assert!(
        chain(&err).contains("non-public destination rejected"),
        "{}",
        chain(&err)
    );
    assert_eq!(lookup.count(), 1);
}

#[tokio::test]
async fn client_refuses_other_hosts_and_plain_http() {
    let lookup = Fixed::ips(&["93.184.216.34"]);
    let origin = HttpsOrigin::parse("https://docs.example.com").unwrap();
    let client = build_client_with(&origin, &ClientSettings::default(), lookup.clone()).unwrap();
    assert!(
        client
            .get("http://docs.example.com/a")
            .send()
            .await
            .is_err()
    );
    assert!(
        client
            .get("https://evil.example.com/a")
            .send()
            .await
            .is_err()
    );
    assert_eq!(lookup.count(), 0);
}
