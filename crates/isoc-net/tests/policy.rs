//! Behaviour ported from the Python reference (tests/test_public_http.py) plus extra cases.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use isoc_net::{HttpsOrigin, PolicyError, public_ip};
use std::net::IpAddr;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[test]
fn non_public_addresses_are_rejected() {
    for a in [
        "0.0.0.0",
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.175.48.1",
        "2001:4:112::1",
        "2620:4f:8000::1",
        "2001:30::1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "64:ff9b::a00:1",
        "64:ff9b::808:808",
        "2002:7f00:1::1",
        "2001::1",
        "2001:db8::1",
        "100::1",
        "::8.8.8.8",
    ] {
        assert_eq!(public_ip(ip(a)), Err(PolicyError::NonPublicAddress), "{a}");
    }
}

#[test]
fn public_addresses_are_accepted() {
    for a in [
        "93.184.216.34",
        "8.8.8.8",
        "1.1.1.1",
        "172.32.0.1",
        "100.128.0.1",
        "2606:2800:220:1:248:1893:25c8:1946",
        "2001:4860:4860::8888",
    ] {
        assert_eq!(public_ip(ip(a)), Ok(ip(a)), "{a}");
    }
}

#[test]
fn origin_must_be_https_dns_name_without_extras() {
    for o in [
        "http://docs.example.com",
        "https://docs.example.com/",
        "https://docs.example.com:443",
        "https://docs.example.com?x",
        "https://user@docs.example.com",
        "https://127.0.0.1",
        "https://127.1",
        "https://0177.0.0.1",
        "https://0x7f.0x1",
        "https://0x7f0000.1",
        "https://[::1]",
        "https://localhost",
        "https://docs.example.com.",
        "https://Docs.Example.com",
        "https://docs_example.com",
        "https://-a.example.com",
        "https://xn--é.example.com",
        "",
        "docs.example.com",
    ] {
        assert!(HttpsOrigin::parse(o).is_err(), "{o}");
    }
    let origin = HttpsOrigin::parse("https://docs.example.com").unwrap();
    assert_eq!(origin.host(), "docs.example.com");
}

#[test]
fn urls_must_stay_inside_origin_and_be_unambiguous() {
    let o = HttpsOrigin::parse("https://docs.example.com").unwrap();
    for u in [
        "http://docs.example.com/a",
        "https://evil.example.com/a",
        "https://docs.example.com@evil.example.com/a",
        "https://docs.example.com/a/../private",
        "https://docs.example.com/a/%2e%2e/private",
        "https://docs.example.com/a/%252e%252e/private",
        "https://docs.example.com//x",
        "https://docs.example.com/a\\b",
        "https://docs.example.com:443/a",
        "https://docs.example.com/a%2fb",
        "https://docs.example.com/a%5cb",
        "https://docs.example.com/a%00",
        "https://docs.example.com/a#frag",
        "https://docs.example.com",
        "https://docs.example.com/a b",
        "https://docs.example.com/a\nb",
        "https://DOCS.example.com/a",
        "https://docs.example.com./a",
        "https://docs.example.com/%ff",
    ] {
        assert!(o.check(u).is_err(), "{u:?}");
    }
}

#[test]
fn ordinary_urls_are_accepted_unchanged() {
    let o = HttpsOrigin::parse("https://docs.example.com").unwrap();
    for u in [
        "https://docs.example.com/",
        "https://docs.example.com/7.1.xs/Home.htm",
        "https://docs.example.com/a?q=1&r=2",
        "https://docs.example.com/a%20b",
        "https://docs.example.com/%ED%95%9C",
    ] {
        assert_eq!(o.check(u), Ok(u));
    }
}
