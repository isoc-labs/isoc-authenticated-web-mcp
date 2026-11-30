//! Network policy for outbound website access.
//!
//! Two independent checks guard every request to a website:
//! * [`HttpsOrigin`] pins requests to one exact HTTPS DNS origin and rejects ambiguous URLs.
//! * [`public_ip`] admits only globally routable unicast destinations. The DNS resolver of the
//!   HTTP client uses it, so a hostname can never lead to an internal address.
#![allow(clippy::missing_errors_doc)]

use percent_encoding::percent_decode_str;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Why a destination or URL was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The origin is not an HTTPS DNS origin.
    #[error("HTTPS DNS origin required")]
    BadOrigin,
    /// The URL is malformed or ambiguous.
    #[error("invalid or ambiguous URL")]
    BadUrl,
    /// The URL points outside the configured origin.
    #[error("URL outside configured HTTPS origin")]
    OutsideOrigin,
    /// The destination address is not a public unicast address.
    #[error("non-public destination rejected")]
    NonPublicAddress,
}

/// A configured website origin: HTTPS, default port, lowercase ASCII DNS name with a dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsOrigin {
    host: String,
}

fn valid_dns_host(host: &str) -> bool {
    if host.len() > 253 || !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    // WHATWG URL parsers recognize short, octal and hexadecimal IPv4 spellings.
    // Reject a numeric final label before a client can normalize it into an IP
    // literal and bypass the hostname resolver.
    if host.rsplit('.').next().is_some_and(|last| {
        last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return false;
    }
    host.split('.').all(|label| {
        let b = label.as_bytes();
        let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        (1..=63).contains(&b.len())
            && edge(b.first())
            && edge(b.last())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
    })
}

fn has_control_or_space(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || c == ' ')
}

impl HttpsOrigin {
    /// Parse and validate an origin such as `https://docs.example.com`.
    pub fn parse(origin: &str) -> Result<Self, PolicyError> {
        let host = origin
            .strip_prefix("https://")
            .ok_or(PolicyError::BadOrigin)?;
        if !valid_dns_host(host) {
            return Err(PolicyError::BadOrigin);
        }
        Ok(Self {
            host: host.to_owned(),
        })
    }

    /// The validated lowercase DNS host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Check that a URL stays inside this origin; returns the URL unchanged.
    ///
    /// The raw string is inspected, never a normalised form, so dot segments, encoded
    /// separators, double encoding, userinfo, ports and fragments cannot be used to reach a
    /// different resource than the one that was checked.
    pub fn check<'a>(&self, url: &'a str) -> Result<&'a str, PolicyError> {
        if has_control_or_space(url) || url.contains('\\') {
            return Err(PolicyError::BadUrl);
        }
        let rest = url
            .strip_prefix("https://")
            .ok_or(PolicyError::OutsideOrigin)?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        if authority != self.host {
            return Err(PolicyError::OutsideOrigin);
        }
        if !tail.starts_with('/') || tail.contains('#') {
            return Err(PolicyError::BadUrl);
        }
        let path = tail.split('?').next().unwrap_or_default();
        let lower = path.to_ascii_lowercase();
        if ["%2f", "%5c", "%3f", "%23", "%25", "%00"]
            .iter()
            .any(|p| lower.contains(p))
        {
            return Err(PolicyError::BadUrl);
        }
        let decoded = percent_decode_str(path)
            .decode_utf8()
            .map_err(|_| PolicyError::BadUrl)?;
        if decoded.contains('%')
            || decoded.chars().any(char::is_control)
            || decoded.starts_with("//")
            || decoded.split('/').any(|seg| seg == "." || seg == "..")
        {
            return Err(PolicyError::BadUrl);
        }
        Ok(url)
    }
}

fn v4_public(a: Ipv4Addr) -> bool {
    let [a0, a1, a2, _] = a.octets();
    !(a0 == 0
        || a0 == 10
        || (a0 == 100 && (64..=127).contains(&a1))
        || a0 == 127
        || (a0 == 169 && a1 == 254)
        || (a0 == 172 && (16..=31).contains(&a1))
        || (a0 == 192 && a1 == 0 && (a2 == 0 || a2 == 2))
        || (a0 == 192 && matches!((a1, a2), (31, 196) | (52, 193) | (88, 99) | (175, 48)))
        || (a0 == 192 && a1 == 168)
        || (a0 == 198 && (a1 == 18 || a1 == 19))
        || (a0 == 198 && a1 == 51 && a2 == 100)
        || (a0 == 203 && a1 == 0 && a2 == 113)
        || a0 >= 224)
}

fn v6_public(a: Ipv6Addr) -> bool {
    let s = a.segments();
    let s0 = s.first().copied().unwrap_or(0);
    let s1 = s.get(1).copied().unwrap_or(0);
    // Allow-list: global unicast 2000::/3 only, minus special-purpose ranges
    // (Teredo, benchmarking, documentation, ORCHID, 6to4).
    if s0 & 0xe000 != 0x2000 {
        return false;
    }
    // IANA special-purpose registries (including globally routed anycast ranges).
    let special_2001 = s0 == 0x2001 && (s1 <= 0x01ff || s1 == 0x0db8);
    let as112 = s0 == 0x2620 && s1 == 0x004f && s.get(2) == Some(&0x8000);
    let documentation_3fff = s0 == 0x3fff && s1 & 0xf000 == 0;
    !(special_2001 || as112 || s0 == 0x2002 || documentation_3fff)
}

/// Accept only globally routable unicast addresses.
pub fn public_ip(addr: IpAddr) -> Result<IpAddr, PolicyError> {
    let ok = match addr {
        IpAddr::V4(v4) => v4_public(v4),
        IpAddr::V6(v6) => v6_public(v6),
    };
    if ok {
        Ok(addr)
    } else {
        Err(PolicyError::NonPublicAddress)
    }
}
