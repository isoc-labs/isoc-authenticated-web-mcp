//! Small helpers: randomness, hashing, PKCE, callback and redirect rules.

use crate::OAuthError;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Random URL-safe token with 256 bits of entropy.
pub(crate) fn random_token() -> Result<String, OAuthError> {
    let mut buf = [0_u8; 32];
    getrandom::fill(&mut buf).map_err(|_| OAuthError::Internal)?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Random lowercase hex identifier (128 bits).
pub(crate) fn random_id() -> Result<String, OAuthError> {
    let mut buf = [0_u8; 16];
    getrandom::fill(&mut buf).map_err(|_| OAuthError::Internal)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// SHA-256 of a secret, hex encoded; only digests are persisted.
pub(crate) fn digest(secret: &str) -> String {
    Sha256::digest(secret.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn ct_eq(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// RFC 7636 code verifier syntax.
pub(crate) fn valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len()) && v.bytes().all(unreserved)
}

/// S256 challenge syntax: base64url of a SHA-256 digest (43 chars).
pub(crate) fn valid_challenge(c: &str) -> bool {
    c.len() == 43
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

pub(crate) fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    valid_verifier(verifier)
        && ct_eq(
            &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            challenge,
        )
}

/// Callbacks of the supported AI clients. Exact matches only.
pub(crate) fn builtin_callback(uri: &str) -> bool {
    if let Some(id) = uri.strip_prefix("https://chatgpt.com/connector/oauth/") {
        return (1..=200).contains(&id.len())
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    }
    matches!(
        uri,
        "https://chatgpt.com/connector_platform_oauth_redirect"
            | "https://claude.ai/api/mcp/auth_callback"
            | "https://claude.com/api/mcp/auth_callback"
    )
}

/// Strict native loopback callback. Only the port may vary after registration.
/// Keep the raw host and path for exact matching; no userinfo, query, fragment,
/// escapes or ambiguous URL normalization in this initial native profile.
fn loopback_parts(uri: &str) -> Option<(&str, &str, &str)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path) = rest.split_once('/')?;
    let (host, port) = authority.rsplit_once(':')?;
    if !matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.starts_with('0')
        || port.parse::<u16>().ok()? == 0
        || !path.bytes().all(|b| unreserved(b) || b == b'/')
        || path.split('/').any(|segment| matches!(segment, "." | ".."))
    {
        return None;
    }
    Some((host, port, path))
}

pub(crate) fn native_callback(uri: &str) -> bool {
    loopback_parts(uri).is_some()
}

pub(crate) fn registered_callback_matches(registered: &str, requested: &str) -> bool {
    if registered == requested {
        return true;
    }
    match (loopback_parts(registered), loopback_parts(requested)) {
        (Some((a, _, p)), Some((b, _, q))) => a == b && p == q,
        _ => false,
    }
}

pub(crate) fn callback_origin(uri: &str) -> String {
    if let Some((host, port, _)) = loopback_parts(uri) {
        return format!("http://{host}:{port}");
    }
    format!("https://{}", callback_host(uri))
}

/// Operator-supplied extra callback: exact HTTPS URL, DNS host, no port, query, fragment or wildcard.
pub(crate) fn valid_extra_callback(uri: &str) -> bool {
    let Some(rest) = uri.strip_prefix("https://") else {
        return false;
    };
    let Some((host, path)) = rest.split_once('/') else {
        return false;
    };
    host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !path.is_empty()
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'*' | b'\\' | b'@'))
}

/// Host part of an already validated HTTPS callback.
pub(crate) fn callback_host(uri: &str) -> String {
    if let Some((host, port, _)) = loopback_parts(uri) {
        return format!("{host}:{port}");
    }
    uri.strip_prefix("https://")
        .and_then(|r| r.split('/').next())
        .unwrap_or_default()
        .to_owned()
}

/// Append query parameters to a validated callback URL.
pub(crate) fn redirect_url(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = base.to_owned();
    out.push(if base.contains('?') { '&' } else { '?' });
    let encoded: Vec<String> = pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", utf8_percent_encode(v, QUERY)))
        .collect();
    out.push_str(&encoded.join("&"));
    out
}
