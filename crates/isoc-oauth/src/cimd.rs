//! Public-client CIMD: strict HTTPS document identity, bounded discovery and cache.
use crate::registry::matches_redirect;
use crate::util::{native_callback, valid_extra_callback};
use crate::{Config, OAuthError};
use isoc_net::HttpsOrigin;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

const MAX_DOCUMENT: usize = 64 * 1024;
const MAX_CACHE: usize = 128;
const MAX_TTL: u64 = 300;

#[derive(Debug, Clone)]
pub(crate) struct CimdClient {
    id: String,
    host: String,
    redirects: Vec<String>,
}

impl CimdClient {
    pub(crate) fn matches(&self, id: &str, redirect: &str) -> bool {
        self.id == id && matches_redirect(self.redirects.iter(), redirect)
    }
    pub(crate) fn host(&self) -> &str {
        &self.host
    }
}

fn invalid() -> OAuthError {
    OAuthError::InvalidClient
}

fn simple_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~'))
        && !path.split('/').any(|s| matches!(s, "." | ".."))
}

fn document_origin(id: &str) -> Result<HttpsOrigin, OAuthError> {
    if id.len() > 2048 {
        return Err(invalid());
    }
    let (authority, path) = id
        .strip_prefix("https://")
        .and_then(|s| s.split_once('/'))
        .ok_or_else(invalid)?;
    let origin = HttpsOrigin::parse(&format!("https://{authority}")).map_err(|_| invalid())?;
    if path.is_empty() || !simple_path(&format!("/{path}")) {
        return Err(invalid());
    }
    origin.check(id).map_err(|_| invalid())?;
    Ok(origin)
}

fn permitted_redirect(cfg: &Config, origin: &HttpsOrigin, uri: &str) -> bool {
    if uri.len() > 2048 {
        return false;
    }
    if native_callback(uri) {
        return true;
    }
    // Reviewed cross-origin callbacks are allowed; otherwise require the metadata origin.
    let same_origin = origin.check(uri).is_ok()
        && uri
            .strip_prefix(&format!("https://{}", origin.host()))
            .is_some_and(simple_path);
    same_origin
        || (valid_extra_callback(uri)
            && (cfg.callback_policy.allows(uri) || cfg.extra_callbacks.iter().any(|u| u == uri)))
}

fn optional_contains(doc: &Value, key: &str, required: &str) -> bool {
    doc.get(key).is_none_or(|v| {
        v.as_array().is_some_and(|a| {
            a.iter().all(Value::is_string) && a.iter().any(|v| v.as_str() == Some(required))
        })
    })
}

// CIMD transition (MCP SEP-3149): the plural field declares capabilities;
// the legacy singular field is a preference when both are present. This
// server supports only public-client "none", never private_key_jwt.
fn supports_public_auth(doc: &Value) -> bool {
    let preference = doc.get("token_endpoint_auth_method");
    match doc.get("token_endpoint_auth_methods_supported") {
        None => preference.is_none_or(|v| v.as_str() == Some("none")),
        Some(methods) => methods.as_array().is_some_and(|a| {
            a.iter()
                .all(|v| matches!(v.as_str(), Some("none" | "private_key_jwt")))
                && a.iter().any(|v| v.as_str() == Some("none"))
                && preference.is_none_or(|v| v.is_string() && a.contains(v))
        }),
    }
}

fn parse_document(
    cfg: &Config,
    id: &str,
    origin: &HttpsOrigin,
    body: &[u8],
) -> Result<CimdClient, OAuthError> {
    if body.len() > MAX_DOCUMENT {
        return Err(invalid());
    }
    let doc: Value = serde_json::from_slice(body).map_err(|_| invalid())?;
    if doc.get("client_id").and_then(Value::as_str) != Some(id)
        || doc.get("client_secret").is_some()
        || doc.get("client_secret_expires_at").is_some()
        || doc.get("software_statement").is_some()
        || !supports_public_auth(&doc)
        || !optional_contains(&doc, "grant_types", "authorization_code")
        || !optional_contains(&doc, "response_types", "code")
    {
        return Err(invalid());
    }
    let entries = doc
        .get("redirect_uris")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if !(1..=8).contains(&entries.len()) {
        return Err(invalid());
    }
    let redirects = entries
        .iter()
        .map(|v| {
            let uri = v.as_str().ok_or_else(invalid)?;
            if !permitted_redirect(cfg, origin, uri) {
                return Err(invalid());
            }
            Ok(uri.to_owned())
        })
        .collect::<Result<Vec<_>, OAuthError>>()?;
    if doc
        .get("application_type")
        .is_some_and(|v| match v.as_str() {
            Some("native") => false,
            Some("web") => redirects.iter().any(|u| native_callback(u)),
            _ => true,
        })
    {
        return Err(invalid());
    }
    Ok(CimdClient {
        id: id.to_owned(),
        host: origin.host().to_owned(),
        redirects,
    })
}

fn cache_ttl(control: Option<&str>, age: u64) -> Duration {
    let mut max_age = None;
    if let Some(control) = control {
        for directive in control.split(',').map(str::trim) {
            let lower = directive.to_ascii_lowercase();
            let key = lower.split('=').next().unwrap_or_default().trim();
            if matches!(key, "no-store" | "no-cache" | "private") {
                return Duration::ZERO;
            }
            if key == "max-age" {
                let value = lower
                    .split_once('=')
                    .and_then(|(_, v)| v.trim().trim_matches('"').parse::<u64>().ok());
                if max_age.is_some() || value.is_none() {
                    return Duration::ZERO;
                }
                max_age = value;
            }
        }
    }
    Duration::from_secs(max_age.unwrap_or(60).min(MAX_TTL).saturating_sub(age))
}

struct Entry {
    client: CimdClient,
    until: Instant,
}

pub(crate) struct CimdRegistry {
    cache: Mutex<HashMap<String, Entry>>,
    in_flight: Semaphore,
}

impl Default for CimdRegistry {
    fn default() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            in_flight: Semaphore::new(8),
        }
    }
}

impl CimdRegistry {
    fn cached(&self, id: &str) -> Option<CimdClient> {
        let mut cache = self.cache.lock().ok()?;
        let now = Instant::now();
        cache.retain(|_, entry| entry.until > now);
        cache.get(id).map(|e| e.client.clone())
    }

    fn remember(&self, id: &str, client: &CimdClient, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        if let Ok(mut cache) = self.cache.lock() {
            cache.retain(|_, entry| entry.until > Instant::now());
            if cache.len() < MAX_CACHE || cache.contains_key(id) {
                cache.insert(
                    id.to_owned(),
                    Entry {
                        client: client.clone(),
                        until: Instant::now() + ttl,
                    },
                );
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn seed_fixture(
        &self,
        cfg: &Config,
        id: &str,
        body: &[u8],
    ) -> Result<(), OAuthError> {
        let client = parse_document(cfg, id, &document_origin(id)?, body)?;
        self.remember(id, &client, Duration::from_secs(60));
        Ok(())
    }

    pub(crate) async fn resolve(&self, cfg: &Config, id: &str) -> Result<CimdClient, OAuthError> {
        let origin = document_origin(id)?;
        if let Some(client) = self.cached(id) {
            return Ok(client);
        }
        let _slot = self
            .in_flight
            .try_acquire()
            .map_err(|_| OAuthError::Busy("client metadata discovery busy"))?;
        let settings = isoc_http::ClientSettings {
            connect_timeout: Duration::from_secs(4),
            request_timeout: Duration::from_secs(8),
        };
        let client =
            isoc_http::build_client(&origin, &settings).map_err(|_| OAuthError::Internal)?;
        // Exact origin, DNS filtering, no proxies, no redirects, no cookies; never fetch nested URLs.
        let mut response = client
            .get(id)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|_| OAuthError::Busy("client metadata discovery failed"))?;
        if response.status().as_u16() != 200 {
            return Err(invalid());
        }
        let mime = response
            .headers()
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if mime != "application/json"
            && !(mime.starts_with("application/") && mime.ends_with("+json"))
        {
            return Err(invalid());
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_DOCUMENT as u64)
        {
            return Err(invalid());
        }
        let controls = response
            .headers()
            .get_all("cache-control")
            .iter()
            .map(|v| v.to_str().unwrap_or("no-store"))
            .collect::<Vec<_>>()
            .join(",");
        let age = response
            .headers()
            .get("age")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let ttl = if response.headers().get_all("vary").iter().any(|v| {
            v.to_str()
                .map_or(true, |s| s.split(',').any(|part| part.trim() == "*"))
        }) {
            Duration::ZERO
        } else {
            cache_ttl(Some(&controls), age)
        };
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| OAuthError::Busy("client metadata discovery failed"))?
        {
            if chunk.len() > MAX_DOCUMENT.saturating_sub(body.len()) {
                return Err(invalid());
            }
            body.extend_from_slice(&chunk);
        }
        let verified = parse_document(cfg, id, &origin, &body)?;
        self.remember(id, &verified, ttl);
        Ok(verified)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;
    const ID: &str = "https://client.example.org/oauth/metadata.json";
    fn cfg() -> Config {
        Config::new(
            "https://browser.example.org",
            "https://browser.example.org/mcp",
        )
    }
    fn parse(doc: Value) -> Result<CimdClient, OAuthError> {
        parse_document(
            &cfg(),
            ID,
            &document_origin(ID).unwrap(),
            &serde_json::to_vec(&doc).unwrap(),
        )
    }
    #[test]
    fn strict_identifier_and_redirect_policy() {
        for id in [
            "http://client.example.org/doc",
            "https://127.0.0.1/doc",
            "https://[::1]/doc",
            "https://client.example.org:443/doc",
            "https://client.example.org/",
            "https://client.example.org/a/../b",
            "https://client.example.org/a%2fb",
            "https://client.example.org/doc#fragment",
            "https://user@client.example.org/doc",
            "https://client.example.org/doc?x=1",
        ] {
            assert!(document_origin(id).is_err(), "{id}");
        }
        let c = parse(json!({"client_id": ID,"redirect_uris":["http://127.0.0.1/callback","https://client.example.org/callback"],"token_endpoint_auth_method":"none","grant_types":["authorization_code","refresh_token"],"response_types":["code"]})).unwrap();
        assert!(c.matches(ID, "http://127.0.0.1:52341/callback"));
        assert!(c.matches(ID, "https://client.example.org/callback"));
        assert!(!c.matches(ID, "https://client.example.org/callback/other"));
        assert!(!c.matches(
            "https://other.example.org/doc",
            "http://127.0.0.1:52341/callback"
        ));
        for uri in [
            "http://10.0.0.1:8765/cb",
            "https://evil.example.org/cb",
            "https://client.example.org.evil.org/cb",
            "https://client.example.org/a/../cb",
            "https://client.example.org/cb?code=x",
        ] {
            assert!(
                parse(json!({"client_id":ID,"redirect_uris":[uri]})).is_err(),
                "{uri}"
            );
        }
    }
    #[test]
    fn rejects_mismatched_or_unsupported_metadata() {
        for doc in [
            json!({"client_id":"https://other.example.org/doc","redirect_uris":["http://localhost:8765/cb"]}),
            json!({"client_id":ID,"redirect_uris":[]}),
            json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"],"token_endpoint_auth_method":"private_key_jwt"}),
            json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"],"application_type":"web"}),
            json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"],"grant_types":["client_credentials"]}),
            json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"],"response_types":["token"]}),
            json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"],"client_secret":"x"}),
        ] {
            assert!(parse(doc).is_err());
        }
        assert!(
            parse_document(
                &cfg(),
                ID,
                &document_origin(ID).unwrap(),
                &vec![b' '; MAX_DOCUMENT + 1]
            )
            .is_err()
        );
    }
    #[test]
    fn transition_selects_none_only_when_explicitly_supported() {
        for (preference, methods, accepted) in [
            (
                json!("private_key_jwt"),
                json!(["none", "private_key_jwt"]),
                true,
            ),
            (json!("none"), json!(["private_key_jwt", "none"]), true),
            (json!("private_key_jwt"), json!(["private_key_jwt"]), false),
            (json!("none"), json!(["private_key_jwt"]), false),
            (json!("private_key_jwt"), json!(["none"]), false),
            (json!("none"), json!([]), false),
            (json!("none"), json!("none"), false),
            (json!(null), json!(["none"]), false),
            (
                json!("client_secret_basic"),
                json!(["none", "client_secret_basic"]),
                false,
            ),
        ] {
            let doc = json!({
                "client_id": ID, "redirect_uris": ["https://client.example.org/callback"],
                "token_endpoint_auth_method": preference,
                "token_endpoint_auth_methods_supported": methods,
                "jwks_uri": "https://client.example.org/jwks.json",
                "token_endpoint_auth_signing_alg": "RS256"
            });
            assert_eq!(parse(doc).is_ok(), accepted);
        }
        assert!(parse(json!({"client_id": ID, "redirect_uris": ["https://client.example.org/callback"], "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"]})).is_ok());
    }
    #[test]
    fn cache_is_bounded_and_respects_no_store() {
        assert_eq!(
            cache_ttl(Some("public, max-age=1000"), 10),
            Duration::from_secs(290)
        );
        assert_eq!(cache_ttl(Some("no-store, max-age=100"), 0), Duration::ZERO);
        assert_eq!(cache_ttl(Some("NO-CACHE"), 0), Duration::ZERO);
        assert_eq!(cache_ttl(Some("max-age=5"), 6), Duration::ZERO);
        let reg = CimdRegistry::default();
        let c =
            parse(json!({"client_id":ID,"redirect_uris":["http://localhost:8765/cb"]})).unwrap();
        reg.remember(ID, &c, Duration::ZERO);
        assert!(reg.cached(ID).is_none());
        reg.remember(ID, &c, Duration::from_secs(10));
        assert!(reg.cached(ID).is_some());
    }
}
