//! Shared redirect policy and configured public-client registry.
use crate::util::{native_callback, registered_callback_matches, valid_extra_callback};
use crate::{Config, OAuthError};
use serde::Deserialize;

/// Trusted HTTPS redirect rules for dynamic registration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackPolicy {
    /// Exact HTTPS redirect URIs.
    pub exact_https: Vec<String>,
    /// HTTPS prefixes followed by one opaque ASCII identifier, not arbitrary paths.
    pub https_path_id_prefixes: Vec<String>,
}

impl Default for CallbackPolicy {
    fn default() -> Self {
        // Checked in compatibility policy, not product-specific branching.
        serde_json::from_str(include_str!("default-callback-policy.json")).unwrap_or_else(|_| {
            Self {
                exact_https: Vec::new(),
                https_path_id_prefixes: Vec::new(),
            }
        })
    }
}

impl CallbackPolicy {
    pub(crate) fn validate(&self) -> bool {
        self.exact_https.len() <= 128
            && self.https_path_id_prefixes.len() <= 32
            && self.exact_https.iter().all(|uri| valid_extra_callback(uri))
            && self
                .https_path_id_prefixes
                .iter()
                .all(|prefix| prefix.ends_with('/') && valid_extra_callback(&format!("{prefix}id")))
    }

    pub(crate) fn allows(&self, uri: &str) -> bool {
        native_callback(uri)
            || self.exact_https.iter().any(|item| item == uri)
            || self.https_path_id_prefixes.iter().any(|prefix| {
                uri.strip_prefix(prefix).is_some_and(|id| {
                    (1..=200).contains(&id.len())
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
            })
    }
}

/// A public OAuth client explicitly provisioned by the operator.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticClient {
    /// Stable ID in the reserved s_ namespace.
    pub client_id: String,
    /// Exact HTTPS or strict native loopback callback URIs.
    pub redirect_uris: Vec<String>,
}

pub(crate) fn validate_config(cfg: &Config) -> Result<(), OAuthError> {
    if !cfg.callback_policy.validate()
        || !cfg.extra_callbacks.iter().all(|u| valid_extra_callback(u))
        || cfg.static_clients.len() > 128
    {
        return Err(OAuthError::InvalidRequest("invalid callback policy"));
    }
    let mut ids = std::collections::HashSet::new();
    for client in &cfg.static_clients {
        let valid_id = client.client_id.strip_prefix("s_").is_some_and(|id| {
            (1..=128).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
        if !valid_id
            || !ids.insert(&client.client_id)
            || !(1..=4).contains(&client.redirect_uris.len())
            || !client
                .redirect_uris
                .iter()
                .all(|uri| native_callback(uri) || valid_extra_callback(uri))
        {
            return Err(OAuthError::InvalidRequest(
                "invalid static client registration",
            ));
        }
    }
    Ok(())
}

pub(crate) fn matches_redirect(
    uris: impl Iterator<Item = impl AsRef<str>>,
    requested: &str,
) -> bool {
    uris.into_iter()
        .any(|u| registered_callback_matches(u.as_ref(), requested))
}
