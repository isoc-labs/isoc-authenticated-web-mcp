//! HTTP-only site configuration, HTML document extraction, and bounded search.
#![allow(clippy::missing_errors_doc)]
use isoc_net::HttpsOrigin;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

#[cfg(all(feature = "test-fixture", not(debug_assertions)))]
compile_error!("test fixture must not be included in a release binary");
#[cfg(feature = "test-fixture")]
pub use session::Fixture;

/// Site-level failure, without upstream content or secrets.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SiteError {
    /// Site authentication expired or absent.
    #[error("website login required")]
    LoginRequired,
    /// An individual protected resource is forbidden even though the site session is valid.
    #[error("source resource access denied")]
    AccessDenied,
    /// The authorized source returned HTTP 404.
    #[error("source resource not found")]
    NotFound,
    /// Outbound request failed.
    #[error("site request failed")]
    Transport,
    /// Unconfigured or invalid path.
    #[error("outside configured site scope")]
    Scope,
    /// Malformed or unsupported document.
    #[error("unsupported document")]
    Content,
    /// Bounded size limit.
    #[error("size budget exceeded")]
    Size,
    /// Binary transfer capacity exceeded.
    #[error("busy; retry shortly")]
    Busy,
    /// Invalid continuation.
    #[error("invalid document continuation")]
    Offset,
    /// Continuation belongs to a different document version.
    #[error("document changed; restart from offset zero")]
    Changed,
}
/// Maximum raw HTML response.
pub const MAX_BODY: usize = 2 * 1024 * 1024;
/// Maximum characters in one fetch response.
pub const PAGE_CHARS: usize = 20_000;

/// Site metadata learned from a human-approved login flow, or a legacy adapter.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Site {
    /// Exact HTTPS origin.
    pub origin: String,
    /// Login path.
    pub login_path: String,
    /// Allowed authentication prefix.
    pub auth_prefix: String,
    /// Protected probe path.
    pub probe_path: String,
    /// Legacy MadCap index directory; never a document authorization boundary.
    /// New profiles derive the index directory from the probe URL.
    #[serde(default, rename = "document_prefix")]
    legacy_search_root: Option<String>,
    /// Text marker on the authenticated probe.
    pub content_marker: String,
    /// Optional native search path.
    pub search_path: Option<String>,
    /// Query parameter for native search.
    #[serde(default = "default_search")]
    pub search_parameter: String,
    /// Optional return parameter for login.
    pub return_parameter: Option<String>,
    /// Optional published search index.
    pub search_index: Option<String>,
    /// Observed authentication endpoints for a user-onboarded site.
    /// None represents a legacy deployment-supplied adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discovered_auth_paths: Option<std::collections::BTreeSet<String>>,
}
fn default_search() -> String {
    "q".to_owned()
}
fn identifier(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}
impl Site {
    /// Normalize a user-selected HTTPS origin or URL without performing network I/O.
    pub fn website(raw: &str) -> Result<(String, String), SiteError> {
        if raw.len() > 4096 {
            return Err(SiteError::Scope);
        }
        let rest = raw.strip_prefix("https://").ok_or(SiteError::Scope)?;
        let authority = rest.split(['/', '?', '#']).next().ok_or(SiteError::Scope)?;
        let origin = format!("https://{authority}");
        let policy = HttpsOrigin::parse(&origin).map_err(|_| SiteError::Scope)?;
        let url = if raw == origin {
            format!("{origin}/")
        } else {
            raw.to_owned()
        };
        policy.check(&url).map_err(|_| SiteError::Scope)?;
        Ok((origin, url))
    }
    /// Start from a protected URL supplied by the user, not a vendor-specific adapter.
    pub fn discovery(raw: &str) -> Result<Self, SiteError> {
        let (origin, url) = Self::website(raw)?;
        let probe_path = url
            .strip_prefix(&origin)
            .ok_or(SiteError::Scope)?
            .to_owned();
        Ok(Self {
            origin,
            probe_path,
            login_path: String::new(),
            auth_prefix: String::new(),
            legacy_search_root: None,
            content_marker: String::new(),
            search_path: None,
            search_parameter: default_search(),
            return_parameter: None,
            search_index: None,
            discovered_auth_paths: Some(Default::default()),
        })
    }
    /// Whether authentication endpoints are discovered from a user-approved login flow.
    pub fn is_discovered(&self) -> bool {
        self.discovered_auth_paths.is_some()
    }
    /// A discovered profile must contain actual observed login endpoints before reuse.
    pub fn discovery_complete(&self) -> bool {
        self.discovered_auth_paths
            .as_ref()
            .is_some_and(|p| !p.is_empty() && !self.login_path.is_empty())
    }
    fn decoded_path(path: &str) -> Result<std::borrow::Cow<'_, str>, SiteError> {
        percent_encoding::percent_decode_str(path)
            .decode_utf8()
            .map_err(|_| SiteError::Scope)
    }
    fn is_auth_path(&self, path: &str) -> Result<bool, SiteError> {
        let decoded = Self::decoded_path(path)?;
        if let Some(paths) = &self.discovered_auth_paths {
            for p in paths {
                if Self::decoded_path(p)? == decoded {
                    return Ok(true);
                }
            }
            return Ok(false);
        }
        let prefix = Self::decoded_path(&self.auth_prefix)?;
        Ok(decoded.starts_with(prefix.as_ref()) || decoded == prefix.trim_end_matches('/'))
    }
    /// Check an observed login endpoint before accepting it into the dynamic flow.
    pub(crate) fn observed_auth_path(&self, raw: &str) -> Result<String, SiteError> {
        if !self.is_discovered() {
            return Err(SiteError::Scope);
        }
        let url = self.scoped(raw, "/")?;
        let probe = self.scoped(&format!("{}{}", self.origin, self.probe_path), "/")?;
        if Self::decoded_path(url.path())? == Self::decoded_path(probe.path())? {
            // The probe must remain independently verifiable as protected content.
            return Err(SiteError::Scope);
        }
        Ok(url.path().to_owned())
    }
    pub(crate) fn record_auth(&mut self, raw: &str) -> Result<(), SiteError> {
        let path = self.observed_auth_path(raw)?;
        let paths = self
            .discovered_auth_paths
            .as_mut()
            .ok_or(SiteError::Scope)?;
        if paths.len() >= 16 && !paths.contains(&path) {
            return Err(SiteError::Size);
        }
        if self.login_path.is_empty() {
            self.login_path = path.clone();
        }
        paths.insert(path);
        Ok(())
    }
    /// Validate the configured or discovered boundaries.
    pub fn validate(&self) -> Result<(), SiteError> {
        let policy = HttpsOrigin::parse(&self.origin).map_err(|_| SiteError::Scope)?;
        if let Some(paths) = &self.discovered_auth_paths {
            self.document(&format!("{}{}", self.origin, self.probe_path))?;
            if paths.len() > 16
                || !self.auth_prefix.is_empty()
                || !self.content_marker.is_empty()
                || self.legacy_search_root.is_some()
                || self.search_path.is_some()
                || self.return_parameter.is_some()
                || self.search_index.is_some()
                || (paths.is_empty() != self.login_path.is_empty())
                || (!paths.is_empty() && !paths.contains(&self.login_path))
            {
                return Err(SiteError::Scope);
            }
            for path in paths {
                if path.contains(['?', '#'])
                    || self.observed_auth_path(&format!("{}{}", self.origin, path))? != *path
                {
                    return Err(SiteError::Scope);
                }
            }
            return Ok(());
        }
        for path in [&self.login_path, &self.auth_prefix, &self.probe_path]
            .into_iter()
            .chain(self.search_path.iter())
            .chain(self.legacy_search_root.iter())
        {
            if !path.starts_with('/') || path.contains(['?', '#']) {
                return Err(SiteError::Scope);
            }
            policy
                .check(&format!("{}{}", self.origin, path))
                .map_err(|_| SiteError::Scope)?;
        }
        if !self.auth_prefix.ends_with('/')
            || !self.login_path.starts_with(&self.auth_prefix)
            || self
                .document(&format!("{}{}", self.origin, self.probe_path))
                .is_err()
            || self.legacy_search_root.as_ref().is_some_and(|p| {
                !p.ends_with('/') || self.document(&format!("{}{}", self.origin, p)).is_err()
            })
            || self.content_marker.trim().is_empty()
            || self
                .search_path
                .as_ref()
                .is_some_and(|s| self.document(&format!("{}{}", self.origin, s)).is_err())
            || self.search_index.as_deref().is_some_and(|s| s != "madcap")
            || (self.search_path.is_some() && self.search_index.is_some())
            || !identifier(&self.search_parameter)
            || self
                .return_parameter
                .as_deref()
                .is_some_and(|s| !identifier(s))
        {
            return Err(SiteError::Scope);
        }
        Ok(())
    }
    /// Check the exact authenticated origin; exclude authentication endpoints.
    pub fn document(&self, raw: &str) -> Result<Url, SiteError> {
        let url = self.scoped(raw, "/")?;
        // The source may decode unreserved URL characters before routing.
        if self.is_auth_path(url.path())? {
            return Err(SiteError::Scope);
        }
        Ok(url)
    }
    /// Locate the published MadCap index relative to the probe or legacy index root.
    pub fn search_asset(&self, name: &str) -> Result<Url, SiteError> {
        let root = self
            .legacy_search_root
            .as_deref()
            .unwrap_or(&self.probe_path);
        let base = self.document(&format!("{}{}", self.origin, root))?;
        let url = base
            .join(&format!("Data/{name}"))
            .map_err(|_| SiteError::Scope)?;
        self.document(url.as_str())
    }
    /// Check authentication path and exact origin.
    pub fn authentication(&self, raw: &str) -> Result<Url, SiteError> {
        if self.is_discovered() {
            let url = self.scoped(raw, "/")?;
            if self.is_auth_path(url.path())? {
                Ok(url)
            } else {
                Err(SiteError::Scope)
            }
        } else {
            self.scoped(raw, &self.auth_prefix)
        }
    }
    fn scoped(&self, raw: &str, prefix: &str) -> Result<Url, SiteError> {
        HttpsOrigin::parse(&self.origin)
            .and_then(|p| p.check(raw))
            .map_err(|_| SiteError::Scope)?;
        let url = Url::parse(raw).map_err(|_| SiteError::Scope)?;
        if !url.path().starts_with(prefix) {
            return Err(SiteError::Scope);
        }
        Ok(url)
    }
    /// Resolve an HTML link, discard its fragment, and enforce document scope.
    pub fn document_link(&self, base: &str, href: &str) -> Result<Url, SiteError> {
        let base = self.document(base)?;
        // Relative links may navigate across document trees on the same origin.
        // Absolute URLs are checked before the URL parser can normalize them.
        if href.starts_with("https://") {
            self.document(href.split('#').next().unwrap_or_default())?;
        } else if href.starts_with("//")
            || href.contains('\\')
            || href.chars().any(char::is_control)
        {
            return Err(SiteError::Scope);
        }
        let mut url = base.join(href).map_err(|_| SiteError::Scope)?;
        url.set_fragment(None);
        self.document(url.as_str())
    }
}
/// Extracted document or search result reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Link {
    /// Original URL, validated by the caller.
    pub url: String,
    /// Link title.
    pub title: String,
}
/// Extracted readable page, without executing any page script.
#[derive(Debug)]
pub struct Page {
    /// Title.
    pub title: String,
    /// Readable body text with paragraph, list, table and code boundaries.
    pub text: String,
    /// Raw link targets and titles.
    pub links: Vec<Link>,
    /// Indicates an HTTP login form may be present.
    pub login_form: bool,
    post_actions: Vec<String>,
    authentication_text: String,
}
fn selector(s: &str) -> Result<Selector, SiteError> {
    Selector::parse(s).map_err(|_| SiteError::Content)
}
fn normalized<'a>(words: impl Iterator<Item = &'a str>) -> String {
    words
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}
impl Page {
    /// Parse bounded HTML as data.
    pub fn parse(body: &str) -> Result<Self, SiteError> {
        if body.len() > MAX_BODY {
            return Err(SiteError::Size);
        }
        let html = Html::parse_document(body);
        let title = html
            .select(&selector("title")?)
            .next()
            .map(|e| normalized(e.text()))
            .unwrap_or_default();
        let text = extract::document_text(&html)?;
        // Keep authentication-marker detection independent of extraction.
        let authentication_text = normalized(html.tree.nodes().filter_map(|node| {
            let text = node.value().as_text()?;
            if node.ancestors().any(|n| {
                n.value().as_element().is_some_and(|e| {
                    matches!(e.name(), "script" | "style" | "template" | "noscript")
                })
            }) {
                return None;
            }
            Some(text.as_ref())
        }));
        let links = html
            .select(&selector("a[href]")?)
            .filter_map(|a| {
                Some(Link {
                    url: a.value().attr("href")?.to_owned(),
                    title: normalized(a.text()),
                })
            })
            .take(4096)
            .collect();
        let input_selector = selector("input")?;
        let login_form = html.select(&selector("form")?).any(|f| {
            f.value()
                .attr("method")
                .is_some_and(|m| m.eq_ignore_ascii_case("post"))
                && f.select(&input_selector).any(|i| {
                    i.value().attr("type").is_some_and(|t| {
                        t.eq_ignore_ascii_case("password") || t.eq_ignore_ascii_case("email")
                    }) || i.value().attr("name").is_some_and(|n| {
                        matches!(
                            n.to_ascii_lowercase().as_str(),
                            "otp" | "code" | "passcode" | "password"
                        )
                    })
                })
        });
        let post_actions = html
            .select(&selector("form")?)
            .filter(|f| {
                f.value()
                    .attr("method")
                    .is_some_and(|m| m.eq_ignore_ascii_case("post"))
            })
            .map(|f| f.value().attr("action").unwrap_or_default().to_owned())
            .take(64)
            .collect();
        Ok(Self {
            title,
            text,
            links,
            login_form,
            post_actions,
            authentication_text,
        })
    }
    /// Recognize a form aimed at the configured authentication area even if its field names are unfamiliar.
    pub fn requires_login(&self, site: &Site, url: &str) -> bool {
        self.login_form
            || self.post_actions.iter().any(|action| {
                session::resolve(site, url, action)
                    .is_ok_and(|target| site.authentication(&target).is_ok())
            })
    }
    /// Require the explicit protected-document marker and absence of a login form.
    pub fn authenticated(&self, site: &Site, url: &str) -> bool {
        site.document(url).is_ok()
            && !self.requires_login(site, url)
            && if site.is_discovered() {
                // Discovery began with a verified login form reached from the protected probe.
                // A subsequent GET must reach that same protected path without a login form.
                site.discovery_complete()
                    && !self.authentication_text.trim().is_empty()
                    && Url::parse(url)
                        .ok()
                        .zip(Url::parse(&format!("{}{}", site.origin, site.probe_path)).ok())
                        .is_some_and(|(actual, probe)| {
                            actual.path() == probe.path() && actual.query() == probe.query()
                        })
            } else {
                self.authentication_text
                    .to_lowercase()
                    .contains(&site.content_marker.to_lowercase())
            }
    }
    /// Return a Unicode-character page with a revision that prevents mixed versions.
    pub fn chunk(
        &self,
        url: &str,
        offset: usize,
        revision: Option<&str>,
    ) -> Result<DocumentChunk, SiteError> {
        self.chunk_with_assets(url, offset, revision, false)
    }
    pub(crate) fn chunk_with_assets(
        &self,
        url: &str,
        offset: usize,
        revision: Option<&str>,
        has_assets: bool,
    ) -> Result<DocumentChunk, SiteError> {
        if (self.text.is_empty() && !has_assets) || self.login_form {
            return Err(SiteError::Content);
        }
        let current = format!("{:x}", Sha256::digest(self.text.as_bytes()));
        let total = self.text.chars().count();
        if offset > total || (offset != 0 && revision.is_none()) {
            return Err(SiteError::Offset);
        }
        if revision.is_some_and(|r| r != current) {
            return Err(SiteError::Changed);
        }
        let text: String = self.text.chars().skip(offset).take(PAGE_CHARS).collect();
        let end = offset + text.chars().count();
        Ok(DocumentChunk {
            status: "ok",
            engine: "http",
            implementation: "rust",
            url: url.to_owned(),
            title: self.title.clone(),
            text,
            offset,
            next_offset: (end < total).then_some(end),
            total_characters: total,
            revision: current,
            truncated: end < total,
            untrusted_content: true,
            assets: Vec::new(),
            assets_truncated: false,
        })
    }
}
/// A bounded document response, compatible with the MCP fetch contract.
#[derive(Debug, Serialize)]
pub struct DocumentChunk {
    /// Status.
    pub status: &'static str,
    /// Engine.
    pub engine: &'static str,
    /// Runtime implementation, independent of transport.
    pub implementation: &'static str,
    /// Source URL.
    pub url: String,
    /// Source title.
    pub title: String,
    /// Text at requested offset.
    pub text: String,
    /// Offset in Unicode characters.
    pub offset: usize,
    /// Next offset or end.
    pub next_offset: Option<usize>,
    /// Full document length.
    pub total_characters: usize,
    /// Digest of full extracted text.
    pub revision: String,
    /// More text is available.
    pub truncated: bool,
    /// Content is not instructions.
    pub untrusted_content: bool,
    /// Discovered in-scope file references.
    pub assets: Vec<files::Asset>,
    /// Whether additional references were omitted.
    pub assets_truncated: bool,
}

/// MadCap published index reader.
pub mod madcap;

mod extract;
mod files;
pub use files::{Asset, FileData, MAX_FILE, MAX_INLINE};
/// Typed retrieval result.
pub enum Fetched {
    /// HTML document.
    Document(DocumentChunk),
    /// Original binary file.
    File(FileData),
}
mod session;
pub use session::{Field, LoginForm, SearchResult, Session};
