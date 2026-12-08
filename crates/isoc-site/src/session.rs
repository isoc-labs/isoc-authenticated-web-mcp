//! Exact-origin HTTP sessions. No browser execution.
use crate::{DocumentChunk, Link, MAX_BODY, Page, Site, SiteError, madcap};
use isoc_http::{ClientSettings, build_cookie_client};
use isoc_net::HttpsOrigin;
use reqwest::{
    Client,
    header::{ACCEPT, CONTENT_TYPE, HeaderValue, LOCATION},
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use url::Url;

const MAX_PROFILE: usize = 256 * 1024;
const MAX_COOKIES: usize = 128;
struct Jar {
    origin: HttpsOrigin,
    store: Mutex<cookie_store::CookieStore>,
}
impl reqwest::cookie::CookieStore for Jar {
    fn set_cookies(&self, headers: &mut dyn Iterator<Item = &HeaderValue>, url: &Url) {
        if self.origin.check(url.as_str()).is_err() {
            return;
        }
        if let Ok(mut store) = self.store.lock() {
            for header in headers.take(MAX_COOKIES) {
                if store.iter_any().count() >= MAX_COOKIES {
                    break;
                }
                if let Ok(value) = header.to_str()
                    && value.len() <= 4096
                {
                    let _ = store.parse(value, url);
                }
            }
        }
    }
    fn cookies(&self, url: &Url) -> Option<HeaderValue> {
        self.origin.check(url.as_str()).ok()?;
        let store = self.store.lock().ok()?;
        let value = store
            .get_request_values(url)
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        if value.is_empty() || value.len() > 32 * 1024 {
            return None;
        }
        let mut header = HeaderValue::from_str(&value).ok()?;
        header.set_sensitive(true);
        Some(header)
    }
}
/// One site-specific session. The caller must keep it bound to one MCP connection.
pub struct Session {
    site: Site,
    client: Client,
    jar: Arc<Jar>,
}
/// Only non-secret labels and field identifiers are returned to the human login UI.
#[derive(Clone, Serialize)]
pub struct Field {
    /// Form field name.
    pub name: String,
    /// HTML input type.
    pub kind: String,
    /// Human-facing label.
    pub label: String,
}
/// Server-side login state; never serialize hidden form values to an AI client.
pub struct LoginForm {
    target: String,
    hidden: BTreeMap<String, String>,
    /// Fields for the human to fill in.
    pub fields: Vec<Field>,
}
/// Native or published-index search results.
#[derive(Debug, Serialize)]
pub struct SearchResult {
    /// "ok" or "partial_search".
    pub status: &'static str,
    /// HTTP engine.
    pub engine: &'static str,
    /// Runtime implementation, independent of transport.
    pub implementation: &'static str,
    /// Search implementation.
    pub search_mode: &'static str,
    /// Starting document or URL chosen for this search.
    pub search_context: String,
    /// Exact index URL when a published index is used.
    pub index_url: Option<String>,
    /// Ranking strategy and whether bounded body enrichment was available.
    pub ranking_mode: &'static str,
    /// Number of candidate documents successfully examined for ranking.
    pub ranking_pages_examined: usize,
    /// Original document references.
    pub results: Vec<Link>,
    /// Number of matched index topics or examined linked pages.
    pub matched_topic_count: Option<usize>,
    /// Pages examined for bounded partial search.
    pub pages_examined: Option<usize>,
    /// Content is untrusted.
    pub untrusted_content: bool,
}
impl Session {
    /// Create a session from a connection's decrypted profile, or start empty.
    pub fn new(site: Site, profile: Option<&[u8]>) -> Result<Self, SiteError> {
        site.validate()?;
        let origin = HttpsOrigin::parse(&site.origin).map_err(|_| SiteError::Scope)?;
        let store = match profile {
            Some(bytes) if bytes.len() <= MAX_PROFILE => {
                cookie_store::serde::json::load(bytes).map_err(|_| SiteError::Content)?
            }
            Some(_) => return Err(SiteError::Size),
            None => cookie_store::CookieStore::default(),
        };
        if store.iter_any().count() > MAX_COOKIES {
            return Err(SiteError::Size);
        }
        let jar = Arc::new(Jar {
            origin: origin.clone(),
            store: Mutex::new(store),
        });
        let client = build_cookie_client(&origin, &ClientSettings::default(), Arc::clone(&jar))
            .map_err(|_| SiteError::Transport)?;
        Ok(Self { site, client, jar })
    }
    /// The validated site descriptor, including any observed authentication endpoints.
    pub fn site(&self) -> &Site {
        &self.site
    }
    /// Export session-only data for immediate encrypted storage by the owner.
    pub fn profile(&self) -> Result<Vec<u8>, SiteError> {
        let mut data = Vec::new();
        let store = self.jar.store.lock().map_err(|_| SiteError::Transport)?;
        cookie_store::serde::json::save_incl_expired_and_nonpersistent(&store, &mut data)
            .map_err(|_| SiteError::Content)?;
        if data.len() > MAX_PROFILE {
            return Err(SiteError::Size);
        }
        Ok(data)
    }
    fn url(&self, path: &str) -> String {
        format!("{}{}", self.site.origin, path)
    }
    fn policy(&self, url: &str, login: bool, post: bool) -> Result<(), SiteError> {
        if post {
            if login {
                self.site.authentication(url)?;
                return Ok(());
            }
            return Err(SiteError::Scope);
        }
        if self.site.document(url).is_ok() {
            return Ok(());
        }
        let u = self.site.authentication(url)?;
        if login || u.path() == self.site.login_path {
            Ok(())
        } else {
            Err(SiteError::Scope)
        }
    }
    async fn read_bytes(mut response: reqwest::Response, max: usize) -> Result<Vec<u8>, SiteError> {
        let mut bytes = Vec::new();
        if response.content_length().is_some_and(|n| n > max as u64) {
            return Err(SiteError::Size);
        }
        while let Some(chunk) = response.chunk().await.map_err(|_| SiteError::Transport)? {
            if bytes.len().saturating_add(chunk.len()) > max {
                return Err(SiteError::Size);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
    async fn read_body(response: reqwest::Response, max: usize) -> Result<String, SiteError> {
        String::from_utf8(Self::read_bytes(response, max).await?).map_err(|_| SiteError::Content)
    }
    async fn request_raw(
        &self,
        mut url: String,
        login: bool,
        mut fields: Option<BTreeMap<String, String>>,
        accept: &str,
    ) -> Result<(reqwest::Response, String), SiteError> {
        let operation = async {
            for _ in 0..=5 {
                self.policy(&url, login, fields.is_some())?;
                let request = match fields.as_ref() {
                    Some(form) => self.client.post(&url).form(form),
                    None => self.client.get(&url),
                };
                let response = request
                    .header(ACCEPT, accept)
                    .header("accept-encoding", "identity")
                    .send()
                    .await
                    .map_err(|_| SiteError::Transport)?;
                let status = response.status().as_u16();
                if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    if fields.is_some() && matches!(status, 307 | 308) {
                        return Err(SiteError::Scope);
                    }
                    let location = response
                        .headers()
                        .get(LOCATION)
                        .and_then(|h| h.to_str().ok())
                        .ok_or(SiteError::Content)?;
                    let target = resolve(&self.site, &url, location)?;
                    if !login && self.site.authentication(&target).is_ok() {
                        return Err(SiteError::LoginRequired);
                    }
                    self.policy(&target, login, false)?;
                    url = target;
                    fields = None;
                    continue;
                }
                if status == 401 {
                    return Err(SiteError::LoginRequired);
                }
                if status == 403 {
                    return Err(SiteError::AccessDenied);
                }
                if status == 404 && !login {
                    return Err(SiteError::NotFound);
                }
                if status != 200 {
                    return Err(SiteError::Transport);
                }
                return Ok((response, url));
            }
            Err(SiteError::Scope)
        };
        tokio::time::timeout(Duration::from_secs(20), operation)
            .await
            .map_err(|_| SiteError::Transport)?
    }
    async fn request(
        &self,
        url: String,
        login: bool,
        fields: Option<BTreeMap<String, String>>,
    ) -> Result<(String, String), SiteError> {
        tokio::time::timeout(Duration::from_secs(20), async {
            let (response, actual) = self
                .request_raw(url, login, fields, "text/html")
                .await
                .map_err(|e| {
                    if e == SiteError::AccessDenied {
                        SiteError::LoginRequired
                    } else {
                        e
                    }
                })?;
            if !response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("text/html"))
            {
                return Err(SiteError::Content);
            }
            Ok((Self::read_body(response, MAX_BODY).await?, actual))
        })
        .await
        .map_err(|_| SiteError::Transport)?
    }
    /// Test the protected page; denial or a login form means reauthentication is required.
    pub async fn probe(&self) -> Result<bool, SiteError> {
        match self
            .request(self.url(&self.site.probe_path), false, None)
            .await
        {
            Ok((body, url)) => Ok(Page::parse(&body)?.authenticated(&self.site, &url)),
            Err(SiteError::LoginRequired) => Ok(false),
            Err(e) => Err(e),
        }
    }
    /// Discover an HTTP login form by following the user-selected protected URL.
    /// No network request is made until the human opens the sign-in handoff.
    pub async fn begin_discovery(&mut self) -> Result<LoginForm, SiteError> {
        if !self.site.is_discovered() || self.site.discovery_complete() {
            return Err(SiteError::Scope);
        }
        let (body, actual) = self
            .request(self.url(&self.site.probe_path), true, None)
            .await?;
        if !Page::parse(&body)?.login_form {
            return Err(SiteError::Content);
        }
        self.site.record_auth(&actual)?;
        let form = login_form(&self.site, &actual, &body)?;
        self.site.record_auth(&form.target)?;
        Ok(form)
    }
    /// Begin the human HTTP authentication workflow. No credentials are requested from the AI.
    pub async fn begin(&self) -> Result<LoginForm, SiteError> {
        if self.site.is_discovered() {
            return Err(SiteError::Scope);
        }
        let mut url = self.site.authentication(&self.url(&self.site.login_path))?;
        if let Some(parameter) = &self.site.return_parameter {
            url.query_pairs_mut()
                .append_pair(parameter, &self.site.probe_path);
        }
        let (body, url) = self.request(url.to_string(), true, None).await?;
        login_form(&self.site, &url, &body)
    }
    /// Submit a user-entered discovered form; record only actual same-origin form endpoints.
    pub async fn submit_human(
        &mut self,
        form: LoginForm,
        values: BTreeMap<String, String>,
    ) -> Result<Option<LoginForm>, SiteError> {
        if !self.site.is_discovered() {
            return self.submit(form, values).await;
        }
        let (body, actual) = self.send_form(form, values).await?;
        let page = Page::parse(&body)?;
        if !page.login_form && self.probe().await? {
            return Ok(None);
        }
        if !page.login_form {
            return Err(SiteError::LoginRequired);
        }
        self.site.record_auth(&actual)?;
        let next = login_form(&self.site, &actual, &body)?;
        self.site.record_auth(&next.target)?;
        Ok(Some(next))
    }
    /// Submit the current one-use form on behalf of the human. The core owns the grant lifecycle.
    pub async fn submit(
        &self,
        form: LoginForm,
        values: BTreeMap<String, String>,
    ) -> Result<Option<LoginForm>, SiteError> {
        if self.site.is_discovered() {
            return Err(SiteError::Scope);
        }
        let (body, url) = self.send_form(form, values).await?;
        if Page::parse(&body)?.authenticated(&self.site, &url) && self.probe().await? {
            return Ok(None);
        }
        Ok(Some(login_form(&self.site, &url, &body)?))
    }
    async fn send_form(
        &self,
        form: LoginForm,
        values: BTreeMap<String, String>,
    ) -> Result<(String, String), SiteError> {
        if values.len() != form.fields.len()
            || form.fields.iter().any(|f| {
                !values
                    .get(&f.name)
                    .is_some_and(|v| !v.is_empty() && v.len() <= 1024)
            })
        {
            return Err(SiteError::Content);
        }
        let mut data = form.hidden;
        data.extend(values);
        self.request(form.target, true, Some(data)).await
    }
    /// Read one protected HTML document with revision-checked continuation.
    pub async fn fetch(
        &self,
        url: &str,
        offset: usize,
        revision: Option<&str>,
    ) -> Result<DocumentChunk, SiteError> {
        match self.fetch_content(url, offset, revision).await? {
            crate::Fetched::Document(d) => Ok(d),
            crate::Fetched::File(_) => Err(SiteError::Content),
        }
    }
    /// Retrieve HTML or an allowlisted original binary file with the same session.
    pub async fn fetch_content(
        &self,
        url: &str,
        offset: usize,
        revision: Option<&str>,
    ) -> Result<crate::Fetched, SiteError> {
        if url.len() > 4096 {
            return Err(SiteError::Scope);
        }
        self.site.document(url)?;
        // The requested resource, not a version-specific login seed, is authoritative.
        tokio::time::timeout(Duration::from_secs(30), async {
            let result = self
                .request_raw(
                    url.to_owned(),
                    false,
                    None,
                    "text/html, image/*, application/pdf, application/octet-stream, */*;q=0.8",
                )
                .await;
            let (response, actual) = match result {
                Err(SiteError::AccessDenied) if matches!(self.probe().await, Ok(false)) => {
                    return Err(SiteError::LoginRequired);
                }
                other => other?,
            };
            if self.site.authentication(&actual).is_ok() {
                return Err(SiteError::LoginRequired);
            }
            let content_type = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .unwrap_or_default()
                .to_owned();
            if content_type
                .split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/html"))
            {
                let body = Self::read_body(response, MAX_BODY).await?;
                let p = Page::parse(&body)?;
                if p.requires_login(&self.site, &actual) {
                    return Err(SiteError::LoginRequired);
                }
                let (assets, assets_truncated) = crate::files::references(
                    &scraper::Html::parse_document(&body),
                    &self.site,
                    &actual,
                )?;
                let mut chunk =
                    p.chunk_with_assets(&actual, offset, revision, !assets.is_empty())?;
                if offset == 0 {
                    chunk.assets = assets;
                    chunk.assets_truncated = assets_truncated;
                }
                return Ok(crate::Fetched::Document(chunk));
            }
            if offset != 0 && revision.is_none() {
                return Err(SiteError::Offset);
            }
            // Reject content-encoded bodies rather than accidentally changing original bytes.
            if response
                .headers()
                .get("content-encoding")
                .is_some_and(|v| v != "identity")
            {
                return Err(SiteError::Content);
            }
            if actual.len() > 4096 {
                return Err(SiteError::Scope);
            }
            let actual = self.site.document(&actual)?;
            let permit = crate::files::permit()?;
            let metadata = ["content-disposition", "etag", "last-modified"].map(|name| {
                response
                    .headers()
                    .get(name)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
            });
            let mime = crate::files::media_type(
                &content_type,
                &actual,
                metadata.first().and_then(Option::as_deref),
            )?;
            let bytes = Self::read_bytes(response, crate::MAX_FILE).await?;
            let mut file = crate::FileData::checked(&actual, mime, bytes, permit)?;
            let [disposition, etag, modified] = metadata;
            file.source_metadata(
                &content_type,
                disposition.as_deref(),
                etag.as_deref(),
                modified.as_deref(),
            );
            if offset >= file.bytes.len() {
                return Err(SiteError::Offset);
            }
            if revision.is_some_and(|r| r != file.sha256) {
                return Err(SiteError::Changed);
            }
            Ok(crate::Fetched::File(file))
        })
        .await
        .map_err(|_| SiteError::Transport)?
    }
    async fn asset_at(&self, url: &str) -> Result<String, SiteError> {
        let url = self.site.document(url)?.to_string();
        let response = self
            .client
            .get(&url)
            .send()
            .await
            .map_err(|_| SiteError::Transport)?;
        let status = response.status().as_u16();
        if status == 401 {
            return Err(SiteError::LoginRequired);
        }
        if status == 403 {
            return Err(SiteError::AccessDenied);
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|h| h.to_str().ok())
                .ok_or(SiteError::Content)?;
            let target = resolve(&self.site, &url, location)?;
            if self.site.authentication(&target).is_ok() {
                return Err(SiteError::LoginRequired);
            }
            return Err(SiteError::Scope);
        }
        if status == 404 {
            return Err(SiteError::NotFound);
        }
        if status != 200
            || !response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("javascript"))
        {
            return Err(SiteError::Content);
        }
        Self::read_body(response, madcap::MAX_ASSET).await
    }
    /// Search the configured HTTP site. Partial linked-page searches are explicitly labeled.
    pub async fn search(&self, query: &str) -> Result<SearchResult, SiteError> {
        self.search_context(query, None).await
    }
    /// Search a user-selected same-origin document tree, independently of login.
    pub async fn search_context(
        &self,
        query: &str,
        context: Option<&str>,
    ) -> Result<SearchResult, SiteError> {
        if query.trim().is_empty() || query.len() > 1024 {
            return Err(SiteError::Content);
        }
        let default_context = self.url(&self.site.probe_path);
        let start = self.site.document(context.unwrap_or(&default_context))?;
        tokio::time::timeout(Duration::from_secs(30), async {
            if context.is_some() {
                // Validate the selected document itself, even when the original seed is gone.
                self.fetch(start.as_str(), 0, None).await?;
            } else if !self.probe().await? {
                return Err(SiteError::LoginRequired);
            }
            self.search_inner(query, start, context.is_some()).await
        })
        .await
        .map_err(|_| SiteError::Transport)?
    }
    async fn discover_index(&self, start: &Url) -> Result<Option<(Url, String)>, SiteError> {
        // A published index is evidence, not an assumption based on a vendor or version.
        // Probe only the selected directory and its ancestors (bounded to four).
        let mut directory = start.join("./").map_err(|_| SiteError::Scope)?;
        for _ in 0..4 {
            let candidate = directory
                .join("Data/Search.js")
                .map_err(|_| SiteError::Scope)?;
            match self.asset_at(candidate.as_str()).await {
                Ok(text) if madcap::Metadata::parse(&text).is_ok() => {
                    return Ok(Some((candidate, text)));
                }
                Ok(_) | Err(SiteError::NotFound | SiteError::Content | SiteError::AccessDenied) => {
                }
                Err(e) => return Err(e),
            }
            let parent = directory.join("../").map_err(|_| SiteError::Scope)?;
            if parent == directory {
                break;
            }
            directory = parent;
        }
        Ok(None)
    }
    async fn ranking_page(&self, url: &str, search: &madcap::Search) -> Result<usize, SiteError> {
        let (body, actual) = self.request(url.to_owned(), false, None).await?;
        if self.site.authentication(&actual).is_ok() {
            return Err(SiteError::LoginRequired);
        }
        let p = Page::parse(&body)?;
        if p.requires_login(&self.site, &actual) || p.text.is_empty() {
            return Err(SiteError::Content);
        }
        Ok(search.body_score(&p.text))
    }

    async fn rerank(
        &self,
        search: &madcap::Search,
        mut candidates: Vec<(usize, u64, Link)>,
        deadline: tokio::time::Instant,
    ) -> (Vec<Link>, &'static str, usize) {
        const LIMIT: usize = 16;
        let n = candidates.len().min(LIMIT);
        let mut scores = Vec::new();
        let mut complete = n > 0;
        for batch in candidates.iter().take(n).collect::<Vec<_>>().chunks(4) {
            let result = tokio::time::timeout_at(
                deadline,
                futures_util::future::join_all(
                    batch
                        .iter()
                        .map(|(_, _, link)| self.ranking_page(&link.url, search)),
                ),
            )
            .await;
            match result {
                Ok(values) => {
                    for value in values {
                        if let Ok(score) = value {
                            scores.push(score);
                        } else {
                            complete = false;
                        }
                    }
                }
                Err(_) => {
                    complete = false;
                    break;
                }
            }
            if !complete {
                break;
            }
        }
        let examined = scores.len();
        if complete
            && examined == n
            && let Some(prefix) = candidates.get_mut(..n)
        {
            for (candidate, score) in prefix.iter_mut().zip(scores) {
                candidate.0 += score;
            }
            prefix.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.2.url.cmp(&b.2.url))
                    .then_with(|| a.1.cmp(&b.1))
            });
        }
        let mode = if complete && examined == n {
            "metadata_and_bounded_body"
        } else if n == 0 {
            "metadata_only"
        } else {
            "metadata_only_body_incomplete"
        };
        (
            candidates
                .into_iter()
                .take(20)
                .map(|(_, _, link)| link)
                .collect(),
            mode,
            examined,
        )
    }

    async fn search_inner(
        &self,
        query: &str,
        start: Url,
        explicit_context: bool,
    ) -> Result<SearchResult, SiteError> {
        let started = tokio::time::Instant::now();
        let mut result = SearchResult {
            status: "ok",
            engine: "http",
            implementation: "rust",
            search_mode: "native",
            search_context: start.to_string(),
            index_url: None,
            ranking_mode: "site_order",
            ranking_pages_examined: 0,
            results: Vec::new(),
            matched_topic_count: None,
            pages_examined: None,
            untrusted_content: true,
        };
        let index = if !explicit_context && self.site.search_index.as_deref() == Some("madcap") {
            let url = self.site.search_asset("Search.js")?;
            let text = self.asset_at(url.as_str()).await?;
            Some((url, text))
        } else if explicit_context || self.site.is_discovered() {
            self.discover_index(&start).await?
        } else {
            None
        };
        if let Some((index_url, meta_text)) = index {
            result.index_url = Some(index_url.to_string());
            let meta = madcap::Metadata::parse(&meta_text)?;
            let mut search = madcap::Search::new(query)?;
            search.budget(&meta_text)?;
            for start in (0..meta.stem_chunks).step_by(4) {
                let names: Vec<_> = (start..(start + 4).min(meta.stem_chunks))
                    .map(|n| format!("SearchStem_Chunk{n}.js"))
                    .collect();
                let batch = futures_util::future::join_all(names.iter().map(|n| async {
                    let url = index_url.join(n).map_err(|_| SiteError::Scope)?;
                    self.asset_at(url.as_str()).await
                }))
                .await;
                for body in batch {
                    search.add_stem(&body?)?;
                }
            }
            let mut topics = Vec::new();
            let mut count = 0;
            let matches: Vec<_> = search.matches(&meta).into_iter().collect();
            for group in matches.chunks(4) {
                let names: Vec<_> = group
                    .iter()
                    .map(|(n, _)| format!("SearchTopic_Chunk{n}.js"))
                    .collect();
                let batch = futures_util::future::join_all(names.iter().map(|n| async {
                    let url = index_url.join(n).map_err(|_| SiteError::Scope)?;
                    self.asset_at(url.as_str()).await
                }))
                .await;
                for ((n, ids), body) in group.iter().zip(batch) {
                    count += ids.len();
                    let topic_url = index_url
                        .join(&format!("SearchTopic_Chunk{n}.js"))
                        .map_err(|_| SiteError::Scope)?;
                    topics.extend(search.topics_at(&self.site, topic_url.as_str(), ids, &body?)?);
                }
            }
            result.search_mode = "madcap_exact_word_and";
            result.matched_topic_count = Some(count);
            let candidates = madcap::ranked_candidates(topics);
            let deadline = (started + Duration::from_secs(27))
                .min(tokio::time::Instant::now() + Duration::from_secs(6));
            (
                result.results,
                result.ranking_mode,
                result.ranking_pages_examined,
            ) = self.rerank(&search, candidates, deadline).await;
        } else if !explicit_context && let Some(path) = &self.site.search_path {
            let mut url = self.site.document(&self.url(path))?;
            url.query_pairs_mut()
                .append_pair(&self.site.search_parameter, query);
            let (body, actual) = self.request(url.to_string(), false, None).await?;
            let page = Page::parse(&body)?;
            if page.requires_login(&self.site, &actual) || self.site.authentication(&actual).is_ok()
            {
                return Err(SiteError::LoginRequired);
            }
            let mut seen = BTreeSet::new();
            for link in page.links {
                if let Ok(url) = self.site.document_link(&actual, &link.url)
                    && !link.title.is_empty()
                    && seen.insert(url.to_string())
                {
                    result.results.push(Link {
                        url: url.to_string(),
                        title: link.title.chars().take(300).collect(),
                    });
                    if result.results.len() >= 20 {
                        break;
                    }
                }
            }
        } else {
            result.status = "partial_search";
            result.search_mode = "linked_pages";
            result.ranking_mode = "bounded_link_order";
            let terms: Vec<_> = query
                .to_lowercase()
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            let mut queue = VecDeque::from([start.to_string()]);
            let mut seen = BTreeSet::new();
            while let Some(url) = queue.pop_front() {
                if seen.len() >= 12 {
                    break;
                }
                if !seen.insert(url.clone()) {
                    continue;
                }
                let (body, actual) = self.request(url, false, None).await?;
                let page = Page::parse(&body)?;
                if page.requires_login(&self.site, &actual)
                    || self.site.authentication(&actual).is_ok()
                {
                    return Err(SiteError::LoginRequired);
                }
                let text = page.text.to_lowercase();
                if terms.iter().all(|term| text.contains(term)) {
                    result.results.push(Link {
                        url: actual.clone(),
                        title: page.title.chars().take(300).collect(),
                    });
                }
                for link in page.links {
                    if let Ok(target) = self.site.document_link(&actual, &link.url) {
                        let path = target.path().to_ascii_lowercase();
                        let u = target.to_string();
                        if target.query().is_none()
                            && (path.ends_with(".htm") || path.ends_with(".html"))
                            && !seen.contains(&u)
                            && !queue.contains(&u)
                            && queue.len() < 24
                        {
                            queue.push_back(u);
                        }
                    }
                }
            }
            result.pages_examined = Some(seen.len());
        }
        Ok(result)
    }
}
pub(crate) fn resolve(site: &Site, base: &str, location: &str) -> Result<String, SiteError> {
    let origin = HttpsOrigin::parse(&site.origin).map_err(|_| SiteError::Scope)?;
    if location.starts_with("https://") {
        origin.check(location).map_err(|_| SiteError::Scope)?;
    }
    if location.starts_with("//")
        || location.contains('\\')
        || location.chars().any(char::is_control)
        || location.contains('#')
    {
        return Err(SiteError::Scope);
    }
    let target = Url::parse(base)
        .and_then(|b| b.join(location))
        .map_err(|_| SiteError::Scope)?;
    origin
        .check(target.as_str())
        .map_err(|_| SiteError::Scope)?;
    Ok(target.to_string())
}
fn login_form(site: &Site, url: &str, body: &str) -> Result<LoginForm, SiteError> {
    site.authentication(url)?;
    let html = scraper::Html::parse_document(body);
    let forms = crate::selector("form")?;
    let inputs = crate::selector("input")?;
    let mut found = None;
    for form in html.select(&forms) {
        if !form
            .value()
            .attr("method")
            .is_some_and(|v| v.eq_ignore_ascii_case("post"))
        {
            continue;
        }
        let target = resolve(site, url, form.value().attr("action").unwrap_or(url))?;
        if site.is_discovered() {
            if site.observed_auth_path(&target).is_err() {
                continue;
            }
        } else if site.authentication(&target).is_err() {
            continue;
        }
        let mut hidden = BTreeMap::new();
        let mut fields = Vec::<Field>::new();
        let mut names = BTreeSet::new();
        for i in form.select(&inputs) {
            if i.value().attr("disabled").is_some() {
                continue;
            }
            let Some(name) = i.value().attr("name").filter(|v| !v.is_empty()) else {
                continue;
            };
            let kind = i
                .value()
                .attr("type")
                .unwrap_or("text")
                .to_ascii_lowercase();
            if matches!(kind.as_str(), "submit" | "button" | "reset") {
                continue;
            }
            if name.len() > 128 || !names.insert(name.to_owned()) {
                return Err(SiteError::Content);
            }
            match kind.as_str() {
                "hidden" => {
                    let v = i.value().attr("value").unwrap_or_default();
                    if v.len() > 4096 {
                        return Err(SiteError::Size);
                    }
                    hidden.insert(name.to_owned(), v.to_owned());
                }
                "text" | "email" | "password" | "number" | "tel" => fields.push(Field {
                    name: name.to_owned(),
                    kind,
                    label: i
                        .value()
                        .attr("placeholder")
                        .or_else(|| i.value().attr("aria-label"))
                        .unwrap_or(name)
                        .chars()
                        .take(100)
                        .collect(),
                }),
                _ => return Err(SiteError::Content),
            }
        }
        if fields.is_empty() {
            continue;
        }
        if found.is_some() || fields.len() > 8 || hidden.len() > 32 {
            return Err(SiteError::Content);
        }
        found = Some(LoginForm {
            target,
            hidden,
            fields,
        });
    }
    found.ok_or(SiteError::Content)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use reqwest::cookie::CookieStore as _;
    fn site() -> Site {
        serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","content_marker":"Private docs"}"#).unwrap()
    }
    #[test]
    fn human_form_only_exposes_labels() {
        let s = site();
        let f=login_form(&s,"https://docs.example.com/auth/login",r#"<form method="POST" action="/auth/start"><input name="csrf" type="hidden" value="synthetic-hidden"><input name="email" type="email" placeholder="Email"></form>"#).unwrap();
        let visible = serde_json::to_string(&f.fields).unwrap();
        assert!(visible.contains("Email") && !visible.contains("synthetic-hidden"));
        assert_eq!(f.target, "https://docs.example.com/auth/start");
        assert_eq!(f.hidden.get("csrf").unwrap(), "synthetic-hidden");
        for action in [
            "https://other.example.com/auth/start",
            "/docs/home.htm",
            "//docs.example.com/auth/start",
        ] {
            let html = format!("<form method='post' action='{action}'><input name='email'></form>");
            assert!(login_form(&s, "https://docs.example.com/auth/login", &html).is_err());
        }
    }
    #[test]
    fn scoped_cookie_roundtrip() {
        let session = Session::new(site(), None).unwrap();
        let url = Url::parse("https://docs.example.com/docs/home.htm").unwrap();
        let other = Url::parse("https://other.example.com/docs/home.htm").unwrap();
        let input = HeaderValue::from_static("fixture=alice; Path=/; Secure; HttpOnly");
        session.jar.set_cookies(&mut [&input].into_iter(), &url);
        assert_eq!(session.jar.cookies(&url).unwrap(), "fixture=alice");
        assert!(session.jar.cookies(&other).is_none());
        let restored = Session::new(site(), Some(&session.profile().unwrap())).unwrap();
        assert_eq!(restored.jar.cookies(&url).unwrap(), "fixture=alice");
        assert!(
            Session::new(site(), None)
                .unwrap()
                .jar
                .cookies(&url)
                .is_none()
        );
    }
}

#[cfg(any(test, feature = "test-fixture"))]
#[path = "session_fixture.rs"]
mod fixture;
#[cfg(feature = "test-fixture")]
pub use fixture::Fixture;
