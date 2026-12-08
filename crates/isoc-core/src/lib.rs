//! Connection-bound HTTP document service. No server-side browser.
#![allow(clippy::missing_errors_doc)]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use isoc_oauth::{Clock, Provider};
use isoc_site::{Field, LoginForm, Session, Site, SiteError};
use isoc_store::ProfileStore;
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard},
};

/// At most this many distinct connections may have active operations.
pub const ACTIVE_LIMIT: usize = 20;
const MAX_GRANTS: usize = 40;
const MAX_WAITING_PER_SUBJECT: usize = 4;
const MAX_WAITING: usize = 80;
const READ_WAIT: std::time::Duration = std::time::Duration::from_secs(35);
const MAX_LOGINS: usize = 20;
const GRANT_TTL: i64 = 300;
const LOGIN_TTL: i64 = 900;
type Pair = (String, String);

/// Errors safe for presentation to the AI or human.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Unknown or ended connection.
    #[error("connection no longer active")]
    Unauthorized,
    /// Invalid or unsupported website URL.
    #[error("website URL is invalid or unsupported")]
    UnsupportedSite,
    /// Concurrent activity limit.
    #[error("busy; retry shortly")]
    Busy,
    /// Handoff expired, consumed, or invalid.
    #[error("invalid or expired sign-in link")]
    InvalidHandoff,
    /// Website error.
    #[error(transparent)]
    Site(#[from] SiteError),
    /// State operation failed.
    #[error("service state unavailable")]
    Internal,
}
impl Error {
    /// Result status for tool responses.
    pub fn result(&self) -> Value {
        let status = match self {
            Self::Unauthorized => "unauthorized",
            Self::UnsupportedSite => "unsupported_site",
            Self::Busy | Self::Site(SiteError::Busy) => "busy",
            Self::InvalidHandoff => "invalid_handoff",
            Self::Site(SiteError::LoginRequired) => "login_required",
            Self::Site(SiteError::Changed) => "document_changed",
            Self::Site(SiteError::Content) => "unsupported_content",
            Self::Site(SiteError::AccessDenied) => "access_denied",
            Self::Site(SiteError::Size) => "size_limit_exceeded",
            Self::Site(SiteError::NotFound) => "source_not_found",
            Self::Site(SiteError::Transport) => "source_request_failed",
            Self::Site(SiteError::Offset) => "invalid_continuation",
            _ => "error",
        };
        if status == "busy" {
            json!({"status":status,"message":self.to_string(),"retry_after_seconds":2})
        } else {
            json!({"status":status,"message":self.to_string()})
        }
    }
}
fn random() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
fn digest(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}
fn token(s: &str) -> bool {
    s.len() == 43
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

#[derive(Default)]
struct Admission {
    active: BTreeSet<Pair>,
    waiting: BTreeMap<String, usize>,
}
impl Admission {
    fn wait(&mut self, subject: &str) -> Result<(), Error> {
        if self.waiting.values().sum::<usize>() >= MAX_WAITING
            || self.waiting.get(subject).copied().unwrap_or(0) >= MAX_WAITING_PER_SUBJECT
        {
            return Err(Error::Busy);
        }
        *self.waiting.entry(subject.to_owned()).or_default() += 1;
        Ok(())
    }
    fn un_wait(&mut self, subject: &str) {
        if let Some(count) = self.waiting.get_mut(subject) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.waiting.remove(subject);
            }
        }
    }
    fn acquire(&mut self, key: &Pair) -> Result<(), Error> {
        if self.active.contains(key) {
            return Err(Error::Busy);
        }
        let own = self.active.iter().filter(|(s, _)| s == &key.0).count();
        let subjects = self
            .active
            .iter()
            .map(|(s, _)| s)
            .collect::<BTreeSet<_>>()
            .len();
        if own >= 4 || (own == 0 && subjects >= ACTIVE_LIMIT) {
            return Err(Error::Busy);
        }
        self.active.insert(key.clone());
        Ok(())
    }
}
struct Guard<'a> {
    service: &'a Service,
    key: Pair,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.service.state.lock() {
            state.admission.active.remove(&self.key);
        }
        self.service.changed.notify_waiters();
    }
}
struct Waiting<'a> {
    service: &'a Service,
    subject: String,
}
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.service.state.lock() {
            state.admission.un_wait(&self.subject);
        }
    }
}
struct Grant {
    pair: Pair,
    requested_url: String,
    expires: i64,
}
struct Login {
    pair: Pair,
    expires: i64,
    grant_digest: String,
    session: Session,
    form: LoginForm,
}
#[derive(Default)]
struct State {
    admission: Admission,
    grants: HashMap<String, Grant>,
    logins: HashMap<String, Login>,
}
/// Human-visible login state. Does not contain hidden input values or website cookies.
#[derive(Serialize)]
pub struct LoginView {
    /// in_progress or authenticated/cancelled.
    pub status: &'static str,
    /// Configured website.
    pub website: String,
    /// Human input fields.
    pub fields: Vec<Field>,
}
fn view(login: &Login) -> LoginView {
    LoginView {
        status: "in_progress",
        website: login.pair.1.clone(),
        fields: login.form.fields.clone(),
    }
}
/// Shared service state.
pub struct Service {
    provider: Arc<Provider>,
    profiles: Arc<ProfileStore>,
    clock: Arc<dyn Clock>,
    base: String,
    sites: BTreeMap<String, Site>,
    state: Mutex<State>,
    changed: tokio::sync::Notify,
    #[cfg(feature = "test-fixture")]
    fixture: Option<Arc<isoc_site::Fixture>>,
}
impl Service {
    /// Start with an encrypted profile store; legacy site adapters are optional.
    pub fn new(
        provider: Arc<Provider>,
        profiles: Arc<ProfileStore>,
        clock: Arc<dyn Clock>,
        base: String,
        sites: Vec<Site>,
    ) -> Result<Self, Error> {
        isoc_net::HttpsOrigin::parse(&base).map_err(|_| Error::UnsupportedSite)?;
        if base != provider.config().issuer
            || format!("{base}/mcp") != provider.config().resource
            || sites.len() > 32
        {
            return Err(Error::UnsupportedSite);
        }
        let mut configured = BTreeMap::new();
        for site in sites {
            site.validate()?;
            if configured.insert(site.origin.clone(), site).is_some() {
                return Err(Error::UnsupportedSite);
            }
        }
        Ok(Self {
            provider,
            profiles,
            clock,
            base,
            sites: configured,
            state: Mutex::new(State::default()),
            changed: tokio::sync::Notify::new(),
            #[cfg(feature = "test-fixture")]
            fixture: None,
        })
    }
    /// Inject only the fixed synthetic HTTPS fixture in debug integration tests.
    #[cfg(feature = "test-fixture")]
    pub fn with_test_fixture(mut self, fixture: Arc<isoc_site::Fixture>) -> Self {
        self.fixture = Some(fixture);
        self
    }
    fn session(&self, site: Site, profile: Option<&[u8]>) -> Result<Session, Error> {
        #[cfg(feature = "test-fixture")]
        if let Some(fixture) = &self.fixture {
            return Ok(fixture.configured_session(site, profile));
        }
        Ok(Session::new(site, profile)?)
    }
    fn metadata_key(origin: &str) -> String {
        format!("site-metadata:{origin}")
    }
    fn load_site(&self, subject: &str, origin: &str) -> Result<Option<Site>, Error> {
        if let Some(data) = self
            .profiles
            .load(subject, &Self::metadata_key(origin))
            .map_err(|_| Error::Internal)?
        {
            let site: Site = serde_json::from_slice(&data).map_err(|_| Error::Internal)?;
            site.validate()?;
            if site.origin != origin || (site.is_discovered() && !site.discovery_complete()) {
                return Err(Error::Internal);
            }
            return Ok(Some(site));
        }
        Ok(self.sites.get(origin).cloned())
    }
    fn save_session(&self, pair: &Pair, session: &Session) -> Result<(), Error> {
        let site = session.site();
        if site.origin != pair.1 || (site.is_discovered() && !site.discovery_complete()) {
            return Err(Error::Internal);
        }
        let metadata = serde_json::to_vec(site).map_err(|_| Error::Internal)?;
        let cookies = session.profile()?;
        // Keep legacy cookie bytes readable by the previous runtime. Metadata is separately
        // encrypted under the same subject and an origin-specific namespace.
        let metadata_key = Self::metadata_key(&pair.1);
        if self
            .profiles
            .load(&pair.0, &metadata_key)
            .map_err(|_| Error::Internal)?
            .as_deref()
            != Some(metadata.as_slice())
        {
            // Invalidate the old cookie profile before replacing its descriptor.
            // An interrupted write must not pair old cookies with a new descriptor.
            self.profiles
                .delete(&pair.0, &pair.1)
                .map_err(|_| Error::Internal)?;
            self.profiles
                .save(&pair.0, &metadata_key, &metadata)
                .map_err(|_| Error::Internal)?;
        }
        if self.profiles.save(&pair.0, &pair.1, &cookies).is_err() {
            // Never use a mismatched old cookie jar with newly observed endpoints.
            self.profiles
                .delete(&pair.0, &pair.1)
                .map_err(|_| Error::Internal)?;
            return Err(Error::Internal);
        }
        Ok(())
    }
    fn lock(&self) -> Result<MutexGuard<'_, State>, Error> {
        self.state.lock().map_err(|_| Error::Internal)
    }
    fn live(&self, subject: &str) -> Result<(), Error> {
        if self
            .provider
            .subject_active(subject)
            .map_err(|_| Error::Internal)?
        {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
    /// Resolve a valid HTTPS document URL without outbound requests.
    pub fn origin_for_url(&self, url: &str) -> Result<String, Error> {
        let (origin, _) = Site::website(url).map_err(|_| Error::UnsupportedSite)?;
        Ok(origin)
    }
    fn operation(&self, key: &Pair) -> Result<Guard<'_>, Error> {
        let mut state = self.lock()?;
        self.live(&key.0)?;
        isoc_net::HttpsOrigin::parse(&key.1).map_err(|_| Error::UnsupportedSite)?;
        state.admission.acquire(key)?;
        Ok(Guard {
            service: self,
            key: key.clone(),
        })
    }
    // Serialize cookie-rotating operations for a site; a bounded queue absorbs AI fan-out
    // without lost cookie updates or returning busy for ordinary concurrent document reads.
    async fn read_operation(&self, key: &Pair) -> Result<Guard<'_>, Error> {
        match self.operation(key) {
            Ok(guard) => return Ok(guard),
            Err(Error::Busy) => {}
            Err(error) => return Err(error),
        }
        self.lock()?.admission.wait(&key.0)?;
        let _waiting = Waiting {
            service: self,
            subject: key.0.clone(),
        };
        tokio::time::timeout(READ_WAIT, async {
            loop {
                let notified = self.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                match self.operation(key) {
                    Ok(guard) => return Ok(guard),
                    Err(Error::Busy) => notified.await,
                    Err(error) => return Err(error),
                }
            }
        })
        .await
        .map_err(|_| Error::Busy)?
    }
    fn prune(state: &mut State, now: i64) {
        state.grants.retain(|_, g| g.expires > now);
        state.logins.retain(|_, l| l.expires > now);
    }
    /// Issue an expiring one-use link for a human-selected HTTPS website or protected URL.
    pub fn authenticate(&self, subject: &str, website: &str) -> Result<Value, Error> {
        let (origin, requested_url) = Site::website(website).map_err(|_| Error::UnsupportedSite)?;
        let mut state = self.lock()?;
        self.live(subject)?;
        Self::prune(&mut state, self.clock.now());
        let pair = (subject.to_owned(), origin.to_owned());
        if state.admission.active.contains(&pair) || state.logins.values().any(|l| l.pair == pair) {
            return Err(Error::Busy);
        }
        state.grants.retain(|_, g| g.pair != pair);
        if state.grants.len() >= MAX_GRANTS {
            return Err(Error::Busy);
        }
        let grant = random()?;
        state.grants.insert(
            digest(&grant),
            Grant {
                pair,
                requested_url,
                expires: self.clock.now() + GRANT_TTL,
            },
        );
        Ok(
            json!({"status":"login_required","website":origin,"login_url":format!("{}/login#{}",self.base,grant),"expires_in":GRANT_TTL}),
        )
    }
    /// Redeem a link in the human's browser. Reopening is permitted only with its original live cookie.
    /// The returned secret is for an HttpOnly cookie, never for an MCP tool response.
    pub async fn redeem(
        &self,
        grant: &str,
        cookie: Option<&str>,
    ) -> Result<(String, LoginView), Error> {
        if !token(grant) {
            return Err(Error::InvalidHandoff);
        }
        let hash = digest(grant);
        let pair = {
            let mut state = self.lock()?;
            Self::prune(&mut state, self.clock.now());
            if let Some(c) = cookie.filter(|c| token(c))
                && let Some(login) = state.logins.get(&digest(c))
                && login.grant_digest == hash
            {
                self.live(&login.pair.0)?;
                return Ok((c.to_owned(), view(login)));
            }
            state
                .grants
                .get(&hash)
                .ok_or(Error::InvalidHandoff)?
                .pair
                .clone()
        };
        let _guard = self.operation(&pair)?;
        let requested_url = {
            let mut state = self.lock()?;
            if state.logins.len() >= MAX_LOGINS {
                return Err(Error::Busy);
            }
            let g = state.grants.remove(&hash).ok_or(Error::InvalidHandoff)?;
            if g.expires <= self.clock.now() || g.pair != pair {
                return Err(Error::InvalidHandoff);
            }
            g.requested_url
        };
        let site = if requested_url == format!("{}/", pair.1) {
            match self.load_site(&pair.0, &pair.1)? {
                Some(site) if !site.is_discovered() => site,
                Some(site) => Site::discovery(&format!("{}{}", site.origin, site.probe_path))?,
                None => Site::discovery(&requested_url)?,
            }
        } else {
            Site::discovery(&requested_url)?
        };
        let mut session = self.session(site, None)?;
        let form = if session.site().is_discovered() {
            session.begin_discovery().await?
        } else {
            session.begin().await?
        };
        let mut state = self.lock()?;
        self.live(&pair.0)?;
        if state.logins.len() >= MAX_LOGINS {
            return Err(Error::Busy);
        }
        let access = random()?;
        let login = Login {
            pair,
            expires: self.clock.now() + LOGIN_TTL,
            grant_digest: hash,
            session,
            form,
        };
        let result = view(&login);
        state.logins.insert(digest(&access), login);
        Ok((access, result))
    }
    fn login_pair(&self, access: &str) -> Result<Pair, Error> {
        if !token(access) {
            return Err(Error::InvalidHandoff);
        }
        let mut state = self.lock()?;
        Self::prune(&mut state, self.clock.now());
        let l = state
            .logins
            .get(&digest(access))
            .ok_or(Error::InvalidHandoff)?;
        self.live(&l.pair.0)?;
        Ok(l.pair.clone())
    }
    /// Restore the current form after page reload.
    pub fn view(&self, access: &str) -> Result<LoginView, Error> {
        let _ = self.login_pair(access)?;
        let state = self.lock()?;
        let login = state
            .logins
            .get(&digest(access))
            .ok_or(Error::InvalidHandoff)?;
        self.live(&login.pair.0)?;
        Ok(view(login))
    }
    /// Cancel a pending human sign-in.
    pub fn cancel(&self, access: &str) -> Result<LoginView, Error> {
        let pair = self.login_pair(access)?;
        let _guard = self.operation(&pair)?;
        self.lock()?
            .logins
            .remove(&digest(access))
            .ok_or(Error::InvalidHandoff)?;
        Ok(LoginView {
            status: "cancelled",
            website: pair.1,
            fields: Vec::new(),
        })
    }
    /// Submit one form; a failed or interrupted request is not automatically retried.
    pub async fn submit(
        &self,
        access: &str,
        values: BTreeMap<String, String>,
    ) -> Result<LoginView, Error> {
        let pair = self.login_pair(access)?;
        let _guard = self.operation(&pair)?;
        let hash = digest(access);
        let login = self
            .lock()?
            .logins
            .remove(&hash)
            .ok_or(Error::InvalidHandoff)?;
        let Login {
            pair,
            expires,
            grant_digest,
            mut session,
            form,
        } = login;
        let next = session.submit_human(form, values).await?;
        let mut state = self.lock()?;
        self.live(&pair.0)?;
        if expires <= self.clock.now() {
            return Err(Error::InvalidHandoff);
        }
        if let Some(form) = next {
            let login = Login {
                pair,
                expires,
                grant_digest,
                session,
                form,
            };
            let result = view(&login);
            state.logins.insert(hash, login);
            Ok(result)
        } else {
            self.save_session(&pair, &session)?;
            Ok(LoginView {
                status: "authenticated",
                website: pair.1,
                fields: Vec::new(),
            })
        }
    }
    async fn query(
        &self,
        subject: &str,
        origin: &str,
        mode: Query<'_>,
    ) -> Result<Retrieved, Error> {
        let pair = (subject.to_owned(), origin.to_owned());
        let _guard = self.read_operation(&pair).await?;
        let Some(profile) = self
            .profiles
            .load(subject, origin)
            .map_err(|_| Error::Internal)?
        else {
            return Ok(Retrieved::Json(login_required()));
        };
        let Some(site) = self.load_site(subject, origin)? else {
            return Ok(Retrieved::Json(login_required()));
        };
        let session = self.session(site, Some(&profile))?;
        let is_status = matches!(&mode, Query::Status);
        let result = match mode {
            Query::Status => session.probe().await.map(|ok| Retrieved::Json(json!({"status":if ok{"authenticated"}else{"login_required"},"engine":"http","implementation":"rust"}))),
            Query::Search(q, context) => session.search_context(q, context).await.and_then(|r| serde_json::to_value(r).map(Retrieved::Json).map_err(|_| SiteError::Content)),
            Query::Fetch(u,o,r) => session.fetch_content(u,o,r).await.and_then(|result| match result {
                isoc_site::Fetched::Document(d) => serde_json::to_value(d).map(Retrieved::Json).map_err(|_| SiteError::Content),
                isoc_site::Fetched::File(f) => Ok(Retrieved::File(Box::new(f))),
            }),
        };
        // A different document tree may require its own source permission. Keep
        // the current origin session if its protected probe remains authenticated.
        let keep_session = !is_status
            && matches!(&result, Err(SiteError::LoginRequired))
            && session.probe().await.unwrap_or(false);
        let _state = self.lock()?;
        self.live(subject)?;
        match result {
            Ok(Retrieved::Json(v))
                if v.get("status").and_then(Value::as_str) == Some("login_required") =>
            {
                self.profiles
                    .delete(subject, origin)
                    .map_err(|_| Error::Internal)?;
                Ok(Retrieved::Json(v))
            }
            Err(SiteError::LoginRequired) if keep_session => {
                self.save_session(&pair, &session)?;
                Ok(Retrieved::Json(login_required()))
            }
            Err(SiteError::LoginRequired) => {
                self.profiles
                    .delete(subject, origin)
                    .map_err(|_| Error::Internal)?;
                Ok(Retrieved::Json(login_required()))
            }
            Ok(v) => {
                self.save_session(&pair, &session)?;
                Ok(v)
            }
            Err(SiteError::AccessDenied) => {
                self.save_session(&pair, &session)?;
                Err(SiteError::AccessDenied.into())
            }
            Err(e) => Err(e.into()),
        }
    }
    /// Check the current site authentication.
    pub async fn auth_status(&self, subject: &str, website: &str) -> Result<Value, Error> {
        let origin = self.origin_for_url(website)?;
        self.query(subject, &origin, Query::Status)
            .await?
            .into_json()
    }
    /// Search authorized source documents.
    pub async fn search(&self, subject: &str, website: &str, q: &str) -> Result<Value, Error> {
        let (origin, url) = Site::website(website).map_err(|_| Error::UnsupportedSite)?;
        let context = (url != format!("{origin}/")).then_some(url.as_str());
        self.query(subject, &origin, Query::Search(q, context))
            .await?
            .into_json()
    }
    /// Retrieve an authorized HTML document or original file.
    pub async fn fetch(
        &self,
        subject: &str,
        url: &str,
        offset: usize,
        revision: Option<&str>,
    ) -> Result<Retrieved, Error> {
        let (origin, url) = Site::website(url).map_err(|_| Error::UnsupportedSite)?;
        self.query(subject, &origin, Query::Fetch(&url, offset, revision))
            .await
    }
    /// Delete site-specific grants, login and stored cookies.
    pub fn logout(&self, subject: &str, website: &str) -> Result<Value, Error> {
        let origin = self.origin_for_url(website)?;
        let pair = (subject.to_owned(), origin.clone());
        let _guard = self.operation(&pair)?;
        let mut state = self.lock()?;
        state.grants.retain(|_, g| g.pair != pair);
        state.logins.retain(|_, l| l.pair != pair);
        self.profiles
            .delete(subject, &origin)
            .map_err(|_| Error::Internal)?;
        self.profiles
            .delete(subject, &Self::metadata_key(&origin))
            .map_err(|_| Error::Internal)?;
        Ok(json!({"status":"logged_out"}))
    }
    /// Revocation hook; in-flight operations recheck live connection before publishing/saving.
    pub fn ended(&self, subject: &str) -> Result<(), Error> {
        self.changed.notify_waiters();
        let mut state = self.lock()?;
        state.grants.retain(|_, g| g.pair.0 != subject);
        state.logins.retain(|_, l| l.pair.0 != subject);
        self.profiles
            .delete_subject(subject)
            .map_err(|_| Error::Internal)?;
        Ok(())
    }
    /// Reap expired grants and connections; reconcile encrypted profiles after restarts or cleanup failures.
    pub fn reap(&self) -> Result<(), Error> {
        let mut state = self.lock()?;
        self.provider.reap().map_err(|_| Error::Internal)?;
        let live = self.provider.live_subjects().map_err(|_| Error::Internal)?;
        Self::prune(&mut state, self.clock.now());
        state.grants.retain(|_, g| live.contains(&g.pair.0));
        state.logins.retain(|_, l| live.contains(&l.pair.0));
        self.profiles
            .prune_except(&live)
            .map_err(|_| Error::Internal)?;
        Ok(())
    }
}
/// Typed authorized retrieval; binary data never passes through JSON text.
pub enum Retrieved {
    /// Existing structured HTML or status response.
    Json(Value),
    /// Original verified file bytes.
    File(Box<isoc_site::FileData>),
}
impl Retrieved {
    fn into_json(self) -> Result<Value, Error> {
        match self {
            Self::Json(v) => Ok(v),
            Self::File(_) => Err(Error::Internal),
        }
    }
}
fn login_required() -> Value {
    json!({"status":"login_required","engine":"http","implementation":"rust"})
}
enum Query<'a> {
    Status,
    Search(&'a str, Option<&'a str>),
    Fetch(&'a str, usize, Option<&'a str>),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    #[test]
    fn admission_twenty_distinct_and_bounded_parallel() {
        let mut a = Admission::default();
        for n in 0..20 {
            a.acquire(&(n.to_string(), "site-a".to_owned())).unwrap();
        }
        assert!(matches!(
            a.acquire(&("20".to_owned(), "site-a".to_owned())),
            Err(Error::Busy)
        ));
        assert!(matches!(
            a.acquire(&("0".to_owned(), "site-a".to_owned())),
            Err(Error::Busy)
        ));
        for s in ["b", "c", "d"] {
            a.acquire(&("0".to_owned(), s.to_owned())).unwrap();
        }
        assert!(matches!(
            a.acquire(&("0".to_owned(), "e".to_owned())),
            Err(Error::Busy)
        ));
        a.active.remove(&("1".to_owned(), "site-a".to_owned()));
        a.acquire(&("20".to_owned(), "site-a".to_owned())).unwrap();
    }
    #[test]
    fn waiting_capacity_and_release() {
        let mut a = Admission::default();
        for _ in 0..MAX_WAITING_PER_SUBJECT {
            a.wait("a").unwrap();
        }
        assert!(matches!(a.wait("a"), Err(Error::Busy)));
        for _ in 0..MAX_WAITING_PER_SUBJECT {
            a.un_wait("a");
        }
        assert!(a.waiting.is_empty());
        for n in 0..20 {
            for _ in 0..4 {
                a.wait(&n.to_string()).unwrap();
            }
        }
        assert!(matches!(a.wait("overflow"), Err(Error::Busy)));
    }
    #[tokio::test]
    async fn isolated_grants_and_cleanup_after_revocation() {
        use isoc_oauth::{AuthorizeRequest, CodeExchange, Config, SystemClock};
        use isoc_store::StoreKey;
        let clock = Arc::new(SystemClock);
        let base = "https://browser.example.com";
        let res = format!("{base}/mcp");
        let provider =
            Arc::new(Provider::open(None, Config::new(base, &res), clock.clone()).unwrap());
        let cb = "https://chatgpt.com/connector/oauth/test";
        let client = provider.register_client(&[cb.to_owned()]).unwrap();
        let connect = || {
            let verifier = "a".repeat(64);
            let id = provider
                .begin_authorize(&AuthorizeRequest {
                    client_id: client.client_id.clone(),
                    redirect_uri: cb.to_owned(),
                    response_type: "code".into(),
                    code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
                    code_challenge_method: "S256".into(),
                    scope: Some("web:read".into()),
                    state: None,
                    resource: Some(res.clone()),
                })
                .unwrap();
            let browser = provider
                .consent(&id, None)
                .unwrap()
                .new_browser_secret
                .unwrap();
            let redirect = provider.decide(&id, &browser, true).unwrap();
            let code = redirect
                .url
                .split_once('?')
                .unwrap()
                .1
                .split('&')
                .find_map(|p| p.strip_prefix("code="))
                .unwrap();
            let pair = provider
                .exchange_code(&CodeExchange {
                    client_id: client.client_id.clone(),
                    code: code.to_owned(),
                    redirect_uri: cb.to_owned(),
                    code_verifier: verifier,
                    resource: Some(res.clone()),
                })
                .unwrap();
            let subject = provider.verify(&pair.access_token).unwrap();
            (subject, pair)
        };
        let (a, ta) = connect();
        let (b, _tb) = connect();
        assert_ne!(a, b);
        let temp = tempfile::tempdir().unwrap();
        let profiles =
            Arc::new(ProfileStore::open(temp.path(), StoreKey::from_bytes([3; 32])).unwrap());
        let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","content_marker":"Private docs"}"#).unwrap();
        let origin = site.origin.clone();
        let mut other = site.clone();
        other.origin = "https://kb.example.com".to_owned();
        let other_origin = other.origin.clone();
        let svc = Service::new(
            provider.clone(),
            profiles.clone(),
            clock,
            base.to_owned(),
            vec![site, other],
        )
        .unwrap();
        profiles.save(&a, &origin, b"fixture a").unwrap();
        profiles.save(&b, &origin, b"fixture b").unwrap();
        profiles
            .save(&b, &other_origin, b"fixture b, second site")
            .unwrap();
        assert!(profiles.load(&a, &other_origin).unwrap().is_none());
        assert_eq!(
            svc.origin_for_url("https://kb.example.com/docs/topic.htm")
                .unwrap(),
            other_origin
        );
        assert_eq!(
            svc.origin_for_url("https://outside.example.com/docs/topic.htm")
                .unwrap(),
            "https://outside.example.com"
        );
        assert_eq!(
            svc.auth_status(&a, "https://outside.example.com")
                .await
                .unwrap()
                .get("status"),
            Some(&json!("login_required"))
        );
        assert!(svc.origin_for_url("https://127.0.0.1/").is_err());
        assert!(
            svc.authenticate(&a, &origin)
                .unwrap()
                .get("login_url")
                .is_some()
        );
        assert!(
            svc.authenticate(&b, &origin)
                .unwrap()
                .get("login_url")
                .is_some()
        );
        assert_eq!(svc.lock().unwrap().grants.len(), 2);
        let key = (a.clone(), origin.clone());
        let held = svc.operation(&key).unwrap();
        let request = svc.read_operation(&key);
        tokio::pin!(request);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), request.as_mut())
                .await
                .is_err()
        );
        assert_eq!(svc.lock().unwrap().admission.waiting.get(&a), Some(&1));
        drop(held);
        let resumed = tokio::time::timeout(std::time::Duration::from_secs(1), request.as_mut())
            .await
            .unwrap()
            .unwrap();
        drop(resumed);
        assert!(svc.lock().unwrap().admission.waiting.is_empty());
        provider
            .revoke(&client.client_id, &ta.refresh_token)
            .unwrap();
        assert!(matches!(
            svc.authenticate(&a, &origin),
            Err(Error::Unauthorized)
        ));
        svc.reap().unwrap();
        assert!(profiles.load(&a, &origin).unwrap().is_none());
        assert_eq!(
            profiles.load(&b, &origin).unwrap(),
            Some(b"fixture b".to_vec())
        );
        assert_eq!(svc.lock().unwrap().grants.len(), 1);
        svc.logout(&b, &origin).unwrap();
        assert!(profiles.load(&b, &origin).unwrap().is_none());
        assert!(svc.lock().unwrap().grants.is_empty());
        assert_eq!(
            profiles.load(&b, &other_origin).unwrap(),
            Some(b"fixture b, second site".to_vec())
        );
        assert!(
            svc.authenticate(&b, &other_origin)
                .unwrap()
                .get("login_url")
                .is_some()
        );
        let old = svc.lock().unwrap().grants.keys().next().unwrap().clone();
        assert!(
            svc.authenticate(&b, &other_origin)
                .unwrap()
                .get("login_url")
                .is_some()
        );
        assert!(!svc.lock().unwrap().grants.contains_key(&old));
        Service::prune(&mut svc.lock().unwrap(), svc.clock.now() + GRANT_TTL + 1);
        assert!(svc.lock().unwrap().grants.is_empty());
        svc.logout(&b, &other_origin).unwrap();
        assert!(profiles.load(&b, &other_origin).unwrap().is_none());

        // A reused refresh invalidates exactly its connection and the reaper removes
        // encrypted profiles and outstanding grants; another connection is preserved.
        let (c, tc) = connect();
        profiles.save(&c, &origin, b"replay fixture").unwrap();
        profiles.save(&b, &origin, b"independent fixture").unwrap();
        svc.authenticate(&c, &origin).unwrap();
        let refresh = isoc_oauth::RefreshExchange {
            client_id: client.client_id.clone(),
            refresh_token: tc.refresh_token,
            resource: Some(res.clone()),
        };
        let rotated = provider.exchange_refresh(&refresh).unwrap();
        assert_eq!(provider.verify(&rotated.access_token).unwrap(), c);
        assert!(provider.exchange_refresh(&refresh).is_err());
        assert!(provider.verify(&rotated.access_token).is_err());
        assert!(matches!(
            svc.authenticate(&c, &origin),
            Err(Error::Unauthorized)
        ));
        svc.reap().unwrap();
        assert!(profiles.load(&c, &origin).unwrap().is_none());
        assert_eq!(
            profiles.load(&b, &origin).unwrap(),
            Some(b"independent fixture".to_vec())
        );
        assert!(
            !svc.lock()
                .unwrap()
                .grants
                .values()
                .any(|grant| grant.pair.0 == c)
        );
    }
}
