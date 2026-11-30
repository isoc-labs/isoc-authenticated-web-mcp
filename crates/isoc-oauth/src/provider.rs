//! SQLite-backed provider. All operations hold one lock, so each is atomic.

use crate::cimd::CimdClient;
use crate::registry::{matches_redirect, validate_config};
use crate::util::{
    callback_host, callback_origin, ct_eq, digest, pkce_matches, random_id, random_token,
    redirect_url, valid_challenge,
};
use crate::{
    AuthorizeRequest, Client, Clock, CodeExchange, Config, ConsentView, OAuthError, Redirect,
    RefreshExchange, TokenPair,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::HashMap;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

pub(crate) const SCOPE: &str = "web:read";
const MAX_REFRESH_ROTATIONS: i64 = 4096;
const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS clients(client_id TEXT PRIMARY KEY, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL, connected_at INTEGER);
CREATE TABLE IF NOT EXISTS codes(digest TEXT PRIMARY KEY, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL, subject TEXT NOT NULL, scope TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS connections(subject TEXT PRIMARY KEY, client_id TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, scope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(digest TEXT PRIMARY KEY, kind TEXT NOT NULL, subject TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS tokens_subject ON tokens(subject);
CREATE TABLE IF NOT EXISTS spent_refresh(digest TEXT PRIMARY KEY, subject TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS spent_refresh_subject ON spent_refresh(subject);
CREATE INDEX IF NOT EXISTS spent_refresh_expires ON spent_refresh(expires);
CREATE TABLE IF NOT EXISTS provider_identity(singleton INTEGER PRIMARY KEY CHECK(singleton = 1), issuer TEXT NOT NULL, resource TEXT NOT NULL);
";

struct Pending {
    client_id: String,
    metadata_host: Option<String>,
    redirect_uri: String,
    challenge: String,
    scope: String,
    state: Option<String>,
    expires: i64,
    binding: Option<String>,
}

struct Inner {
    db: Connection,
    pending: HashMap<String, Pending>,
}

/// The authorization server state machine.
pub struct Provider {
    inner: Mutex<Inner>,
    cfg: Config,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Provider(..)")
    }
}

fn db<E: std::fmt::Display>(e: E) -> OAuthError {
    tracing::error!(error = %e, "oauth store failure");
    OAuthError::Internal
}

/// A connection is live while unexpired and, if it never made an authenticated call, younger than
/// the unused-connection lifetime. Rows that are no longer live stay until `reap` reports them.
const LIVE: &str = "expires > ?1 AND (used = 1 OR created + ?2 > ?1)";

fn live_count(conn: &Connection, now: i64, unused_ttl: i64) -> Result<usize, OAuthError> {
    let n: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM connections WHERE {LIVE}"),
            params![now, unused_ttl],
            |r| r.get(0),
        )
        .map_err(db)?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

fn count(conn: &Connection, sql: &str) -> Result<usize, OAuthError> {
    let n: i64 = conn.query_row(sql, [], |r| r.get(0)).map_err(db)?;
    Ok(usize::try_from(n).unwrap_or(usize::MAX))
}

impl Provider {
    /// Open a provider; `None` keeps state in memory.
    pub fn open(
        path: Option<&Path>,
        config: Config,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, OAuthError> {
        validate_config(&config)?;
        let mut conn = match path {
            Some(p) => {
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(p)
                    .map_err(db)?;
                let c = Connection::open(p).map_err(db)?;
                c.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))
                    .map_err(db)?;
                c
            }
            None => Connection::open_in_memory().map_err(db)?,
        };
        conn.execute_batch("PRAGMA secure_delete=ON; PRAGMA synchronous=FULL;")
            .map_err(db)?;
        conn.execute_batch(SCHEMA).map_err(db)?;
        {
            // An existing DB is adopted into its configured singleton resource once.
            // Refuse reopening the same token store under a different issuer/audience.
            let tx = conn.transaction().map_err(db)?;
            tx.execute(
                "INSERT OR IGNORE INTO provider_identity(singleton, issuer, resource) VALUES (1, ?1, ?2)",
                params![config.issuer, config.resource],
            ).map_err(db)?;
            let bound: (String, String) = tx
                .query_row(
                    "SELECT issuer, resource FROM provider_identity WHERE singleton=1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(db)?;
            if bound != (config.issuer.clone(), config.resource.clone()) {
                return Err(OAuthError::InvalidTarget);
            }
            tx.commit().map_err(db)?;
        }
        Ok(Self {
            inner: Mutex::new(Inner {
                db: conn,
                pending: HashMap::new(),
            }),
            cfg: config,
            clock,
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Inner>, OAuthError> {
        self.inner.lock().map_err(|_| OAuthError::Internal)
    }

    /// The configuration this provider was opened with.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    fn callback_allowed(&self, uri: &str) -> bool {
        self.cfg.callback_policy.allows(uri) || self.cfg.extra_callbacks.iter().any(|e| e == uri)
    }

    /// A single registry lookup shared by authorization and safe error redirection.
    fn client_redirect_matches(
        &self,
        conn: &Connection,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<Option<bool>, OAuthError> {
        if let Some(client) = self
            .cfg
            .static_clients
            .iter()
            .find(|c| c.client_id == client_id)
        {
            return Ok(Some(matches_redirect(
                client.redirect_uris.iter(),
                redirect_uri,
            )));
        }
        let uris: Option<String> = conn
            .query_row(
                "SELECT redirect_uris FROM clients WHERE client_id = ?1",
                params![client_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        Ok(uris.map(|u| matches_redirect(u.split('\n'), redirect_uri)))
    }

    /// Whether `redirect_uri` is registered for the client. Errors may only be redirected there if so.
    pub fn redirect_registered(
        &self,
        client_id: &str,
        redirect_uri: &str,
    ) -> Result<bool, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        Ok(self
            .client_redirect_matches(&g.db, client_id, redirect_uri)?
            .unwrap_or(false))
    }

    /// Dynamic client registration.
    pub fn register_client(&self, redirect_uris: &[String]) -> Result<Client, OAuthError> {
        if redirect_uris.is_empty() || redirect_uris.len() > 4 {
            return Err(OAuthError::InvalidRequest("1 to 4 redirect_uris required"));
        }
        if !redirect_uris.iter().all(|u| self.callback_allowed(u)) {
            return Err(OAuthError::InvalidRequest(
                "redirect_uri is not an allowed callback",
            ));
        }
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        if count(
            &g.db,
            "SELECT COUNT(*) FROM clients WHERE connected_at IS NULL",
        )? >= self.cfg.limits.max_unconnected_clients
        {
            return Err(OAuthError::Busy("too many pending registrations"));
        }
        let client_id = format!("c_{}", random_id()?);
        g.db.execute(
            "INSERT INTO clients(client_id, redirect_uris, created) VALUES (?1, ?2, ?3)",
            params![client_id, redirect_uris.join("\n"), now],
        )
        .map_err(db)?;
        Ok(Client {
            client_id,
            redirect_uris: redirect_uris.to_vec(),
        })
    }

    /// Validate an authorization request and open a consent request; returns its opaque id.
    pub fn begin_authorize(&self, req: &AuthorizeRequest) -> Result<String, OAuthError> {
        self.begin_authorize_resolved(req, None)
    }

    pub(crate) fn begin_authorize_resolved(
        &self,
        req: &AuthorizeRequest,
        metadata: Option<&CimdClient>,
    ) -> Result<String, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        let matched = if let Some(client) = metadata {
            client.matches(&req.client_id, &req.redirect_uri)
        } else {
            self.client_redirect_matches(&g.db, &req.client_id, &req.redirect_uri)?
                .ok_or(OAuthError::InvalidClient)?
        };
        if !matched {
            return Err(OAuthError::InvalidRequest(
                "redirect_uri does not match registration",
            ));
        }
        if req.response_type != "code" {
            return Err(OAuthError::UnsupportedResponseType);
        }
        if req.code_challenge_method != "S256" || !valid_challenge(&req.code_challenge) {
            return Err(OAuthError::InvalidRequest(
                "PKCE S256 code_challenge required",
            ));
        }
        if req
            .resource
            .as_deref()
            .is_some_and(|r| r != self.cfg.resource)
        {
            return Err(OAuthError::InvalidTarget);
        }
        if req
            .scope
            .as_deref()
            .is_some_and(|s| s.split_whitespace().any(|x| x != SCOPE))
        {
            return Err(OAuthError::InvalidScope);
        }
        if req
            .state
            .as_deref()
            .is_some_and(|s| s.len() > 512 || s.chars().any(char::is_control))
        {
            return Err(OAuthError::InvalidRequest("state too long or malformed"));
        }
        if live_count(&g.db, now, self.cfg.limits.unused_connection_ttl)?
            >= self.cfg.limits.max_connections
        {
            return Err(OAuthError::Busy("connection capacity reached"));
        }
        if g.pending.len() >= self.cfg.limits.max_pending {
            return Err(OAuthError::Busy("too many pending approvals"));
        }
        let id = random_token()?;
        g.pending.insert(
            id.clone(),
            Pending {
                client_id: req.client_id.clone(),
                metadata_host: metadata.map(|m| m.host().to_owned()),
                redirect_uri: req.redirect_uri.clone(),
                challenge: req.code_challenge.clone(),
                scope: SCOPE.to_owned(),
                state: req.state.clone(),
                expires: now + self.cfg.limits.pending_ttl,
                binding: None,
            },
        );
        Ok(id)
    }

    /// Show the consent request; binds it to the first browser that views it.
    pub fn consent(&self, request: &str, browser: Option<&str>) -> Result<ConsentView, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        let p = g.pending.get_mut(request).ok_or(OAuthError::AccessDenied(
            "approval request not found or expired",
        ))?;
        let callback_host = callback_host(&p.redirect_uri);
        let callback_origin = callback_origin(&p.redirect_uri);
        match (&p.binding, browser) {
            (None, None) => {
                let secret = random_token()?;
                p.binding = Some(digest(&secret));
                Ok(ConsentView {
                    callback_host,
                    callback_origin,
                    metadata_host: p.metadata_host.clone(),
                    new_browser_secret: Some(secret),
                })
            }
            (Some(bound), Some(secret)) if ct_eq(bound, &digest(secret)) => Ok(ConsentView {
                callback_host,
                callback_origin,
                metadata_host: p.metadata_host.clone(),
                new_browser_secret: None,
            }),
            _ => Err(OAuthError::AccessDenied(
                "approval request belongs to another browser",
            )),
        }
    }

    /// Approve or deny; single use, only from the bound browser.
    pub fn decide(
        &self,
        request: &str,
        browser: &str,
        approve: bool,
    ) -> Result<Redirect, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        let bound = g.pending.get(request).and_then(|p| p.binding.clone());
        if !bound.is_some_and(|b| ct_eq(&b, &digest(browser))) {
            return Err(OAuthError::AccessDenied(
                "approval request not found, expired or from another browser",
            ));
        }
        let p = g.pending.remove(request).ok_or(OAuthError::Internal)?;
        let iss = self.cfg.issuer.as_str();
        let state = p.state.as_deref();
        if !approve {
            let mut pairs = vec![("error", "access_denied")];
            if let Some(s) = state {
                pairs.push(("state", s));
            }
            pairs.push(("iss", iss));
            return Ok(Redirect {
                url: redirect_url(&p.redirect_uri, &pairs),
            });
        }
        let code = random_token()?;
        g.db
            .execute(
                "INSERT INTO codes(digest, client_id, redirect_uri, challenge, subject, scope, expires) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![digest(&code), p.client_id, p.redirect_uri, p.challenge, random_id()?, p.scope, now + self.cfg.limits.code_ttl],
            )
            .map_err(db)?;
        let mut pairs = vec![("code", code.as_str())];
        if let Some(s) = state {
            pairs.push(("state", s));
        }
        pairs.push(("iss", iss));
        Ok(Redirect {
            url: redirect_url(&p.redirect_uri, &pairs),
        })
    }

    /// Exchange an authorization code. The code is consumed by any attempt.
    pub fn exchange_code(&self, req: &CodeExchange) -> Result<TokenPair, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        let tx = g.db.transaction().map_err(db)?;
        let row = tx
            .query_row(
                "DELETE FROM codes WHERE digest = ?1 AND expires > ?2 RETURNING client_id, redirect_uri, challenge, subject, scope",
                params![digest(&req.code), now],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?)),
            )
            .optional()
            .map_err(db)?;
        let Some((client_id, redirect_uri, challenge, subject, scope)) = row else {
            tx.commit().map_err(db)?;
            return Err(OAuthError::InvalidGrant("code invalid or expired"));
        };
        let valid = client_id == req.client_id
            && redirect_uri == req.redirect_uri
            && pkce_matches(&req.code_verifier, &challenge)
            && req
                .resource
                .as_deref()
                .is_none_or(|r| r == self.cfg.resource);
        if !valid {
            tx.commit().map_err(db)?;
            return Err(OAuthError::InvalidGrant("code does not match this request"));
        }
        if live_count(&tx, now, self.cfg.limits.unused_connection_ttl)?
            >= self.cfg.limits.max_connections
        {
            tx.commit().map_err(db)?;
            return Err(OAuthError::Busy("connection capacity reached"));
        }
        let expires = now + self.cfg.limits.connection_ttl;
        tx.execute(
            "INSERT INTO connections(subject, client_id, created, expires, scope) VALUES (?1,?2,?3,?4,?5)",
            params![subject, client_id, now, expires, scope],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE clients SET connected_at = ?2 WHERE client_id = ?1",
            params![client_id, now],
        )
        .map_err(db)?;
        let pair = issue_tokens(
            &tx,
            &subject,
            &scope,
            now,
            expires,
            self.cfg.limits.access_ttl,
        )?;
        tx.commit().map_err(db)?;
        Ok(pair)
    }

    /// Exchange a refresh token (rotating; the connection lifetime is not extended).
    pub fn exchange_refresh(&self, req: &RefreshExchange) -> Result<TokenPair, OAuthError> {
        if req
            .resource
            .as_deref()
            .is_some_and(|r| r != self.cfg.resource)
        {
            return Err(OAuthError::InvalidTarget);
        }
        let now = self.clock.now();
        let mut g = self.lock()?;
        purge(&mut g, &self.cfg, now)?;
        let tx = g.db.transaction().map_err(db)?;
        let row = tx
            .query_row(
                "SELECT c.subject, c.scope, c.expires FROM tokens t JOIN connections c ON c.subject = t.subject \
                 WHERE t.digest = ?1 AND t.kind = 'r' AND t.expires > ?2 AND c.expires > ?2 \
                 AND (c.used = 1 OR c.created + ?4 > ?2) AND c.client_id = ?3",
                params![digest(&req.refresh_token), now, req.client_id, self.cfg.limits.unused_connection_ttl],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)),
            )
            .optional()
            .map_err(db)?;
        let Some((subject, scope, expires)) = row else {
            let replayed: Option<String> = tx.query_row(
                "SELECT c.subject FROM spent_refresh s JOIN connections c ON c.subject=s.subject WHERE s.digest=?1 AND c.client_id=?2 AND c.expires>?3",
                params![digest(&req.refresh_token), req.client_id, now],
                |r| r.get(0),
            ).optional().map_err(db)?;
            if let Some(subject) = replayed {
                // RFC 9700: reuse of a spent refresh invalidates this connection's token
                // family, not other connections belonging to the same public client.
                // Leave the expired connection row for normal encrypted-profile reaping.
                tx.execute(
                    "UPDATE connections SET expires=?2 WHERE subject=?1",
                    params![subject, now],
                )
                .map_err(db)?;
                tx.execute("DELETE FROM tokens WHERE subject=?1", params![subject])
                    .map_err(db)?;
                tracing::warn!("refresh token replay detected; connection invalidated");
            }
            tx.commit().map_err(db)?;
            return Err(OAuthError::InvalidGrant("refresh token invalid or expired"));
        };
        let rotations: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM spent_refresh WHERE subject=?1",
                params![subject],
                |r| r.get(0),
            )
            .map_err(db)?;
        if rotations >= MAX_REFRESH_ROTATIONS {
            return Err(OAuthError::InvalidGrant(
                "refresh rotation limit reached; reconnect",
            ));
        }
        tx.execute(
            "INSERT INTO spent_refresh(digest,subject,expires) VALUES (?1,?2,?3)",
            params![digest(&req.refresh_token), subject, expires],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE connections SET used = 1 WHERE subject = ?1",
            params![subject],
        )
        .map_err(db)?;
        let pair = issue_tokens(
            &tx,
            &subject,
            &scope,
            now,
            expires,
            self.cfg.limits.access_ttl,
        )?;
        tx.commit().map_err(db)?;
        Ok(pair)
    }

    /// Revoke the connection a token belongs to; returns its subject if one was revoked.
    pub fn revoke(&self, client_id: &str, token: &str) -> Result<Option<String>, OAuthError> {
        let mut g = self.lock()?;
        let tx = g.db.transaction().map_err(db)?;
        let subject: Option<String> = tx
            .query_row(
                "SELECT c.subject FROM tokens t JOIN connections c ON c.subject = t.subject WHERE t.digest = ?1 AND c.client_id = ?2",
                params![digest(token), client_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        if let Some(s) = &subject {
            tx.execute("DELETE FROM tokens WHERE subject = ?1", params![s])
                .map_err(db)?;
            tx.execute("DELETE FROM spent_refresh WHERE subject = ?1", params![s])
                .map_err(db)?;
            tx.execute("DELETE FROM connections WHERE subject = ?1", params![s])
                .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        Ok(subject)
    }

    /// Validate an access token; returns the connection subject and marks the connection used.
    pub fn verify(&self, access_token: &str) -> Result<String, OAuthError> {
        let now = self.clock.now();
        let g = self.lock()?;
        let subject: Option<String> =
            g.db.query_row(
                "SELECT c.subject FROM tokens t JOIN connections c ON c.subject = t.subject \
                 WHERE t.digest = ?1 AND t.kind = 'a' AND t.expires > ?2 AND c.expires > ?2 \
                 AND (c.used = 1 OR c.created + ?3 > ?2)",
                params![
                    digest(access_token),
                    now,
                    self.cfg.limits.unused_connection_ttl
                ],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        let subject = subject.ok_or(OAuthError::InvalidGrant("access token invalid or expired"))?;
        g.db.execute(
            "UPDATE connections SET used = 1 WHERE subject = ?1",
            params![subject],
        )
        .map_err(db)?;
        Ok(subject)
    }

    /// Remove everything expired; returns subjects whose connection ended.
    pub fn reap(&self) -> Result<Vec<String>, OAuthError> {
        let now = self.clock.now();
        let mut g = self.lock()?;
        reap_inner(&mut g, &self.cfg, now)
    }

    /// Test a connection without consuming or extending a token.
    pub fn subject_active(&self, subject: &str) -> Result<bool, OAuthError> {
        let g = self.lock()?;
        let live: i64 =
            g.db.query_row(
                &format!("SELECT COUNT(*) FROM connections WHERE {LIVE} AND subject=?3"),
                params![
                    self.clock.now(),
                    self.cfg.limits.unused_connection_ttl,
                    subject
                ],
                |r| r.get(0),
            )
            .map_err(db)?;
        Ok(live == 1)
    }

    /// Live connection identifiers, for encrypted-profile cleanup.
    pub fn live_subjects(&self) -> Result<std::collections::BTreeSet<String>, OAuthError> {
        let g = self.lock()?;
        let mut stmt =
            g.db.prepare(&format!("SELECT subject FROM connections WHERE {LIVE}"))
                .map_err(db)?;
        stmt.query_map(
            params![self.clock.now(), self.cfg.limits.unused_connection_ttl],
            |r| r.get(0),
        )
        .map_err(db)?
        .collect::<Result<_, _>>()
        .map_err(db)
    }

    /// Number of live connections.
    pub fn live_connections(&self) -> Result<usize, OAuthError> {
        let now = self.clock.now();
        let g = self.lock()?;
        live_count(&g.db, now, self.cfg.limits.unused_connection_ttl)
    }
}

fn issue_tokens(
    tx: &Connection,
    subject: &str,
    scope: &str,
    now: i64,
    connection_expires: i64,
    access_ttl: i64,
) -> Result<TokenPair, OAuthError> {
    tx.execute("DELETE FROM tokens WHERE subject = ?1", params![subject])
        .map_err(db)?;
    let (access, refresh) = (random_token()?, random_token()?);
    let access_expires = (now + access_ttl).min(connection_expires);
    for (secret, kind, expires) in [
        (&access, "a", access_expires),
        (&refresh, "r", connection_expires),
    ] {
        tx.execute(
            "INSERT INTO tokens(digest, kind, subject, expires) VALUES (?1,?2,?3,?4)",
            params![digest(secret), kind, subject, expires],
        )
        .map_err(db)?;
    }
    Ok(TokenPair {
        access_token: access,
        refresh_token: refresh,
        expires_in: access_expires - now,
        scope: scope.to_owned(),
    })
}

/// Cheap housekeeping done by ordinary calls. It never removes connection rows: only [`Provider::reap`]
/// does, so the caller always learns which subjects ended and can delete their website sessions.
fn purge(g: &mut Inner, cfg: &Config, now: i64) -> Result<(), OAuthError> {
    g.pending.retain(|_, p| p.expires > now);
    let l = &cfg.limits;
    let tx = g.db.transaction().map_err(db)?;
    tx.execute("DELETE FROM codes WHERE expires <= ?1", params![now])
        .map_err(db)?;
    tx.execute("DELETE FROM tokens WHERE expires <= ?1", params![now])
        .map_err(db)?;
    tx.execute(
        "DELETE FROM spent_refresh WHERE expires <= ?1",
        params![now],
    )
    .map_err(db)?;
    tx.execute(
        "DELETE FROM clients WHERE connected_at IS NULL AND created + ?2 <= ?1",
        params![now, l.unconnected_client_ttl],
    )
    .map_err(db)?;
    tx.execute(
        "DELETE FROM clients WHERE connected_at IS NOT NULL AND connected_at + ?2 <= ?1 \
         AND NOT EXISTS (SELECT 1 FROM connections WHERE connections.client_id = clients.client_id)",
        params![now, l.connected_client_ttl],
    )
    .map_err(db)?;
    tx.commit().map_err(db)
}

fn reap_inner(g: &mut Inner, cfg: &Config, now: i64) -> Result<Vec<String>, OAuthError> {
    purge(g, cfg, now)?;
    let tx = g.db.transaction().map_err(db)?;
    let ended: Vec<String> = {
        let mut stmt = tx
            .prepare("SELECT subject FROM connections WHERE NOT (expires > ?1 AND (used = 1 OR created + ?2 > ?1))")
            .map_err(db)?;
        stmt.query_map(params![now, cfg.limits.unused_connection_ttl], |r| r.get(0))
            .map_err(db)?
            .collect::<Result<_, _>>()
            .map_err(db)?
    };
    for s in &ended {
        tx.execute("DELETE FROM tokens WHERE subject = ?1", params![s])
            .map_err(db)?;
        tx.execute("DELETE FROM spent_refresh WHERE subject = ?1", params![s])
            .map_err(db)?;
        tx.execute("DELETE FROM connections WHERE subject = ?1", params![s])
            .map_err(db)?;
    }
    tx.commit().map_err(db)?;
    Ok(ended)
}
