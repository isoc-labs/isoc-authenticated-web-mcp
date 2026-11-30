//! Provider behaviour. Requirements D1-D6 come from the defects found in the Python reference.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use isoc_oauth::*;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

const ISS: &str = "https://browser.example.com";
const RES: &str = "https://browser.example.com/mcp";
const CB: &str = "https://chatgpt.com/connector/oauth/AAAAbbbb-1_2";
const T0: i64 = 1_800_000_000;

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct H {
    p: Provider,
    clock: Arc<TestClock>,
    dir: tempfile::TempDir,
}

impl H {
    fn new() -> Self {
        Self::with(Config::new(ISS, RES))
    }
    fn with(cfg: Config) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicI64::new(T0)));
        let p = Provider::open(Some(&dir.path().join("oauth.sqlite")), cfg, clock.clone()).unwrap();
        Self { p, clock, dir }
    }
    fn reopen(&mut self, cfg: Config) {
        let p = Provider::open(
            Some(&self.dir.path().join("oauth.sqlite")),
            cfg,
            self.clock.clone(),
        )
        .unwrap();
        self.p = p;
    }
    fn advance(&self, secs: i64) {
        self.clock.0.fetch_add(secs, Ordering::SeqCst);
    }
    fn client(&self) -> Client {
        self.p.register_client(&[CB.to_owned()]).unwrap()
    }
}

const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP0123456789-._~";

fn challenge(v: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes()))
}

fn auth_req(c: &Client) -> AuthorizeRequest {
    AuthorizeRequest {
        client_id: c.client_id.clone(),
        redirect_uri: CB.to_owned(),
        response_type: "code".into(),
        code_challenge: challenge(VERIFIER),
        code_challenge_method: "S256".into(),
        scope: Some("web:read".into()),
        state: Some("st-1".into()),
        resource: Some(RES.into()),
    }
}

fn param(url: &str, name: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_owned))
}

/// Full approval up to the redirect; returns (request id, browser secret, redirect url).
fn approve(h: &H, c: &Client) -> (String, String, Redirect) {
    let id = h.p.begin_authorize(&auth_req(c)).unwrap();
    let view = h.p.consent(&id, None).unwrap();
    let secret = view.new_browser_secret.unwrap();
    let r = h.p.decide(&id, &secret, true).unwrap();
    (id, secret, r)
}

fn exchange(h: &H, c: &Client, redirect: &Redirect) -> Result<TokenPair, OAuthError> {
    h.p.exchange_code(&CodeExchange {
        client_id: c.client_id.clone(),
        code: param(&redirect.url, "code").unwrap(),
        redirect_uri: CB.into(),
        code_verifier: VERIFIER.into(),
        resource: Some(RES.into()),
    })
}

fn connect(h: &H, c: &Client) -> TokenPair {
    let (_, _, r) = approve(h, c);
    exchange(h, c, &r).unwrap()
}

#[test]
fn full_flow_issues_working_tokens_and_a_correct_redirect() {
    let h = H::new();
    let c = h.client();
    let (_, _, r) = approve(&h, &c);
    assert!(r.url.starts_with(&format!("{CB}?")));
    assert_eq!(param(&r.url, "state").as_deref(), Some("st-1"));
    assert_eq!(
        param(&r.url, "iss")
            .unwrap()
            .replace("%3A", ":")
            .replace("%2F", "/"),
        ISS
    );
    let t = exchange(&h, &c, &r).unwrap();
    assert_eq!(t.expires_in, 900);
    assert_eq!(t.scope, "web:read");
    assert!(h.p.verify(&t.access_token).is_ok());
    assert!(h.p.verify("not-a-token").is_err());
}

#[test]
fn registration_accepts_known_web_and_native_callbacks() {
    let h = H::new();
    for ok in [
        CB,
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "http://localhost:3000/cb",
        "http://127.0.0.1:1234/oauth/callback",
        "http://[::1]:65535/",
        "http://localhost/cb",
        "http://127.0.0.1/cb",
        "http://[::1]/cb",
        "https://www.cursor.com/agents/mcp/oauth/callback",
    ] {
        assert!(h.p.register_client(&[ok.to_owned()]).is_ok(), "{ok}");
    }
    for bad in [
        "http://chatgpt.com/connector/oauth/x",
        "https://evil.example.com/connector/oauth/x",
        "https://chatgpt.com.evil.com/connector/oauth/x",
        "https://chatgpt.com/connector/oauth/",
        "https://chatgpt.com/connector/oauth/a/b",
        "https://chatgpt.com/connector/oauth/x?y=1",
        "https://chatgpt.com/connector/oauth/x#f",
        "https://chatgpt.com@evil.com/connector/oauth/x",
        "http://localhost.evil.com:3000/cb",
        "http://localhost:3000@evil.com/cb",
        "http://127.0.0.1:0/cb",
        "http://localhost:/cb",
        "http://[::1]evil/cb",
        "https://www.cursor.com/agents/mcp/oauth/callback/extra",
        "http://127.0.0.1:65536/cb",
        "http://192.168.0.1:3000/cb",
        "http://0.0.0.0:3000/cb",
        "http://localhost:3000/cb#frag",
        "http://localhost:3000/cb?code=evil",
        "http://localhost:3000/a/../cb",
        "javascript:alert(1)",
        "",
    ] {
        assert!(h.p.register_client(&[bad.to_owned()]).is_err(), "{bad}");
    }
    assert!(
        h.p.register_client(&[
            "https://www.cursor.com/agents/mcp/oauth/callback".into(),
            "http://localhost:8787/callback".into()
        ])
        .is_ok()
    );
    assert!(h.p.register_client(&[]).is_err());
    assert!(h.p.register_client(&vec![CB.to_owned(); 5]).is_err());
}

#[test]
fn extra_callbacks_must_be_exact_https_urls() {
    let mut cfg = Config::new(ISS, RES);
    cfg.extra_callbacks = vec!["https://claude.example.net/api/mcp/auth_callback".into()];
    let h = H::with(cfg);
    assert!(
        h.p.register_client(&["https://claude.example.net/api/mcp/auth_callback".into()])
            .is_ok()
    );
    assert!(
        h.p.register_client(&["https://claude.example.net/api/mcp/auth_callback/x".into()])
            .is_err()
    );
    for bad in [
        "http://x.example.net/cb",
        "https://*.example.net/cb",
        "https://x.example.net/cb?a=1",
        "https://x.example.net",
    ] {
        let mut cfg = Config::new(ISS, RES);
        cfg.extra_callbacks = vec![bad.into()];
        assert!(
            Provider::open(None, cfg, Arc::new(SystemClock)).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn authorize_rejects_unsafe_requests() {
    let h = H::new();
    let c = h.client();
    let other = h.client();
    let base = auth_req(&c);
    let cases: Vec<(&str, AuthorizeRequest)> = vec![
        (
            "unknown client",
            AuthorizeRequest {
                client_id: "nope".into(),
                ..base.clone()
            },
        ),
        (
            "foreign redirect",
            AuthorizeRequest {
                redirect_uri: "https://chatgpt.com/connector/oauth/other".into(),
                ..base.clone()
            },
        ),
        (
            "token response type",
            AuthorizeRequest {
                response_type: "token".into(),
                ..base.clone()
            },
        ),
        (
            "no challenge",
            AuthorizeRequest {
                code_challenge: String::new(),
                ..base.clone()
            },
        ),
        (
            "plain pkce",
            AuthorizeRequest {
                code_challenge_method: "plain".into(),
                ..base.clone()
            },
        ),
        (
            "short challenge",
            AuthorizeRequest {
                code_challenge: "abc".into(),
                ..base.clone()
            },
        ),
        (
            "other resource",
            AuthorizeRequest {
                resource: Some("https://evil.example.com/mcp".into()),
                ..base.clone()
            },
        ),
        (
            "other scope",
            AuthorizeRequest {
                scope: Some("web:read admin".into()),
                ..base.clone()
            },
        ),
        (
            "huge state",
            AuthorizeRequest {
                state: Some("s".repeat(600)),
                ..base.clone()
            },
        ),
    ];
    for (name, req) in cases {
        assert!(h.p.begin_authorize(&req).is_err(), "{name}");
    }
    let _ = other;
    assert!(h.p.begin_authorize(&base).is_ok());
}

#[test]
fn authorization_code_is_single_use_bound_and_short_lived() {
    let h = H::new();
    let c = h.client();
    let other = h.client();
    let (_, _, r) = approve(&h, &c);
    let code = param(&r.url, "code").unwrap();
    let ex = |client: &str, verifier: &str, redirect: &str, resource: Option<&str>| {
        h.p.exchange_code(&CodeExchange {
            client_id: client.into(),
            code: code.clone(),
            redirect_uri: redirect.into(),
            code_verifier: verifier.into(),
            resource: resource.map(Into::into),
        })
    };
    assert!(
        ex(&other.client_id, VERIFIER, CB, Some(RES)).is_err(),
        "other client"
    );
    assert!(
        ex(
            &c.client_id,
            "wrong-verifier-wrong-verifier-wrong-verifier-xx",
            CB,
            Some(RES)
        )
        .is_err(),
        "bad verifier"
    );
    assert!(
        ex(
            &c.client_id,
            VERIFIER,
            "https://chatgpt.com/connector/oauth/zz",
            Some(RES)
        )
        .is_err(),
        "bad redirect"
    );
    assert!(
        ex(
            &c.client_id,
            VERIFIER,
            CB,
            Some("https://evil.example.com/mcp")
        )
        .is_err(),
        "bad resource"
    );
    // failed attempts burn the code: a code is not guessable-retryable
    assert!(
        ex(&c.client_id, VERIFIER, CB, Some(RES)).is_err(),
        "code already consumed by failed attempts"
    );

    let (_, _, r2) = approve(&h, &c);
    assert!(exchange(&h, &c, &r2).is_ok());
    assert_eq!(
        exchange(&h, &c, &r2),
        Err(OAuthError::InvalidGrant("code invalid or expired"))
    );

    let (_, _, r3) = approve(&h, &c);
    h.advance(91);
    assert!(exchange(&h, &c, &r3).is_err(), "expired code");
}

#[test]
fn concurrent_redemption_of_one_code_has_exactly_one_winner() {
    let h = Arc::new(H::new());
    let c = h.client();
    let (_, _, r) = approve(&h, &c);
    let wins: usize = (0..8)
        .map(|_| {
            let (h, c, r) = (h.clone(), c.clone(), r.clone());
            std::thread::spawn(move || usize::from(exchange(&h, &c, &r).is_ok()))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|t| t.join().unwrap())
        .sum();
    assert_eq!(wins, 1);
}

#[test]
fn consent_is_bound_to_the_first_browser_and_single_use() {
    let h = H::new();
    let c = h.client();
    let id = h.p.begin_authorize(&auth_req(&c)).unwrap();
    let v = h.p.consent(&id, None).unwrap();
    assert_eq!(v.callback_host, "chatgpt.com");
    let secret = v.new_browser_secret.unwrap();
    // same browser can reload; a second browser cannot view or decide
    assert_eq!(
        h.p.consent(&id, Some(&secret)).unwrap().new_browser_secret,
        None
    );
    assert!(h.p.consent(&id, Some("someone-else")).is_err());
    assert!(
        h.p.consent(&id, None).is_err(),
        "unbound second browser must not take over"
    );
    assert!(h.p.decide(&id, "someone-else", true).is_err());
    let r = h.p.decide(&id, &secret, true).unwrap();
    assert!(param(&r.url, "code").is_some());
    assert!(h.p.decide(&id, &secret, true).is_err(), "single use");
    assert!(
        h.p.consent(&id, Some(&secret)).is_err(),
        "gone after decision"
    );
}

#[test]
fn denying_redirects_with_access_denied_and_issuer() {
    let h = H::new();
    let c = h.client();
    let id = h.p.begin_authorize(&auth_req(&c)).unwrap();
    let secret = h.p.consent(&id, None).unwrap().new_browser_secret.unwrap();
    let r = h.p.decide(&id, &secret, false).unwrap();
    assert_eq!(param(&r.url, "error").as_deref(), Some("access_denied"));
    assert_eq!(param(&r.url, "state").as_deref(), Some("st-1"));
    assert!(param(&r.url, "iss").is_some());
    assert!(param(&r.url, "code").is_none());
}

#[test]
fn consent_request_expires() {
    let h = H::new();
    let c = h.client();
    let id = h.p.begin_authorize(&auth_req(&c)).unwrap();
    let secret = h.p.consent(&id, None).unwrap().new_browser_secret.unwrap();
    h.advance(301);
    assert!(h.p.decide(&id, &secret, true).is_err());
}

#[test]
fn every_approval_creates_an_independent_connection() {
    let h = H::new();
    let c = h.client();
    let (a, b) = (connect(&h, &c), connect(&h, &c));
    assert_ne!(
        h.p.verify(&a.access_token).unwrap(),
        h.p.verify(&b.access_token).unwrap()
    );
    assert_eq!(h.p.live_connections().unwrap(), 2);
}

#[test]
fn tokens_expire_and_refresh_rotates_without_extending_the_connection() {
    let h = H::new();
    let c = h.client();
    let t = connect(&h, &c);
    let subject = h.p.verify(&t.access_token).unwrap();
    h.advance(901);
    assert!(h.p.verify(&t.access_token).is_err(), "access token expired");
    let rf = |tok: &str, client: &str| {
        h.p.exchange_refresh(&RefreshExchange {
            client_id: client.into(),
            refresh_token: tok.into(),
            resource: None,
        })
    };
    let other = h.client();
    assert!(
        rf(&t.refresh_token, &other.client_id).is_err(),
        "refresh bound to its client"
    );
    let t2 = rf(&t.refresh_token, &c.client_id).unwrap();
    assert_eq!(
        h.p.verify(&t2.access_token).unwrap(),
        subject,
        "same connection"
    );
    assert!(h.p.verify(&t.access_token).is_err());
    // absolute lifetime: refreshing never pushes the connection past 30 days
    let mut cur = t2;
    for _ in 0..29 {
        h.advance(86400);
        cur = rf(&cur.refresh_token, &c.client_id).unwrap();
    }
    h.advance(86400 + 10);
    assert!(
        rf(&cur.refresh_token, &c.client_id).is_err(),
        "connection lifetime is absolute"
    );
    assert!(h.p.reap().unwrap().contains(&subject));
}

#[test]
fn restart_restores_connections() {
    let mut h = H::new();
    let c = h.client();
    let t = connect(&h, &c);
    let subject = h.p.verify(&t.access_token).unwrap();
    let (_, _, r_pending) = approve(&h, &c);
    h.reopen(Config::new(ISS, RES));
    assert_eq!(h.p.verify(&t.access_token).unwrap(), subject);
    assert!(
        exchange(&h, &c, &r_pending).is_ok(),
        "an issued code survives a restart"
    );
    assert!(
        h.p.exchange_refresh(&RefreshExchange {
            client_id: c.client_id,
            refresh_token: t.refresh_token,
            resource: None,
        })
        .is_ok()
    );
}

#[test]
fn revocation_needs_no_client_secret_and_only_works_for_the_owning_client() {
    let h = H::new();
    let c = h.client();
    let other = h.client();
    let t = connect(&h, &c);
    let subject = h.p.verify(&t.access_token).unwrap();
    assert_eq!(
        h.p.revoke(&other.client_id, &t.refresh_token).unwrap(),
        None
    );
    assert!(
        h.p.verify(&t.access_token).is_ok(),
        "another client cannot revoke it"
    );
    assert_eq!(h.p.revoke(&c.client_id, "unknown-token").unwrap(), None);
    assert_eq!(
        h.p.revoke(&c.client_id, &t.refresh_token).unwrap(),
        Some(subject)
    );
    assert!(h.p.verify(&t.access_token).is_err());
    assert!(
        h.p.exchange_refresh(&RefreshExchange {
            client_id: c.client_id.clone(),
            refresh_token: t.refresh_token,
            resource: None,
        })
        .is_err()
    );
    assert_eq!(h.p.live_connections().unwrap(), 0);
    // an access token revokes too
    let t2 = connect(&h, &c);
    assert!(
        h.p.revoke(&c.client_id, &t2.access_token)
            .unwrap()
            .is_some()
    );
}

#[test]
fn registration_flood_is_bounded_and_recovers() {
    let h = H::new();
    let kept = h.client();
    connect(&h, &kept);
    for _ in 0..200 {
        h.p.register_client(&[CB.to_owned()]).unwrap();
    }
    assert!(matches!(
        h.p.register_client(&[CB.to_owned()]),
        Err(OAuthError::Busy(_))
    ));
    // a connected client is not affected by the flood
    assert!(h.p.begin_authorize(&auth_req(&kept)).is_ok());
    h.advance(3601);
    assert!(
        h.p.register_client(&[CB.to_owned()]).is_ok(),
        "registration recovers after the TTL"
    );
    assert!(
        h.p.begin_authorize(&auth_req(&kept)).is_ok(),
        "the connected client survives reaping"
    );
}

#[test]
fn live_connections_are_bounded_and_capacity_frees_on_revocation() {
    let mut cfg = Config::new(ISS, RES);
    cfg.limits.max_connections = 3;
    let h = H::with(cfg);
    let c = h.client();
    let tokens: Vec<_> = (0..3).map(|_| connect(&h, &c)).collect();
    assert!(
        matches!(h.p.begin_authorize(&auth_req(&c)), Err(OAuthError::Busy(_))),
        "refused before consent"
    );
    h.p.revoke(&c.client_id, &tokens[0].refresh_token).unwrap();
    connect(&h, &c);
    assert_eq!(h.p.live_connections().unwrap(), 3);
}

#[test]
fn the_cap_also_holds_at_token_exchange() {
    let mut cfg = Config::new(ISS, RES);
    cfg.limits.max_connections = 2;
    let h = H::with(cfg);
    let c = h.client();
    let redirects: Vec<_> = (0..2).map(|_| approve(&h, &c).2).collect();
    connect(&h, &c); // fills the one remaining slot first
    let results: Vec<_> = redirects.iter().map(|r| exchange(&h, &c, r)).collect();
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "only one of the two earlier approvals fits"
    );
    assert!(
        results
            .iter()
            .any(|r| matches!(r, Err(OAuthError::Busy(_))))
    );
    assert_eq!(h.p.live_connections().unwrap(), 2);
}

#[test]
fn connections_that_never_made_a_call_are_reclaimed_but_used_ones_are_kept() {
    let h = H::new();
    let c = h.client();
    let used = connect(&h, &c);
    let used_subject = h.p.verify(&used.access_token).unwrap();
    connect(&h, &c); // approved but the AI client never called the server
    h.advance(86400 + 5);
    let reaped = h.p.reap().unwrap();
    assert_eq!(
        reaped.len(),
        1,
        "only the connection that never made a call"
    );
    assert!(!reaped.contains(&used_subject));
    assert_eq!(h.p.live_connections().unwrap(), 1);
}

#[test]
fn pending_consent_requests_are_bounded_and_recover() {
    let h = H::new();
    let c = h.client();
    for _ in 0..80 {
        h.p.begin_authorize(&auth_req(&c)).unwrap();
    }
    assert!(matches!(
        h.p.begin_authorize(&auth_req(&c)),
        Err(OAuthError::Busy(_))
    ));
    h.advance(301);
    assert!(h.p.begin_authorize(&auth_req(&c)).is_ok());
}

#[test]
fn no_token_or_code_is_stored_in_plaintext() {
    let h = H::new();
    let c = h.client();
    let (_, _, r) = approve(&h, &c);
    let code = param(&r.url, "code").unwrap();
    let t = exchange(&h, &c, &r).unwrap();
    let mut all = Vec::new();
    for entry in std::fs::read_dir(h.dir.path()).unwrap() {
        all.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    for secret in [code, t.access_token, t.refresh_token] {
        assert!(
            !all.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "secret found in state files"
        );
    }
}

#[test]
fn native_redirect_port_flexibility_is_limited_to_authorize_and_exact_token_binding() {
    let h = H::new();
    let registered = "http://localhost/oauth/callback";
    let actual = "http://localhost:52341/oauth/callback";
    let c = h.p.register_client(&[registered.into()]).unwrap();
    for bad in [
        "http://127.0.0.1:52341/oauth/callback",
        "http://localhost:52341/other",
        "http://localhost.evil:52341/oauth/callback",
        "http://localhost:0/oauth/callback",
    ] {
        assert!(!h.p.redirect_registered(&c.client_id, bad).unwrap());
        let mut req = auth_req(&c);
        req.redirect_uri = bad.into();
        assert!(h.p.begin_authorize(&req).is_err());
    }
    assert!(h.p.redirect_registered(&c.client_id, actual).unwrap());
    for token_redirect in [registered, actual] {
        let mut req = auth_req(&c);
        req.redirect_uri = actual.into();
        let id = h.p.begin_authorize(&req).unwrap();
        let view = h.p.consent(&id, None).unwrap();
        assert_eq!(view.callback_origin, "http://localhost:52341");
        let r =
            h.p.decide(&id, &view.new_browser_secret.unwrap(), true)
                .unwrap();
        assert!(r.url.starts_with(&format!("{actual}?")));
        let result = h.p.exchange_code(&CodeExchange {
            client_id: c.client_id.clone(),
            code: param(&r.url, "code").unwrap(),
            redirect_uri: token_redirect.into(),
            code_verifier: VERIFIER.into(),
            resource: Some(RES.into()),
        });
        assert_eq!(result.is_ok(), token_redirect == actual);
    }
}

#[test]
fn configurable_https_policy_does_not_break_existing_connections() {
    let mut h = H::new();
    let legacy = h.client();
    let pair = connect(&h, &legacy);
    let mut cfg = Config::new(ISS, RES);
    cfg.callback_policy = CallbackPolicy {
        exact_https: vec!["https://ide.example.org/oauth/callback".into()],
        https_path_id_prefixes: vec!["https://cli.example.org/redirect/".into()],
    };
    h.reopen(cfg);
    assert!(h.p.verify(&pair.access_token).is_ok());
    assert!(h.p.begin_authorize(&auth_req(&legacy)).is_ok());
    assert!(h.p.register_client(&[CB.into()]).is_err());
    for uri in [
        "https://ide.example.org/oauth/callback",
        "https://cli.example.org/redirect/A_12",
    ] {
        assert!(h.p.register_client(&[uri.into()]).is_ok());
    }
    for uri in [
        "https://ide.example.org/oauth/callback/extra",
        "https://cli.example.org/redirect/a/b",
        "https://cli.example.org/redirect/a?b=c",
        "https://cli.example.org.evil.net/redirect/A_12",
    ] {
        assert!(h.p.register_client(&[uri.into()]).is_err());
    }
}

#[test]
fn static_public_client_survives_restart_and_pending_registration_expiry() {
    let mut cfg = Config::new(ISS, RES);
    cfg.static_clients = vec![StaticClient {
        client_id: "s_example_ide".into(),
        redirect_uris: vec!["http://localhost:8765/oauth/callback".into()],
    }];
    let mut h = H::with(cfg.clone());
    h.advance(cfg.limits.unconnected_client_ttl + 1);
    h.reopen(cfg.clone());
    let c = Client {
        client_id: "s_example_ide".into(),
        redirect_uris: cfg.static_clients[0].redirect_uris.clone(),
    };
    let mut req = auth_req(&c);
    req.redirect_uri = "http://localhost:12345/oauth/callback".into();
    assert!(
        h.p.redirect_registered(&c.client_id, &req.redirect_uri)
            .unwrap()
    );
    let id = h.p.begin_authorize(&req).unwrap();
    let view = h.p.consent(&id, None).unwrap();
    let r =
        h.p.decide(&id, &view.new_browser_secret.unwrap(), true)
            .unwrap();
    let pair =
        h.p.exchange_code(&CodeExchange {
            client_id: c.client_id.clone(),
            code: param(&r.url, "code").unwrap(),
            redirect_uri: req.redirect_uri.clone(),
            code_verifier: VERIFIER.into(),
            resource: Some(RES.into()),
        })
        .unwrap();
    h.reopen(cfg);
    assert!(h.p.verify(&pair.access_token).is_ok());
    h.reopen(Config::new(ISS, RES));
    assert!(
        !h.p.redirect_registered(&c.client_id, &req.redirect_uri)
            .unwrap()
    );
    assert!(h.p.begin_authorize(&req).is_err());
    // Removing a registration prevents new grants, not implicit revocation of an existing connection.
    assert!(h.p.verify(&pair.access_token).is_ok());
}

#[test]
fn static_config_rejects_colliding_ids_and_unsafe_redirects() {
    for (id, uri) in [
        ("c_existing", "http://localhost:1234/cb"),
        ("s_", "http://localhost:1234/cb"),
        ("s_valid", "http://external.example.org:1234/cb"),
        ("s_valid", "https://*.example.org/cb"),
    ] {
        let mut cfg = Config::new(ISS, RES);
        cfg.static_clients = vec![StaticClient {
            client_id: id.into(),
            redirect_uris: vec![uri.into()],
        }];
        assert!(Provider::open(None, cfg, Arc::new(SystemClock)).is_err());
    }
    let mut cfg = Config::new(ISS, RES);
    let entry = StaticClient {
        client_id: "s_duplicate".into(),
        redirect_uris: vec!["http://localhost:1234/cb".into()],
    };
    cfg.static_clients = vec![entry.clone(), entry];
    assert!(Provider::open(None, cfg, Arc::new(SystemClock)).is_err());
}

#[test]
fn refresh_replay_revokes_only_the_owning_family_after_restart() {
    let mut h = H::new();
    let c = h.client();
    let other = h.client();
    let t = connect(&h, &c);
    let unrelated = connect(&h, &c);
    let subject = h.p.verify(&t.access_token).unwrap();
    let req = RefreshExchange {
        client_id: c.client_id.clone(),
        refresh_token: t.refresh_token.clone(),
        resource: Some(RES.into()),
    };
    let mut wrong_resource = req.clone();
    wrong_resource.resource = Some("https://foreign.example.org/mcp".into());
    assert!(matches!(
        h.p.exchange_refresh(&wrong_resource),
        Err(OAuthError::InvalidTarget)
    ));
    let rotated = h.p.exchange_refresh(&req).unwrap();
    h.reopen(Config::new(ISS, RES));
    let mut wrong_client = req.clone();
    wrong_client.client_id = other.client_id;
    assert!(h.p.exchange_refresh(&wrong_client).is_err());
    assert!(h.p.verify(&rotated.access_token).is_ok());
    assert!(h.p.exchange_refresh(&req).is_err());
    assert!(h.p.verify(&rotated.access_token).is_err());
    assert!(!h.p.subject_active(&subject).unwrap());
    assert!(h.p.verify(&unrelated.access_token).is_ok());
    assert!(h.p.reap().unwrap().contains(&subject));
    assert!(
        h.p.exchange_refresh(&RefreshExchange {
            client_id: c.client_id,
            refresh_token: rotated.refresh_token,
            resource: None
        })
        .is_err()
    );
}

#[test]
fn legacy_store_adopts_resource_without_losing_tokens_and_rejects_rebinding() {
    let mut h = H::new();
    let c = h.client();
    let t = connect(&h, &c);
    let subject = h.p.verify(&t.access_token).unwrap();
    // Synthetic legacy database: the old schema did not have these additive tables.
    let path = h.dir.path().join("oauth.sqlite");
    let legacy = rusqlite::Connection::open(&path).unwrap();
    legacy
        .execute_batch("DROP TABLE provider_identity; DROP TABLE spent_refresh;")
        .unwrap();
    drop(legacy);
    h.reopen(Config::new(ISS, RES));
    assert_eq!(h.p.verify(&t.access_token).unwrap(), subject);
    assert!(matches!(
        Provider::open(
            Some(&path),
            Config::new(ISS, "https://foreign.example.org/mcp"),
            h.clock.clone()
        ),
        Err(OAuthError::InvalidTarget)
    ));
    assert!(h.p.verify(&t.access_token).is_ok());
}
