//! HTTP behaviour of the authorization server, driven through the router without sockets.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use isoc_oauth::{Clock, Config, EndedHook, Provider, router, router_with};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use tower::ServiceExt;

const ISS: &str = "https://browser.example.com";
const RES: &str = "https://browser.example.com/mcp";
const HOST: &str = "browser.example.com";
const CB: &str = "https://chatgpt.com/connector/oauth/AAAAbbbb-1_2";
const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP0123456789-._~";

struct TestClock(AtomicI64);
impl Clock for TestClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct App {
    app: Router,
    provider: Arc<Provider>,
    clock: Arc<TestClock>,
}

fn app() -> App {
    let clock = Arc::new(TestClock(AtomicI64::new(1_800_000_000)));
    let provider = Arc::new(Provider::open(None, Config::new(ISS, RES), clock.clone()).unwrap());
    App {
        app: router(provider.clone(), clock.clone()),
        provider,
        clock,
    }
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> String {
        self.headers
            .get(name)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default()
    }
}

async fn send(a: &App, req: Request<Body>) -> Resp {
    let r = a.app.clone().oneshot(req).await.unwrap();
    let (parts, body) = r.into_parts();
    Resp {
        status: parts.status,
        headers: parts.headers,
        body: String::from_utf8_lossy(&to_bytes(body, 1 << 20).await.unwrap()).into_owned(),
    }
}

fn get(path: &str) -> Request<Body> {
    Request::get(path)
        .header(header::HOST, HOST)
        .body(Body::empty())
        .unwrap()
}

fn form(path: &str, body: &str, extra: &[(&str, &str)]) -> Request<Body> {
    let mut b = Request::post(path)
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for (k, v) in extra {
        b = b.header(*k, *v);
    }
    b.body(Body::from(body.to_owned())).unwrap()
}

fn json(path: &str, body: &str) -> Request<Body> {
    Request::post(path)
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .unwrap()
}

fn challenge() -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER.as_bytes()))
}

fn qp(url: &str, name: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_owned))
}

async fn register(a: &App) -> String {
    let r = send(a, json("/register", &format!(r#"{{"redirect_uris":["{CB}"],"client_name":"x","token_endpoint_auth_method":"none"}}"#))).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    v["client_id"].as_str().unwrap().to_owned()
}

fn authorize_query(client: &str, extra: &str) -> String {
    format!(
        "/authorize?response_type=code&client_id={client}&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2FAAAAbbbb-1_2&code_challenge={}&code_challenge_method=S256&state=st-1&resource=https%3A%2F%2Fbrowser.example.com%2Fmcp{extra}",
        challenge()
    )
}

/// Returns (consent request id, cookie header value).
async fn start_consent(a: &App, client: &str) -> (String, String) {
    let r = send(a, get(&authorize_query(client, ""))).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    let loc = r.header("location");
    assert!(loc.starts_with("/connect?request="), "{loc}");
    let id = qp(&loc, "request").unwrap();
    let page = send(a, get(&loc)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<main>"));
    assert!(page.body.contains("ISOC Labs"));
    assert!(page.body.contains("color-scheme:light dark"));
    assert!(page.body.contains("Before you continue"));
    assert!(page.body.contains("Encryption at rest does not stop"));
    assert!(page.body.contains("name=\"decision\" value=\"approve\""));
    assert!(page.body.contains("name=\"decision\" value=\"deny\""));
    assert!(page.body.contains("method=\"post\" action=\"/connect\""));
    assert_eq!(
        page.header("content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'"
    );
    let set = page.header("set-cookie");
    let cookie = set.split(';').next().unwrap().to_owned();
    (id, cookie)
}

#[tokio::test]
async fn discovery_metadata_describes_a_public_pkce_server() {
    let a = app();
    let r = send(&a, get("/.well-known/oauth-authorization-server")).await;
    let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(v["issuer"], ISS);
    assert_eq!(v["authorization_endpoint"], format!("{ISS}/authorize"));
    assert_eq!(v["token_endpoint"], format!("{ISS}/token"));
    assert_eq!(v["registration_endpoint"], format!("{ISS}/register"));
    assert_eq!(v["revocation_endpoint"], format!("{ISS}/revoke"));
    assert_eq!(
        v["code_challenge_methods_supported"],
        serde_json::json!(["S256"])
    );
    assert_eq!(
        v["token_endpoint_auth_methods_supported"],
        serde_json::json!(["none"])
    );
    assert_eq!(v["authorization_response_iss_parameter_supported"], true);
    for path in [
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-protected-resource/mcp",
    ] {
        let r = send(&a, get(path)).await;
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v["resource"], RES);
        assert_eq!(v["authorization_servers"], serde_json::json!([ISS]));
    }
}

#[tokio::test]
async fn requests_for_another_host_are_refused() {
    let a = app();
    let r = send(
        &a,
        Request::get("/.well-known/oauth-authorization-server")
            .header(header::HOST, "evil.example.com")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST);
}

#[tokio::test]
async fn complete_flow_works_with_a_real_browsers_origin_null_post() {
    let a = app();
    let client = register(&a).await;
    let (id, cookie) = start_consent(&a, &client).await;
    // Chromium sends `Origin: null` for this form post when the page has a restrictive referrer policy (defect D1).
    let post = form(
        "/connect",
        &format!("request={id}&decision=approve"),
        &[
            ("cookie", &cookie),
            ("origin", "null"),
            ("sec-fetch-site", "same-origin"),
        ],
    );
    let r = send(&a, post).await;
    assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
    let loc = r.header("location");
    assert!(loc.starts_with(CB), "{loc}");
    assert_eq!(qp(&loc, "state").as_deref(), Some("st-1"));
    let code = qp(&loc, "code").unwrap();

    let body = format!(
        "grant_type=authorization_code&client_id={client}&code={code}&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2FAAAAbbbb-1_2&code_verifier={VERIFIER}&resource=https%3A%2F%2Fbrowser.example.com%2Fmcp"
    );
    let t = send(&a, form("/token", &body, &[])).await;
    assert_eq!(t.status, StatusCode::OK, "{}", t.body);
    assert_eq!(t.header("cache-control"), "no-store");
    let v: serde_json::Value = serde_json::from_str(&t.body).unwrap();
    assert_eq!(v["token_type"], "Bearer");
    assert_eq!(v["expires_in"], 900);
    let (access, refresh) = (
        v["access_token"].as_str().unwrap().to_owned(),
        v["refresh_token"].as_str().unwrap().to_owned(),
    );
    assert!(a.provider.verify(&access).is_ok());

    // refresh over HTTP
    let rt = send(
        &a,
        form(
            "/token",
            &format!("grant_type=refresh_token&client_id={client}&refresh_token={refresh}"),
            &[],
        ),
    )
    .await;
    assert_eq!(rt.status, StatusCode::OK, "{}", rt.body);
    let v2: serde_json::Value = serde_json::from_str(&rt.body).unwrap();
    let refresh2 = v2["refresh_token"].as_str().unwrap().to_owned();

    // public client revokes without any client_secret (defect D5)
    let rv = send(
        &a,
        form(
            "/revoke",
            &format!("client_id={client}&token={refresh2}"),
            &[],
        ),
    )
    .await;
    assert_eq!(rv.status, StatusCode::OK);
    assert!(
        a.provider
            .verify(v2["access_token"].as_str().unwrap())
            .is_err()
    );
}

#[tokio::test]
async fn consent_page_is_hardened_and_names_the_receiver() {
    let a = app();
    let client = register(&a).await;
    let r = send(&a, get(&authorize_query(&client, ""))).await;
    let page = send(&a, get(&r.header("location"))).await;
    assert!(page.body.contains("chatgpt.com"));
    assert!(
        page.body.contains("stores session cookies encrypted"),
        "must disclose what the operator does"
    );
    assert_eq!(page.header("referrer-policy"), "same-origin");
    assert_eq!(page.header("cache-control"), "no-store");
    assert!(
        page.header("content-security-policy")
            .contains("frame-ancestors 'none'")
    );
    assert!(
        page.header("content-security-policy")
            .contains("form-action 'self' https://chatgpt.com;"),
        "Chromium applies form-action to the redirect after submit"
    );
    assert_eq!(page.header("x-content-type-options"), "nosniff");
    let set = page.header("set-cookie");
    for needle in ["__Host-", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(set.contains(needle), "{needle} in {set}");
    }
    assert!(!set.contains("Domain"));
}

#[tokio::test]
async fn consent_post_rejects_csrf_attempts() {
    let a = app();
    let client = register(&a).await;
    let (id, cookie) = start_consent(&a, &client).await;
    let body = format!("request={id}&decision=approve");
    let attempts: Vec<(&str, Request<Body>)> = vec![
        ("no cookie", form("/connect", &body, &[("origin", ISS)])),
        (
            "wrong cookie",
            form(
                "/connect",
                &body,
                &[("cookie", "__Host-x=1"), ("origin", ISS)],
            ),
        ),
        (
            "cross-site fetch metadata",
            form(
                "/connect",
                &body,
                &[("cookie", &cookie), ("sec-fetch-site", "cross-site")],
            ),
        ),
        (
            "same-site (sibling subdomain)",
            form(
                "/connect",
                &body,
                &[("cookie", &cookie), ("sec-fetch-site", "same-site")],
            ),
        ),
        (
            "foreign origin",
            form(
                "/connect",
                &body,
                &[("cookie", &cookie), ("origin", "https://evil.example.com")],
            ),
        ),
        (
            "wrong content type",
            Request::post("/connect")
                .header(header::HOST, HOST)
                .header(header::CONTENT_TYPE, "text/plain")
                .header("cookie", &cookie)
                .body(Body::from(body.clone()))
                .unwrap(),
        ),
    ];
    for (name, req) in attempts {
        let r = send(&a, req).await;
        assert!(r.status.is_client_error(), "{name}: {}", r.status);
    }
    // none of the attempts consumed the request: the real user can still approve
    let ok = send(
        &a,
        form(
            "/connect",
            &body,
            &[
                ("cookie", &cookie),
                ("origin", ISS),
                ("sec-fetch-site", "same-origin"),
            ],
        ),
    )
    .await;
    assert_eq!(ok.status, StatusCode::FOUND);
    // single use
    let again = send(
        &a,
        form("/connect", &body, &[("cookie", &cookie), ("origin", ISS)]),
    )
    .await;
    assert!(again.status.is_client_error());
}

#[tokio::test]
async fn deny_redirects_with_access_denied() {
    let a = app();
    let client = register(&a).await;
    let (id, cookie) = start_consent(&a, &client).await;
    let r = send(
        &a,
        form(
            "/connect",
            &format!("request={id}&decision=deny"),
            &[("cookie", &cookie), ("origin", ISS)],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::FOUND);
    let loc = r.header("location");
    assert_eq!(qp(&loc, "error").as_deref(), Some("access_denied"));
    assert!(qp(&loc, "code").is_none());
}

#[tokio::test]
async fn authorize_errors_never_redirect_to_unvalidated_uris() {
    let a = app();
    let client = register(&a).await;
    let r = send(&a, get(&authorize_query("c_unknown", ""))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header("location").is_empty());
    let bad_redirect = authorize_query(&client, "").replace("AAAAbbbb-1_2", "other");
    let r = send(&a, get(&bad_redirect)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.header("location").is_empty());
    // after the redirect_uri is validated, errors go back to the client with state and iss
    let r = send(&a, get(&authorize_query(&client, "&scope=admin"))).await;
    assert_eq!(r.status, StatusCode::FOUND);
    let loc = r.header("location");
    assert!(loc.starts_with(CB));
    assert_eq!(qp(&loc, "error").as_deref(), Some("invalid_scope"));
    assert_eq!(qp(&loc, "state").as_deref(), Some("st-1"));
    assert!(qp(&loc, "iss").is_some());
}

#[tokio::test]
async fn token_endpoint_errors_are_json_and_uncached() {
    let a = app();
    let cases = [
        ("", "invalid_request"),
        ("grant_type=password&client_id=x", "unsupported_grant_type"),
        (
            "grant_type=authorization_code&client_id=x&code=nope&redirect_uri=y&code_verifier=z",
            "invalid_grant",
        ),
        (
            "grant_type=refresh_token&client_id=x&refresh_token=nope",
            "invalid_grant",
        ),
    ];
    for (body, error) in cases {
        let r = send(&a, form("/token", body, &[])).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(r.header("cache-control"), "no-store");
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v["error"], error, "{body}");
    }
}

#[tokio::test]
async fn duplicate_and_oversized_inputs_are_rejected() {
    let a = app();
    let client = register(&a).await;
    let r = send(
        &a,
        get(&authorize_query(
            &client,
            "&resource=https%3A%2F%2Fevil.example.com",
        )),
    )
    .await;
    assert!(
        r.status.is_client_error() || r.header("location").contains("error="),
        "duplicate resource accepted"
    );
    let r = send(
        &a,
        form(
            "/token",
            "grant_type=refresh_token&grant_type=authorization_code&client_id=x",
            &[],
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let long = format!("/authorize?x={}", "a".repeat(9000));
    assert_eq!(send(&a, get(&long)).await.status, StatusCode::URI_TOO_LONG);
    let big = format!(
        "{{\"redirect_uris\":[\"{CB}\"],\"pad\":\"{}\"}}",
        "a".repeat(20_000)
    );
    assert_eq!(
        send(&a, json("/register", &big)).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn registration_validates_metadata() {
    let a = app();
    for body in [
        r#"{"redirect_uris":["https://evil.example.com/cb"]}"#,
        r#"{"redirect_uris":[]}"#,
        "{}",
        "not json",
        &format!(
            r#"{{"redirect_uris":["{CB}"],"token_endpoint_auth_method":"client_secret_basic"}}"#
        ),
        &format!(r#"{{"redirect_uris":["{CB}"],"grant_types":["password"]}}"#),
    ] {
        let r = send(&a, json("/register", body)).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
    }
}

#[tokio::test]
async fn public_endpoints_are_rate_limited_and_recover() {
    let a = app();
    let mut statuses = Vec::new();
    for _ in 0..40 {
        statuses.push(
            send(
                &a,
                json("/register", &format!(r#"{{"redirect_uris":["{CB}"]}}"#)),
            )
            .await
            .status,
        );
    }
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "no limit hit in 40 registrations"
    );
    let limited = send(
        &a,
        json("/register", &format!(r#"{{"redirect_uris":["{CB}"]}}"#)),
    )
    .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(!limited.header("retry-after").is_empty());
    a.clock.0.fetch_add(61, Ordering::SeqCst);
    assert_eq!(
        send(
            &a,
            json("/register", &format!(r#"{{"redirect_uris":["{CB}"]}}"#))
        )
        .await
        .status,
        StatusCode::CREATED
    );
}

#[tokio::test]
async fn revoking_a_connection_notifies_the_owner_of_website_sessions() {
    let clock = Arc::new(TestClock(AtomicI64::new(1_800_000_000)));
    let provider = Arc::new(Provider::open(None, Config::new(ISS, RES), clock.clone()).unwrap());
    let ended = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let sink = ended.clone();
    let hook: EndedHook =
        Arc::new(move |subject: &str| sink.lock().unwrap().push(subject.to_owned()));
    let a = App {
        app: router_with(provider.clone(), clock.clone(), hook),
        provider,
        clock,
    };

    let client = register(&a).await;
    let (id, cookie) = start_consent(&a, &client).await;
    let r = send(
        &a,
        form(
            "/connect",
            &format!("request={id}&decision=approve"),
            &[("cookie", &cookie), ("origin", ISS)],
        ),
    )
    .await;
    let code = qp(&r.header("location"), "code").unwrap();
    let body = format!(
        "grant_type=authorization_code&client_id={client}&code={code}&redirect_uri=https%3A%2F%2Fchatgpt.com%2Fconnector%2Foauth%2FAAAAbbbb-1_2&code_verifier={VERIFIER}"
    );
    let t = send(&a, form("/token", &body, &[])).await;
    let v: serde_json::Value = serde_json::from_str(&t.body).unwrap();
    let refresh = v["refresh_token"].as_str().unwrap().to_owned();

    // a token that does not exist ends nothing and notifies nobody
    assert_eq!(
        send(
            &a,
            form("/revoke", &format!("client_id={client}&token=nope"), &[])
        )
        .await
        .status,
        StatusCode::OK
    );
    assert!(ended.lock().unwrap().is_empty());

    assert_eq!(
        send(
            &a,
            form(
                "/revoke",
                &format!("client_id={client}&token={refresh}"),
                &[]
            )
        )
        .await
        .status,
        StatusCode::OK
    );
    let seen = ended.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "exactly one connection ended");
    assert!(!seen[0].is_empty());
    // revoking again is harmless and does not notify twice
    send(
        &a,
        form(
            "/revoke",
            &format!("client_id={client}&token={refresh}"),
            &[],
        ),
    )
    .await;
    assert_eq!(ended.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn native_registration_and_consent_use_exact_loopback_origin() {
    let a = app();
    for host in ["localhost", "127.0.0.1", "[::1]"] {
        let registered = format!("http://{host}:8765/oauth/callback");
        let actual = format!("http://{host}:52341/oauth/callback");
        let meta = serde_json::json!({"redirect_uris":[registered], "application_type":"native", "token_endpoint_auth_method":"none"});
        let r = send(&a, json("/register", &meta.to_string())).await;
        assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
        let v: serde_json::Value = serde_json::from_str(&r.body).unwrap();
        let client = v["client_id"].as_str().unwrap();
        let q = serde_urlencoded::to_string([
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", actual.as_str()),
            ("code_challenge", challenge().as_str()),
            ("code_challenge_method", "S256"),
            ("state", "st-1"),
            ("resource", RES),
        ])
        .unwrap();
        let r = send(&a, get(&format!("/authorize?{q}"))).await;
        assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
        let loc = r.header("location");
        let id = qp(&loc, "request").unwrap();
        let page = send(&a, get(&loc)).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains(&format!("{host}:52341")));
        let csp = page.header("content-security-policy");
        if host == "[::1]" {
            assert!(csp.contains("form-action 'self';"));
            assert!(!csp.contains("http://"));
        } else {
            assert!(csp.contains(&format!("form-action 'self' http://{host}:52341;")));
        }
        let cookie = page
            .header("set-cookie")
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let r = send(
            &a,
            form(
                "/connect",
                &format!("request={id}&decision=approve"),
                &[
                    ("cookie", &cookie),
                    ("origin", "null"),
                    ("sec-fetch-site", "same-origin"),
                ],
            ),
        )
        .await;
        if host == "[::1]" {
            assert_eq!(r.status, StatusCode::OK);
            assert!(r.body.contains(&format!("content=\"0;url={actual}?")));
            assert!(r.header("location").is_empty());
            assert_eq!(r.header("referrer-policy"), "no-referrer");
            assert_eq!(r.header("cache-control"), "no-store");
            assert!(
                r.header("content-security-policy")
                    .contains("form-action 'none'")
            );
        } else {
            assert_eq!(r.status, StatusCode::FOUND, "{}", r.body);
            assert!(r.header("location").starts_with(&format!("{actual}?")));
        }
    }
    let r = send(
        &a,
        json(
            "/register",
            r#"{"redirect_uris":["http://localhost:8765/callback"],"application_type":"web"}"#,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = send(
        &a,
        json(
            "/register",
            r#"{"redirect_uris":["http://localhost:8765/callback"]}"#,
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::CREATED);
}
