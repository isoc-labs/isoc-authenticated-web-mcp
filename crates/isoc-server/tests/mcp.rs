#![allow(missing_docs, clippy::unwrap_used)]
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use isoc_core::Service;
use isoc_oauth::{AuthorizeRequest, CodeExchange, Config, Provider, SystemClock};
use isoc_site::Site;
use isoc_store::{ProfileStore, StoreKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::ServiceExt;
const BASE: &str = "https://browser.example.com";
const HOST: &str = "browser.example.com";
const RES: &str = "https://browser.example.com/mcp";
const SITE: &str = "https://docs.example.com";
fn token(p: &Provider) -> String {
    let cb = "https://chatgpt.com/connector/oauth/test";
    let c = p.register_client(&[cb.to_owned()]).unwrap();
    let verifier = "b".repeat(64);
    let id = p
        .begin_authorize(&AuthorizeRequest {
            client_id: c.client_id.clone(),
            redirect_uri: cb.into(),
            response_type: "code".into(),
            code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
            code_challenge_method: "S256".into(),
            scope: Some("web:read".into()),
            state: None,
            resource: Some(RES.into()),
        })
        .unwrap();
    let secret = p.consent(&id, None).unwrap().new_browser_secret.unwrap();
    let redirect = p.decide(&id, &secret, true).unwrap();
    let code = redirect
        .url
        .split_once('?')
        .unwrap()
        .1
        .split('&')
        .find_map(|v| v.strip_prefix("code="))
        .unwrap();
    p.exchange_code(&CodeExchange {
        client_id: c.client_id,
        code: code.into(),
        redirect_uri: cb.into(),
        code_verifier: verifier,
        resource: Some(RES.into()),
    })
    .unwrap()
    .access_token
}
fn fixture() -> (Router, Arc<Provider>, tempfile::TempDir) {
    let clock = Arc::new(SystemClock);
    let provider = Arc::new(Provider::open(None, Config::new(BASE, RES), clock.clone()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let profiles = Arc::new(ProfileStore::open(dir.path(), StoreKey::from_bytes([9; 32])).unwrap());
    let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","document_prefix":"/docs/","content_marker":"Private docs"}"#).unwrap();
    let core = Arc::new(
        Service::new(
            provider.clone(),
            profiles,
            clock.clone(),
            BASE.into(),
            vec![site],
        )
        .unwrap(),
    );
    (
        isoc_server::router(core, provider.clone(), clock),
        provider,
        dir,
    )
}
async fn post(
    app: &Router,
    route: &str,
    host: &str,
    token: Option<&str>,
    origin: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(route)
        .header("host", host)
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("MCP-Protocol-Version", "2025-03-26");
    if let Some(t) = token {
        builder = builder.header("authorization", format!("Bearer {t}"));
    }
    if let Some(o) = origin {
        builder = builder.header("origin", o);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let data = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&data).unwrap_or(Value::Null))
}
#[tokio::test]
async fn mcp_wire_exact_five_tools_and_connection_binding() {
    let (app, p, _dir) = fixture();
    let a = token(&p);
    let b = token(&p);
    let initialize = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"integration-fixture","version":"1"}}});
    assert_eq!(
        post(&app, "/mcp", HOST, None, None, initialize.clone())
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post(
            &app,
            "/mcp",
            "wrong.example.com",
            Some(&a),
            None,
            initialize.clone()
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_ne!(
        post(
            &app,
            "/mcp",
            HOST,
            Some(&a),
            Some("https://wrong.example.com"),
            initialize.clone()
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(&app, "/mcp", HOST, Some(&a), None, initialize.clone())
            .await
            .0,
        StatusCode::OK
    );
    let (status, list) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert!(
        list.pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .all(|t| t
                .pointer("/_meta/securitySchemes/0/scopes/0")
                .and_then(Value::as_str)
                == Some("web:read"))
    );
    let names: std::collections::BTreeSet<_> = list
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(
        names,
        std::collections::BTreeSet::from([
            "authenticate",
            "auth_status",
            "search",
            "fetch",
            "logout"
        ])
    );
    let call = |name: &str| json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":name,"arguments":{"website":SITE}}});
    let (_, status) = post(&app, "/mcp", HOST, Some(&a), None, call("auth_status")).await;
    assert_eq!(
        status
            .pointer("/result/structuredContent/status")
            .and_then(Value::as_str),
        Some("login_required"),
        "{status}"
    );
    let (_, grant) = post(&app, "/mcp", HOST, Some(&a), None, call("authenticate")).await;
    assert!(
        grant
            .pointer("/result/structuredContent/login_url")
            .and_then(Value::as_str)
            .is_some_and(|u| u.starts_with("https://browser.example.com/login#"))
    );
    let (_, other) = post(&app, "/mcp", HOST, Some(&b), None, call("auth_status")).await;
    assert_eq!(
        other
            .pointer("/result/structuredContent/status")
            .and_then(Value::as_str),
        Some("login_required")
    );
    assert_eq!(
        post(
            &app,
            "/handoff/action",
            HOST,
            None,
            Some("https://wrong.example.com"),
            json!({"action":"view"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &app,
            "/handoff/action",
            HOST,
            None,
            Some(BASE),
            json!({"action":"view"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn offline_backup_restores_synthetic_connection_and_profile() {
    use std::{
        fs,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
        process::Command,
    };
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("source");
    let backup = dir.path().join("backup");
    let restored = dir.path().join("restored");
    fs::create_dir(&src).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = fs::OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .mode(0o600)
        .open(src.join(".state.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let clock = Arc::new(SystemClock);
    let provider = Provider::open(
        Some(&src.join("oauth.sqlite")),
        Config::new(BASE, RES),
        clock.clone(),
    )
    .unwrap();
    let t = token(&provider);
    let subject = provider.verify(&t).unwrap();
    let profiles = ProfileStore::open(
        &src.join("profiles"),
        StoreKey::load_or_create(&src.join("profile.key")).unwrap(),
    )
    .unwrap();
    profiles
        .save(&subject, SITE, b"synthetic fixture profile")
        .unwrap();
    let scripts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
    let run = |script: &str, from: &std::path::Path, to: &std::path::Path| {
        Command::new("bash")
            .arg(scripts.join(script))
            .arg(from)
            .arg(to)
            .output()
            .unwrap()
    };
    assert_eq!(run("state-backup.sh", &src, &backup).status.code(), Some(3));
    assert!(!backup.exists());
    drop(profiles);
    drop(provider);
    drop(lock);
    let result = run("state-backup.sh", &src, &backup);
    assert!(
        result.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let result = run("state-restore.sh", &backup, &restored);
    assert!(
        result.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let provider = Provider::open(
        Some(&restored.join("oauth.sqlite")),
        Config::new(BASE, RES),
        clock,
    )
    .unwrap();
    assert_eq!(provider.verify(&t).unwrap(), subject);
    let profiles = ProfileStore::open(
        &restored.join("profiles"),
        StoreKey::load_or_create(&restored.join("profile.key")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        profiles.load(&subject, SITE).unwrap(),
        Some(b"synthetic fixture profile".to_vec())
    );
    assert!(
        profiles
            .load("different-fixture-connection", SITE)
            .unwrap()
            .is_none()
    );
    assert!(!run("state-restore.sh", &backup, &restored).status.success());
    fs::write(
        backup.join("SHA256SUMS"),
        "invalid manifest
",
    )
    .unwrap();
    assert!(
        !run("state-restore.sh", &backup, &dir.path().join("tampered"))
            .status
            .success()
    );
}
