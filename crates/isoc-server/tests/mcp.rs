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
    token_with_client(p).1
}
fn token_with_client(p: &Provider) -> (String, String) {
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
    let client_id = c.client_id.clone();
    let access = p
        .exchange_code(&CodeExchange {
            client_id: c.client_id,
            code: code.into(),
            redirect_uri: cb.into(),
            code_verifier: verifier,
            resource: Some(RES.into()),
        })
        .unwrap()
        .access_token;
    (client_id, access)
}
fn fixture() -> (Router, Arc<Provider>, tempfile::TempDir) {
    let clock = Arc::new(SystemClock);
    let provider = Arc::new(Provider::open(None, Config::new(BASE, RES), clock.clone()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let profiles = Arc::new(ProfileStore::open(dir.path(), StoreKey::from_bytes([9; 32])).unwrap());
    let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","content_marker":"Private docs"}"#).unwrap();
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
    let data = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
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

/// Independent protocol consumer: decode the actual MCP result, do not access a server buffer.
#[tokio::test]
async fn authenticated_file_wire_resources_ranges_and_original_bytes() {
    use base64::engine::general_purpose::STANDARD;
    let clock = Arc::new(SystemClock);
    let provider = Arc::new(Provider::open(None, Config::new(BASE, RES), clock.clone()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let profiles = Arc::new(ProfileStore::open(dir.path(), StoreKey::from_bytes([8; 32])).unwrap());
    let site:Site=serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","content_marker":"Private docs","search_index":"madcap"}"#).unwrap();
    let tls = Arc::new(isoc_site::Fixture::start().await);
    let core = Arc::new(
        Service::new(
            provider.clone(),
            profiles,
            clock.clone(),
            BASE.into(),
            vec![site],
        )
        .unwrap()
        .with_test_fixture(tls.clone()),
    );
    let app = isoc_server::router(core, provider.clone(), clock);
    let (client_id, a) = token_with_client(&provider);
    let b = token(&provider);
    let invoke = |name: &str, args: Value| json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":args}});
    let rpc =
        |method: &str, args: Value| json!({"jsonrpc":"2.0","id":1,"method":method,"params":args});
    let (_,init)=post(&app,"/mcp",HOST,Some(&a),None,rpc("initialize",json!({"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"file-e2e","version":"1"}}))).await;
    assert!(init.pointer("/result/capabilities/resources").is_some());
    let (_, grant) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("authenticate", json!({"website":SITE})),
    )
    .await;
    let link = grant
        .pointer("/result/structuredContent/login_url")
        .and_then(Value::as_str)
        .unwrap();
    let grant = link.split_once('#').unwrap().1;
    async fn handoff(
        app: &Router,
        path: &str,
        body: Value,
        cookie: Option<&str>,
    ) -> (StatusCode, Value, Option<String>) {
        let mut req = Request::builder()
            .method("POST")
            .uri(path)
            .header("host", HOST)
            .header("origin", BASE)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        if let Some(c) = cookie {
            req = req.header("cookie", c);
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .map(str::to_owned);
        let data = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        (status, serde_json::from_slice(&data).unwrap(), cookie)
    }
    let (status, form, cookie) =
        handoff(&app, "/handoff/redeem", json!({"grant":grant}), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(form.get("status"), Some(&json!("in_progress")));
    let cookie = cookie.unwrap();
    let (status, form, _) = handoff(
        &app,
        "/handoff/action",
        json!({"action":"submit","values":{"email":"fixture@example.com"}}),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(form.get("status"), Some(&json!("in_progress")));
    let (status, form, _) = handoff(
        &app,
        "/handoff/action",
        json!({"action":"submit","values":{"code":"123456"}}),
        Some(&cookie),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(form.get("status"), Some(&json!("authenticated")));
    // A different document tree on the same authorized origin is not a different site.
    for (access, expected) in [(&a, "ok"), (&b, "login_required")] {
        let (_, alternate) = post(
            &app,
            "/mcp",
            HOST,
            Some(access),
            None,
            invoke(
                "fetch",
                json!({"url":format!("{SITE}/alternate/topic.htm")}),
            ),
        )
        .await;
        assert_eq!(
            alternate.pointer("/result/structuredContent/status"),
            Some(&json!(expected))
        );
        if expected == "ok" {
            assert!(
                alternate
                    .pointer("/result/structuredContent/text")
                    .and_then(Value::as_str)
                    .unwrap()
                    .contains("Alternate version content")
            );
        }
    }
    let url = format!("{SITE}/docs/topic.htm");
    let (_, html) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("fetch", json!({"url":url})),
    )
    .await;
    let h = html.pointer("/result/structuredContent").unwrap();
    assert_eq!(h.get("status"), Some(&json!("ok")));
    assert!(
        h.get("text")
            .and_then(Value::as_str)
            .unwrap()
            .contains("Azure vTAP test fixture")
    );
    assert_eq!(h.get("assets").and_then(Value::as_array).unwrap().len(), 2);
    let mut image_path = String::new();
    let mut image_resource = String::new();
    let mut original_digest = String::new();
    for (name,mime,expected) in [
        ("small.png","image/png",include_bytes!("../../isoc-site/tests/fixtures/small.png").as_slice()),
        ("photo.jpeg","image/jpeg",include_bytes!("../../isoc-site/tests/fixtures/photo.jpeg").as_slice()),
        ("animation.gif","image/gif",include_bytes!("../../isoc-site/tests/fixtures/animation.gif").as_slice()),
        ("photo.webp","image/webp",include_bytes!("../../isoc-site/tests/fixtures/photo.webp").as_slice()),
        ("vector.svg","image/svg+xml",b"<svg xmlns='http://www.w3.org/2000/svg' width='16' height='16'><rect width='16' height='16'/></svg>".as_slice()),
        ("manual.pdf","application/pdf",include_bytes!("../../isoc-site/tests/fixtures/manual.pdf").as_slice()),
        ("diagram.png","image/png",include_bytes!("../../isoc-site/tests/fixtures/diagram.png").as_slice()),
    ] {
        let url=format!("{SITE}/docs/{name}");
        let mut offset: usize=0;
        let mut bytes=Vec::new();
        let digest=format!("{:x}",Sha256::digest(expected));
        loop {
            let (_,wire)=post(&app,"/mcp",HOST,Some(&a),None,invoke("fetch",json!({"url":url,"offset":offset,"revision":if offset==0{None}else{Some(&digest)}}))).await;
            let meta=wire.pointer("/result/structuredContent").unwrap();
            assert_eq!(meta.get("status"),Some(&json!("ok")),"{name}: {meta}");
            assert_eq!(meta.get("mime_type"),Some(&json!(mime)));
            assert_eq!(meta.get("sha256"),Some(&json!(digest)));
            assert_eq!(meta.get("offset"),Some(&json!(offset)));
            assert_eq!(meta.get("total_bytes"),Some(&json!(expected.len())));
            let expected_end = offset.saturating_add(isoc_site::MAX_INLINE).min(expected.len());
            let whole = offset == 0 && expected_end == expected.len();
            assert_eq!(meta.get("payload_complete"), Some(&json!(whole)));
            assert_eq!(meta.get("transfer_complete"), Some(&json!(whole)));
            assert_eq!(meta.get("is_final_chunk"), Some(&json!(expected_end == expected.len())));
            assert_eq!(meta.get("truncated"), Some(&json!(expected_end < expected.len())));
            let payload_name = meta.get("payload_filename").unwrap().as_str().unwrap();
            if meta.get("transfer_complete").unwrap().clone() == json!(true) {
                assert_eq!(payload_name, meta.get("filename").unwrap().as_str().unwrap());
            } else {
                assert!(payload_name.ends_with(&format!(".{digest}.{offset}.bin")));
            }
            if let Some(next) = meta.get("next_offset").unwrap().as_u64() {
                assert_eq!(meta.get("continuation").unwrap().clone(), json!({"url":url,"offset":next,"revision":digest}));
            } else {
                assert!(meta.get("continuation").unwrap().is_null());
            }
            let items=wire.pointer("/result/content").and_then(Value::as_array).unwrap();
            let payload=items.iter().find_map(|item| {
                if item.get("type")==Some(&json!("image")) {item.get("data").and_then(Value::as_str)}
                else {item.pointer("/resource/blob").and_then(Value::as_str)}
            }).unwrap();
            let chunk=STANDARD.decode(payload).unwrap();
            assert_eq!(meta.get("chunk_sha256"),Some(&json!(format!("{:x}",Sha256::digest(&chunk)))));
            assert_eq!(meta.get("chunk_bytes"),Some(&json!(chunk.len())));
            let uri=meta.get("resource_uri").and_then(Value::as_str).unwrap();
            assert!(uri.ends_with(payload_name));
            let (_,resource)=post(&app,"/mcp",HOST,Some(&a),None,rpc("resources/read",json!({"uri":uri}))).await;
            assert_eq!(STANDARD.decode(resource.pointer("/result/contents/0/blob").and_then(Value::as_str).unwrap()).unwrap(),chunk);
            bytes.extend_from_slice(&chunk);
            if name=="diagram.png" && offset==0 {
                image_path=meta.get("download_url").and_then(Value::as_str).unwrap().strip_prefix(BASE).unwrap().to_owned();
                image_resource=uri.to_owned();
                original_digest=digest.clone();
            }
            if let Some(next)=meta.get("next_offset").and_then(Value::as_u64) {
                offset=usize::try_from(next).unwrap(); assert_eq!(offset,bytes.len());
            } else {break;}
        }
        assert_eq!(bytes,expected,"{name} changed");
        assert_eq!(format!("{:x}",Sha256::digest(&bytes)),digest);
        if name=="diagram.png" {
            // The client writes ONLY the reconstructed bytes, never the server fixture.
            if let Ok(out)=std::env::var("ISOC_TEST_CLIENT_FILE") {
                std::fs::write(out,&bytes).unwrap();
            }
        }
    }
    async fn get(
        app: &Router,
        path: &str,
        token: Option<&str>,
        range: Option<&str>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let mut req = Request::builder()
            .method("GET")
            .uri(path)
            .header("host", HOST);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        if let Some(r) = range {
            req = req.header("range", r);
        }
        let response = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), isoc_site::MAX_FILE)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }
    let expected = include_bytes!("../../isoc-site/tests/fixtures/diagram.png");
    let (status, headers, body) = get(&app, &image_path, Some(&a), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("x-content-sha256").unwrap(), &original_digest);
    assert_eq!(headers.get("content-type").unwrap(), "image/png");
    assert!(
        headers
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(body, expected);
    let (status, headers, first) = get(&app, &image_path, Some(&a), Some("bytes=0-262143")).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers.get("content-range").unwrap(),
        &format!("bytes 0-262143/{}", expected.len())
    );
    let (status, _, last) = get(&app, &image_path, Some(&a), Some("bytes=262144-")).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!([first, last].concat(), expected);
    assert_eq!(
        get(&app, &image_path, Some(&a), Some("bytes=9999999-"))
            .await
            .0,
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    assert_eq!(
        get(&app, &image_path, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(&app, &image_path, Some(&b), None).await.0,
        StatusCode::FORBIDDEN
    );
    let (_, denied) = post(
        &app,
        "/mcp",
        HOST,
        Some(&b),
        None,
        rpc("resources/read", json!({"uri":image_resource})),
    )
    .await;
    assert!(denied.get("error").is_some());
    let (_, wrong) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke(
            "fetch",
            json!({"url":format!("{SITE}/docs/diagram.png"),"offset":1,"revision":"0".repeat(64)}),
        ),
    )
    .await;
    assert_eq!(
        wrong.pointer("/result/structuredContent/status"),
        Some(&json!("document_changed"))
    );
    let (_, denied_file) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("fetch", json!({"url":format!("{SITE}/docs/denied.pdf")})),
    )
    .await;
    assert_eq!(
        denied_file.pointer("/result/structuredContent/status"),
        Some(&json!("access_denied"))
    );
    let (_, missing) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("fetch", json!({"url":format!("{SITE}/docs/missing.pdf")})),
    )
    .await;
    assert_eq!(
        missing.pointer("/result/structuredContent/status"),
        Some(&json!("source_not_found"))
    );
    let (_, unavailable) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke(
            "fetch",
            json!({"url":format!("{SITE}/docs/unavailable.pdf")}),
        ),
    )
    .await;
    assert_eq!(
        unavailable.pointer("/result/structuredContent/status"),
        Some(&json!("source_request_failed"))
    );
    assert!(
        unavailable
            .pointer("/result/structuredContent/sha256")
            .is_none()
    );
    let (_, still_authenticated) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("auth_status", json!({"website":SITE})),
    )
    .await;
    assert_eq!(
        still_authenticated.pointer("/result/structuredContent/status"),
        Some(&json!("authenticated"))
    );
    let (_, loggedout) = post(
        &app,
        "/mcp",
        HOST,
        Some(&a),
        None,
        invoke("logout", json!({"website":SITE})),
    )
    .await;
    assert_eq!(
        loggedout.pointer("/result/structuredContent/status"),
        Some(&json!("logged_out"))
    );
    assert_eq!(
        get(&app, &image_path, Some(&a), None).await.0,
        StatusCode::FORBIDDEN
    );
    let revoke = Request::builder()
        .method("POST")
        .uri("/revoke")
        .header("host", HOST)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("client_id={client_id}&token={a}")))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(revoke).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        get(&app, &image_path, Some(&a), None).await.0,
        StatusCode::UNAUTHORIZED
    );
    println!(
        "PASS authenticated HTTPS source → MCP wire image/resource → original file; range reassembly; unauthorized, independent connection, revision and logout rejection"
    );
}

#[tokio::test]
async fn configuration_free_two_origins_login_restore_and_isolation() {
    use std::collections::BTreeMap;
    let clock = Arc::new(SystemClock);
    let provider = Arc::new(Provider::open(None, Config::new(BASE, RES), clock.clone()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let profiles = Arc::new(ProfileStore::open(dir.path(), StoreKey::from_bytes([7; 32])).unwrap());
    let tls = Arc::new(isoc_site::Fixture::start().await);
    let build = || {
        Service::new(
            provider.clone(),
            profiles.clone(),
            clock.clone(),
            BASE.into(),
            vec![],
        )
        .unwrap()
        .with_test_fixture(tls.clone())
    };
    let core = build();
    let a = provider.verify(&token(&provider)).unwrap();
    let b = provider.verify(&token(&provider)).unwrap();
    let other = "https://kb.example.com";
    let start = |website: &str| {
        let grant = core.authenticate(&a, website).unwrap();
        grant
            .get("login_url")
            .and_then(Value::as_str)
            .unwrap()
            .split_once('#')
            .unwrap()
            .1
            .to_owned()
    };
    assert_eq!(
        core.auth_status(&a, SITE).await.unwrap().get("status"),
        Some(&json!("login_required"))
    );
    let (access, form) = core
        .redeem(&start(&format!("{SITE}/docs/home.htm")), None)
        .await
        .unwrap();
    assert_eq!(form.fields.first().unwrap().name, "email");
    let form = core
        .submit(
            &access,
            BTreeMap::from([("email".into(), "fixture@example.com".into())]),
        )
        .await
        .unwrap();
    assert_eq!(form.fields.first().unwrap().name, "code");
    assert_eq!(
        core.submit(&access, BTreeMap::from([("code".into(), "123456".into())]))
            .await
            .unwrap()
            .status,
        "authenticated"
    );
    assert_eq!(
        core.auth_status(&a, other).await.unwrap().get("status"),
        Some(&json!("login_required"))
    );
    let (access, form) = core
        .redeem(&start(&format!("{other}/manuals/home.htm")), None)
        .await
        .unwrap();
    assert_eq!(form.fields.first().unwrap().kind, "password");
    assert_eq!(
        core.submit(
            &access,
            BTreeMap::from([("password".into(), "fixture-password".into())])
        )
        .await
        .unwrap()
        .status,
        "authenticated"
    );

    let restored = build(); // New service instance; no site file or in-memory onboarding state.
    for origin in [SITE, other] {
        assert_eq!(
            restored
                .auth_status(&a, origin)
                .await
                .unwrap()
                .get("status"),
            Some(&json!("authenticated"))
        );
        assert_eq!(
            restored
                .auth_status(&b, origin)
                .await
                .unwrap()
                .get("status"),
            Some(&json!("login_required"))
        );
    }
    let fetch = restored
        .fetch(&a, &format!("{SITE}/alternate/topic.htm"), 0, None)
        .await
        .unwrap();
    assert!(matches!(&fetch, isoc_core::Retrieved::Json(_)));
    let doc = match fetch {
        isoc_core::Retrieved::Json(doc) => doc,
        _ => Value::Null,
    };
    assert_eq!(doc.get("status"), Some(&json!("ok")));
    assert!(
        doc.get("text")
            .and_then(Value::as_str)
            .unwrap()
            .contains("Alternate version content")
    );
    assert!(
        restored
            .fetch(&a, &format!("{SITE}/auth/verify"), 0, None)
            .await
            .is_err()
    );
    assert!(
        restored
            .fetch(&a, &format!("{other}/session/check"), 0, None)
            .await
            .is_err()
    );
    assert!(
        restored
            .fetch(&a, &format!("{other}/%73ession/check"), 0, None)
            .await
            .is_err()
    );
    assert!(
        restored
            .fetch(&a, "https://127.0.0.1/", 0, None)
            .await
            .is_err()
    );
    let fetch = restored
        .fetch(&a, "https://unregistered.example.com/document", 0, None)
        .await
        .unwrap();
    assert!(matches!(&fetch, isoc_core::Retrieved::Json(_)));
    let doc = match fetch {
        isoc_core::Retrieved::Json(doc) => doc,
        _ => Value::Null,
    };
    assert_eq!(doc.get("status"), Some(&json!("login_required")));
    assert!(
        core.redeem(&start(&format!("{SITE}/public/home.htm")), None)
            .await
            .is_err()
    );
    assert!(
        core.redeem(&start(&format!("{SITE}/malicious/home.htm")), None)
            .await
            .is_err()
    );
    let default_search = restored.search(&a, SITE, "Azure vTAP").await.unwrap();
    assert_eq!(
        default_search.get("search_mode"),
        Some(&json!("madcap_exact_word_and"))
    );
    assert_eq!(
        default_search.get("index_url"),
        Some(&json!(format!("{SITE}/docs/Data/Search.js")))
    );
    let alternate = restored
        .search(&a, &format!("{SITE}/alternate/topic.htm"), "alternate")
        .await
        .unwrap();
    assert_eq!(
        alternate.get("search_mode"),
        Some(&json!("madcap_exact_word_and"))
    );
    assert_eq!(
        alternate.get("index_url"),
        Some(&json!(format!("{SITE}/alternate/Data/Search.js")))
    );
    assert_eq!(
        alternate.pointer("/results/0/url"),
        Some(&json!(format!("{SITE}/alternate/topic.htm")))
    );
    let partial = restored
        .search(&a, other, "independent manual")
        .await
        .unwrap();
    assert_eq!(partial.get("status"), Some(&json!("partial_search")));
    assert_eq!(partial.get("search_mode"), Some(&json!("linked_pages")));
    assert_eq!(partial.get("index_url"), Some(&Value::Null));
    assert_eq!(
        partial.pointer("/results/0/url"),
        Some(&json!(format!("{other}/manuals/home.htm")))
    );
    assert_eq!(
        restored
            .search(&b, SITE, "Azure")
            .await
            .unwrap()
            .get("status"),
        Some(&json!("login_required"))
    );
    restored.logout(&a, SITE).unwrap();
    assert_eq!(
        restored.auth_status(&a, SITE).await.unwrap().get("status"),
        Some(&json!("login_required"))
    );
    assert_eq!(
        restored.auth_status(&a, other).await.unwrap().get("status"),
        Some(&json!("authenticated"))
    );
    tls.expire();
    assert_eq!(
        restored.auth_status(&a, other).await.unwrap().get("status"),
        Some(&json!("login_required"))
    );
}

#[tokio::test]
async fn login_branding_and_same_origin_icon() {
    let (app, _, _dir) = fixture();
    for (path, content_type, marker) in [
        ("/login", "text/html", "Destination website"),
        ("/favicon.svg", "image/svg+xml", "ISOC Labs"),
        ("/login.js", "application/javascript", "Sign-in complete"),
        ("/login.css", "text/css", "authenticated"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("host", HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert!(
            headers["content-type"]
                .to_str()
                .unwrap()
                .starts_with(content_type)
        );
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        let csp = headers["content-security-policy"].to_str().unwrap();
        assert!(csp.contains("img-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("form-action 'self'"));
        let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body = std::str::from_utf8(&bytes).unwrap();
        assert!(body.contains(marker));
        if path == "/login" {
            assert!(body.contains("href=\"/favicon.svg\""));
            assert!(body.contains("not the destination website"));
            assert!(body.contains("operator controls the server and its encryption key"));
            assert!(body.contains("Never share your sign-in link"));
        }
    }
}
