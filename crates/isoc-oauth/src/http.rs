//! HTTP endpoints of the authorization server.

use crate::cimd::CimdRegistry;
use crate::provider::SCOPE;
use crate::util::{native_callback, redirect_url};
use crate::{AuthorizeRequest, Clock, CodeExchange, OAuthError, Provider, RefreshExchange};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const WINDOW_SECS: i64 = 60;
const REGISTER_LIMIT: u32 = 20;
const AUTHORIZE_LIMIT: u32 = 60;
const CONNECT_LIMIT: u32 = 60;
const TOKEN_LIMIT: u32 = 120;
const REVOKE_LIMIT: u32 = 60;
const MAX_URI: usize = 4096;
const MAX_PARAMS: usize = 40;

struct App {
    provider: Arc<Provider>,
    clock: Arc<dyn Clock>,
    authority: String,
    limiter: Mutex<HashMap<&'static str, (i64, u32)>>,
    on_ended: EndedHook,
    cimd: CimdRegistry,
}

impl App {
    fn issuer(&self) -> &str {
        self.provider.config().issuer.trim_end_matches('/')
    }

    /// Fixed-window limit per endpoint, evaluated in-process; per-client-address limits belong to the reverse proxy.
    fn limited(&self, name: &'static str, max: u32) -> Option<Response> {
        let now = self.clock.now();
        let Ok(mut g) = self.limiter.lock() else {
            return Some(too_many(1));
        };
        let e = g.entry(name).or_insert((now, 0));
        if now - e.0 >= WINDOW_SECS {
            *e = (now, 0);
        }
        if e.1 >= max {
            return Some(too_many((WINDOW_SECS - (now - e.0)).max(1)));
        }
        e.1 += 1;
        None
    }
}

/// Called with the connection subject when a connection ends, so its website sessions can be deleted.
pub type EndedHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Build the router for all OAuth endpoints.
pub fn router(provider: Arc<Provider>, clock: Arc<dyn Clock>) -> Router {
    router_with(provider, clock, Arc::new(|_: &str| {}))
}

/// Build the router; `on_ended` runs (to completion) before a revocation is acknowledged.
pub fn router_with(provider: Arc<Provider>, clock: Arc<dyn Clock>, on_ended: EndedHook) -> Router {
    router_with_registry(provider, clock, on_ended, CimdRegistry::default())
}

fn router_with_registry(
    provider: Arc<Provider>,
    clock: Arc<dyn Clock>,
    on_ended: EndedHook,
    cimd: CimdRegistry,
) -> Router {
    let issuer = provider.config().issuer.clone();
    let authority = issuer
        .split_once("://")
        .map_or(issuer.as_str(), |(_, rest)| rest)
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let app = Arc::new(App {
        provider,
        clock,
        authority,
        limiter: Mutex::new(HashMap::new()),
        on_ended,
        cimd,
    });
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(as_metadata))
        .route(
            "/.well-known/oauth-protected-resource",
            get(resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(resource_metadata),
        )
        .route(
            "/register",
            post(register).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/authorize", get(authorize))
        .route(
            "/connect",
            get(connect_page)
                .post(connect_decide)
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route("/token", post(token).layer(DefaultBodyLimit::max(8 * 1024)))
        .route(
            "/revoke",
            post(revoke).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// Only the configured public host is served; every response forbids content sniffing.
async fn guard(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let host_ok = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case(&app.authority));
    let mut r = if host_ok {
        next.run(req).await
    } else {
        text(StatusCode::MISDIRECTED_REQUEST, "unknown host")
    };
    r.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

// ---------- responses ----------

fn no_store(r: &mut Response) {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

fn text(status: StatusCode, msg: &'static str) -> Response {
    let mut r = (status, msg).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    no_store(&mut r);
    r
}

fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut r = (status, v.to_string()).into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    no_store(&mut r);
    r
}

fn too_many(wait: i64) -> Response {
    let mut r = json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &json!({"error": "temporarily_unavailable", "error_description": "rate limit reached"}),
    );
    if let Ok(v) = HeaderValue::from_str(&wait.to_string()) {
        r.headers_mut().insert(header::RETRY_AFTER, v);
    }
    r
}

fn error_code(e: &OAuthError) -> &'static str {
    match e {
        OAuthError::InvalidRequest(_) => "invalid_request",
        OAuthError::InvalidClient => "invalid_client",
        OAuthError::InvalidGrant(_) => "invalid_grant",
        OAuthError::InvalidScope => "invalid_scope",
        OAuthError::InvalidTarget => "invalid_target",
        OAuthError::UnsupportedResponseType => "unsupported_response_type",
        OAuthError::AccessDenied(_) => "access_denied",
        OAuthError::Busy(_) => "temporarily_unavailable",
        OAuthError::Internal => "server_error",
    }
}

fn error_description(e: &OAuthError) -> Option<&'static str> {
    match e {
        OAuthError::InvalidRequest(m)
        | OAuthError::InvalidGrant(m)
        | OAuthError::AccessDenied(m)
        | OAuthError::Busy(m) => Some(m),
        _ => None,
    }
}

fn oauth_error(e: &OAuthError) -> Response {
    let status = match e {
        OAuthError::Busy(_) => StatusCode::SERVICE_UNAVAILABLE,
        OAuthError::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut body = json!({"error": error_code(e)});
    if let (Some(d), Some(obj)) = (error_description(e), body.as_object_mut()) {
        obj.insert("error_description".to_owned(), Value::String(d.to_owned()));
    }
    json_response(status, &body)
}

fn found(location: &str) -> Response {
    let mut r = StatusCode::FOUND.into_response();
    match HeaderValue::from_str(location) {
        Ok(v) => {
            r.headers_mut().insert(header::LOCATION, v);
        }
        Err(_) => return text(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect"),
    }
    r.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    no_store(&mut r);
    r
}

async fn blocking<T: Send + 'static>(
    app: &Arc<App>,
    f: impl FnOnce(&Provider) -> Result<T, OAuthError> + Send + 'static,
) -> Result<T, OAuthError> {
    let provider = app.provider.clone();
    tokio::task::spawn_blocking(move || f(&provider))
        .await
        .unwrap_or(Err(OAuthError::Internal))
}

// ---------- input ----------

fn parse_pairs(s: &str) -> Result<HashMap<String, String>, &'static str> {
    let pairs: Vec<(String, String)> =
        serde_urlencoded::from_str(s).map_err(|_| "malformed parameters")?;
    if pairs.len() > MAX_PARAMS {
        return Err("too many parameters");
    }
    let mut map = HashMap::with_capacity(pairs.len());
    for (k, v) in pairs {
        if map.insert(k, v).is_some() {
            return Err("duplicate parameter");
        }
    }
    Ok(map)
}

fn form_params(headers: &HeaderMap, body: &Bytes) -> Result<HashMap<String, String>, &'static str> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !ct
        .to_ascii_lowercase()
        .starts_with("application/x-www-form-urlencoded")
    {
        return Err("content type must be application/x-www-form-urlencoded");
    }
    parse_pairs(std::str::from_utf8(body).map_err(|_| "malformed parameters")?)
}

fn required(params: &HashMap<String, String>, name: &str) -> Result<String, &'static str> {
    params
        .get(name)
        .filter(|v| !v.is_empty())
        .cloned()
        .ok_or("missing parameter")
}

fn state_for_redirect(state: Option<&String>) -> Option<&str> {
    state
        .map(String::as_str)
        .filter(|s| s.len() <= 512 && !s.chars().any(char::is_control))
}

// ---------- discovery ----------

async fn as_metadata(State(app): State<Arc<App>>) -> Response {
    let iss = app.issuer();
    json_response(
        StatusCode::OK,
        &json!({
            "issuer": iss,
            "authorization_endpoint": format!("{iss}/authorize"),
            "token_endpoint": format!("{iss}/token"),
            "registration_endpoint": format!("{iss}/register"),
            "client_id_metadata_document_supported": true,
            "revocation_endpoint": format!("{iss}/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "scopes_supported": [SCOPE],
            "authorization_response_iss_parameter_supported": true,
        }),
    )
}

async fn resource_metadata(State(app): State<Arc<App>>) -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "resource": app.provider.config().resource,
            "authorization_servers": [app.issuer()],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [SCOPE],
        }),
    )
}

// ---------- registration ----------

fn metadata_error(code: &'static str) -> Response {
    json_response(StatusCode::BAD_REQUEST, &json!({"error": code}))
}

fn string_list(v: &Value) -> Option<Vec<String>> {
    v.as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_owned))
        .collect()
}

async fn register(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = app.limited("register", REGISTER_LIMIT) {
        return r;
    }
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().starts_with("application/json"));
    let parsed: Option<Value> = if is_json {
        serde_json::from_slice(&body).ok()
    } else {
        None
    };
    let Some(Value::Object(meta)) = parsed else {
        return metadata_error("invalid_client_metadata");
    };
    let Some(uris) = meta.get("redirect_uris").and_then(string_list) else {
        return metadata_error("invalid_redirect_uri");
    };
    if let Some(kind) = meta.get("application_type") {
        match kind.as_str() {
            Some("native") => {}
            Some("web") if !uris.iter().any(|u| native_callback(u)) => {}
            _ => return metadata_error("invalid_client_metadata"),
        }
    }
    if meta
        .get("token_endpoint_auth_method")
        .is_some_and(|m| m.as_str() != Some("none"))
    {
        return metadata_error("invalid_client_metadata");
    }
    let subset = |key: &str, allowed: &[&str]| {
        meta.get(key).is_none_or(|v| {
            string_list(v).is_some_and(|l| l.iter().all(|x| allowed.contains(&x.as_str())))
        })
    };
    if !subset("grant_types", &["authorization_code", "refresh_token"])
        || !subset("response_types", &["code"])
    {
        return metadata_error("invalid_client_metadata");
    }
    match blocking(&app, move |p| p.register_client(&uris)).await {
        Ok(c) => json_response(
            StatusCode::CREATED,
            &json!({
                "client_id": c.client_id,
                "redirect_uris": c.redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            }),
        ),
        Err(OAuthError::InvalidRequest(_)) => metadata_error("invalid_redirect_uri"),
        Err(e) => oauth_error(&e),
    }
}

// ---------- authorize and consent ----------

async fn authorize(State(app): State<Arc<App>>, uri: Uri) -> Response {
    if let Some(r) = app.limited("authorize", AUTHORIZE_LIMIT) {
        return r;
    }
    if uri.path_and_query().map_or(0, |p| p.as_str().len()) > MAX_URI {
        return text(StatusCode::URI_TOO_LONG, "request too long");
    }
    let Ok(q) = parse_pairs(uri.query().unwrap_or("")) else {
        return text(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let (Ok(client_id), Ok(redirect_uri)) =
        (required(&q, "client_id"), required(&q, "redirect_uri"))
    else {
        return text(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // Until the redirect URI is proven to belong to the client, errors are shown here, never redirected.
    let metadata = if client_id.starts_with("https://") {
        match app.cimd.resolve(app.provider.config(), &client_id).await {
            Ok(client) if client.matches(&client_id, &redirect_uri) => Some(client),
            Ok(_) => return text(StatusCode::BAD_REQUEST, "unregistered redirect_uri"),
            Err(OAuthError::Busy(_)) => {
                return text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "client metadata discovery unavailable",
                );
            }
            Err(_) => return text(StatusCode::BAD_REQUEST, "invalid_client metadata"),
        }
    } else {
        let (cid, ruri) = (client_id.clone(), redirect_uri.clone());
        match blocking(&app, move |p| p.redirect_registered(&cid, &ruri)).await {
            Ok(true) => {}
            Ok(false) => {
                return text(
                    StatusCode::BAD_REQUEST,
                    "unknown client or unregistered redirect_uri",
                );
            }
            Err(e) => return oauth_error(&e),
        }
        None
    };
    let req = AuthorizeRequest {
        client_id,
        redirect_uri: redirect_uri.clone(),
        response_type: q.get("response_type").cloned().unwrap_or_default(),
        code_challenge: q.get("code_challenge").cloned().unwrap_or_default(),
        code_challenge_method: q.get("code_challenge_method").cloned().unwrap_or_default(),
        scope: q.get("scope").cloned(),
        state: q.get("state").cloned(),
        resource: q.get("resource").cloned(),
    };
    match blocking(&app, move |p| {
        p.begin_authorize_resolved(&req, metadata.as_ref())
    })
    .await
    {
        Ok(id) => found(&format!("/connect?request={id}")),
        Err(e) => {
            let mut pairs = vec![("error", error_code(&e))];
            if let Some(d) = error_description(&e) {
                pairs.push(("error_description", d));
            }
            if let Some(s) = state_for_redirect(q.get("state")) {
                pairs.push(("state", s));
            }
            pairs.push(("iss", app.issuer()));
            found(&redirect_url(&redirect_uri, &pairs))
        }
    }
}

/// The binding cookie is per request, so a stale cookie of another approval can never block a new one.
fn cookie_name(request: &str) -> Option<String> {
    let ok = request.len() == 43
        && request
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !ok {
        return None;
    }
    Some(format!("__Host-isoc-{}", request.get(..16)?))
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
}

fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            '"' => "&quot;".to_owned(),
            '\'' => "&#39;".to_owned(),
            c => c.to_string(),
        })
        .collect()
}

fn consent_html(host: &str, request: &str, metadata_host: Option<&str>) -> String {
    let metadata_notice = metadata_host.map_or_else(String::new, |domain| format!(
        "<p>Client metadata domain: <strong>{}</strong>. This does not verify the identity of a local application. Approve only the connection you initiated.",
        html_escape(domain)
    ) + "</p>");
    format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect an AI client | ISOC Authenticated Web MCP</title>
<style>
:root {{ color-scheme:light dark; font-family:system-ui,sans-serif; }}
body {{margin:0;background:light-dark(#f5f7fb,#12151b);color:light-dark(#182130,#e8edf5);}}
main {{box-sizing:border-box;max-width:40rem;margin:clamp(1rem,5vh,3rem) auto;padding:clamp(1.25rem,4vw,2rem);background:light-dark(#fff,#1b2029);border:1px solid light-dark(#dbe2ed,#343c49);border-radius:1rem;}}
.brand {{display:flex;align-items:center;gap:.75rem;margin-bottom:1.5rem;}}
.brand strong,.brand span {{display:block;}}
.brand span,.eyebrow,footer {{font-size:.875rem;color:light-dark(#526176,#b4c0d3);}}
h1 {{font-size:1.55rem;line-height:1.25;margin:0 0 .75rem;}}
p {{line-height:1.55;overflow-wrap:anywhere;}}
.security {{border-top:1px solid light-dark(#dbe2ed,#343c49);margin-top:1.5rem;padding-top:1rem;font-size:.9rem;}}
.security h2 {{font-size:1rem;margin:0;}}
footer {{margin-top:1.25rem;}}
a {{color:light-dark(#1f59e0,#a8c5ff);}}
button {{font:inherit;padding:.65rem 1rem;margin-top:1rem;cursor:pointer;border-radius:.4rem;}}
@media(max-width:42rem) {{main {{margin:1rem;}}}}
ul {{padding-left:1.2rem;line-height:1.55;}}
li + li {{margin-top:.65rem;}}
.actions {{display:flex;flex-wrap:wrap;gap:.75rem;}}
button[value="approve"] {{background:#1f59e0;color:#fff;border:1px solid #1f59e0;}}
button[value="deny"] {{background:light-dark(#fff,#1b2029);color:inherit;border:1px solid light-dark(#cbd5e1,#455062);}}
button:focus-visible {{outline:2px solid light-dark(#1f59e0,#a8c5ff);outline-offset:3px;}}
.brand svg {{flex-shrink:0;}}
</style>
</head>
<body>
<main>
<header class="brand"><svg xmlns="http://www.w3.org/2000/svg" width="40" height="40" viewBox="0 0 64 64" aria-hidden="true" focusable="false">
  <rect x="4" y="4" width="56" height="56" rx="16" fill="#1F59E0"/>
  <circle cx="20" cy="21" r="4" fill="#DCE7FF"/>
  <circle cx="44" cy="21" r="4" fill="#DCE7FF"/>
  <circle cx="32" cy="45" r="4" fill="#FF9B1D"/>
  <path d="M23.5 24.5 30 41M40.5 24.5 34 41M24 21h16" stroke="#FFFFFF" stroke-width="4" stroke-linecap="round"/>
</svg><div><strong>ISOC Labs</strong><span>Authenticated Web MCP</span></div></header>
<h1>Connect an AI client</h1>
<p>The AI client at <strong>{host}</strong> asks to use this server to search and fetch documents from websites <em>you</em> sign in to.</p>
{metadata_notice}
<section class="security" aria-labelledby="security-heading">
<h2 id="security-heading">Before you continue</h2>
<ul>
<li>You are never asked for a password in the AI chat. Sign-in happens on a page served by this server.</li>
<li>This server relays the credentials you enter to the website and stores session cookies encrypted on its disk. It does not store your passwords.</li>
<li>The operator of this server controls its infrastructure. Encryption at rest does not stop the operator from accessing session data.</li>
<li>Approving lets this AI connection use website sign-ins you complete later. Other connections never share them.</li>
<li>You can disconnect at any time, which deletes the saved website sessions.</li>
</ul>
</section>
<form class="actions" method="post" action="/connect">
<input type="hidden" name="request" value="{request}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
</main>
</body>
</html>"##,
        host = html_escape(host),
        request = html_escape(request),
    )
}

async fn connect_page(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    if let Some(r) = app.limited("connect", CONNECT_LIMIT) {
        return r;
    }
    let Some(request) = parse_pairs(uri.query().unwrap_or(""))
        .ok()
        .and_then(|q| q.get("request").cloned())
    else {
        return text(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(name) = cookie_name(&request) else {
        return text(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let browser = cookie_value(&headers, &name);
    let rid = request.clone();
    let view = match blocking(&app, move |p| p.consent(&rid, browser.as_deref())).await {
        Ok(v) => v,
        Err(OAuthError::AccessDenied(_)) => {
            return text(
                StatusCode::FORBIDDEN,
                "This approval request has expired or belongs to another browser. Start the connection again from your AI client.",
            );
        }
        Err(e) => return oauth_error(&e),
    };
    let host: String = view
        .callback_host
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
        .collect();
    let mut r = (
        StatusCode::OK,
        consent_html(&host, &request, view.metadata_host.as_deref()),
    )
        .into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // Browsers apply form-action to the redirect that follows the submit, so the callback host is named explicitly.
    // CSP host-source syntax cannot represent an IPv6 literal in Chromium.
    // For IPv6 the form completes on this origin, then a no-store page navigates
    // to the already validated callback; do not broaden form-action to http: or *.
    let csp = if view.callback_origin.starts_with("http://[::1]") {
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".to_owned()
    } else {
        format!(
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' {}; frame-ancestors 'none'; base-uri 'none'",
            view.callback_origin
        )
    };
    if let Ok(v) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    if let Some(secret) = view.new_browser_secret {
        let max_age = app.provider.config().limits.pending_ttl;
        if let Ok(v) = HeaderValue::from_str(&format!(
            "{name}={secret}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={max_age}"
        )) {
            h.append(header::SET_COOKIE, v);
        }
    }
    no_store(&mut r);
    r
}

// This is only called with the provider's validated, one-use IPv6 callback.
// The POST itself finishes same-origin; HTML refresh starts a new navigation,
// with a user-clickable fallback. No scripts, third-party content or referrer.
fn ipv6_completion(url: &str) -> Response {
    let target = html_escape(url);
    let mut r = (StatusCode::OK, format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="referrer" content="no-referrer"><meta http-equiv="refresh" content="0;url={target}"><title>Return to AI client</title></head><body><p>Returning to your AI client. <a href="{target}" rel="noreferrer">Continue</a> if the browser does not return automatically.</p></body></html>"#
    )).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    no_store(&mut r);
    r
}

async fn connect_decide(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = app.limited("connect", CONNECT_LIMIT) {
        return r;
    }
    // Defence in depth: the cookie binding below is what authorises; these checks reject foreign contexts early.
    if headers
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes() != b"same-origin")
    {
        return text(StatusCode::FORBIDDEN, "cross-site request refused");
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let origin = origin.to_str().unwrap_or("");
        if origin != app.issuer() && origin != "null" {
            return text(StatusCode::FORBIDDEN, "foreign origin refused");
        }
    }
    let params = match form_params(&headers, &body) {
        Ok(p) => p,
        Err(m) => return text(StatusCode::BAD_REQUEST, m),
    };
    let (Some(request), Some(decision)) = (
        params.get("request").cloned(),
        params.get("decision").map(String::as_str),
    ) else {
        return text(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let approve = match decision {
        "approve" => true,
        "deny" => false,
        _ => return text(StatusCode::BAD_REQUEST, "invalid_request"),
    };
    let browser = cookie_name(&request).and_then(|n| cookie_value(&headers, &n));
    let Some(browser) = browser else {
        return text(
            StatusCode::FORBIDDEN,
            "approval must be made in the browser that opened it",
        );
    };
    match blocking(&app, move |p| p.decide(&request, &browser, approve)).await {
        Ok(redirect) if redirect.url.starts_with("http://[::1]") => ipv6_completion(&redirect.url),
        Ok(redirect) => found(&redirect.url),
        Err(OAuthError::AccessDenied(_)) => text(
            StatusCode::FORBIDDEN,
            "This approval request has expired or belongs to another browser. Start the connection again from your AI client.",
        ),
        Err(e) => oauth_error(&e),
    }
}

// ---------- token and revoke ----------

fn token_json(t: &crate::TokenPair) -> Response {
    json_response(
        StatusCode::OK,
        &json!({
            "access_token": t.access_token,
            "token_type": "Bearer",
            "expires_in": t.expires_in,
            "refresh_token": t.refresh_token,
            "scope": t.scope,
        }),
    )
}

async fn token(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = app.limited("token", TOKEN_LIMIT) {
        return r;
    }
    let p = match form_params(&headers, &body) {
        Ok(p) => p,
        Err(m) => return oauth_error(&OAuthError::InvalidRequest(m)),
    };
    if headers.contains_key(header::AUTHORIZATION)
        || ["client_secret", "client_assertion", "client_assertion_type"]
            .iter()
            .any(|key| p.contains_key(*key))
    {
        return oauth_error(&OAuthError::InvalidClient);
    }

    let missing = OAuthError::InvalidRequest("missing parameter");
    let result = match p.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let (Ok(client_id), Ok(code), Ok(redirect_uri), Ok(code_verifier)) = (
                required(&p, "client_id"),
                required(&p, "code"),
                required(&p, "redirect_uri"),
                required(&p, "code_verifier"),
            ) else {
                return oauth_error(&missing);
            };
            let req = CodeExchange {
                client_id,
                code,
                redirect_uri,
                code_verifier,
                resource: p.get("resource").cloned(),
            };
            blocking(&app, move |pr| pr.exchange_code(&req)).await
        }
        Some("refresh_token") => {
            let (Ok(client_id), Ok(refresh_token)) =
                (required(&p, "client_id"), required(&p, "refresh_token"))
            else {
                return oauth_error(&missing);
            };
            let req = RefreshExchange {
                client_id,
                refresh_token,
                resource: p.get("resource").cloned(),
            };
            blocking(&app, move |pr| pr.exchange_refresh(&req)).await
        }
        Some(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({"error": "unsupported_grant_type"}),
            );
        }
        None => return oauth_error(&missing),
    };
    match result {
        Ok(t) => token_json(&t),
        Err(e) => oauth_error(&e),
    }
}

async fn revoke(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Some(r) = app.limited("revoke", REVOKE_LIMIT) {
        return r;
    }
    let p = match form_params(&headers, &body) {
        Ok(p) => p,
        Err(m) => return oauth_error(&OAuthError::InvalidRequest(m)),
    };
    if headers.contains_key(header::AUTHORIZATION)
        || ["client_secret", "client_assertion", "client_assertion_type"]
            .iter()
            .any(|key| p.contains_key(*key))
    {
        return oauth_error(&OAuthError::InvalidClient);
    }

    let (Ok(client_id), Ok(token)) = (required(&p, "client_id"), required(&p, "token")) else {
        return oauth_error(&OAuthError::InvalidRequest("missing parameter"));
    };
    match blocking(&app, move |pr| pr.revoke(&client_id, &token)).await {
        Ok(ended) => {
            if let Some(subject) = ended {
                let hook = app.on_ended.clone();
                if tokio::task::spawn_blocking(move || hook(&subject))
                    .await
                    .is_err()
                {
                    return oauth_error(&OAuthError::Internal);
                }
            }
            let mut r = StatusCode::OK.into_response();
            no_store(&mut r);
            r
        }
        Err(e) => oauth_error(&e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod cimd_http_tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use base64::Engine;
    use sha2::{Digest, Sha256};
    use tower::ServiceExt;
    const ISS: &str = "https://browser.example.org";
    const RES: &str = "https://browser.example.org/mcp";
    const HOST: &str = "browser.example.org";
    const ID: &str = "https://client.example.org/oauth/metadata.json";
    const REDIRECT: &str = "http://127.0.0.1:52341/oauth/callback";
    const VERIFIER: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    async fn get(router: &Router, path: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header::HOST, HOST)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    async fn post(
        router: &Router,
        path: &str,
        params: &[(&str, &str)],
        cookie: Option<&str>,
    ) -> Response {
        let mut builder = Request::post(path)
            .header(header::HOST, HOST)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(cookie) = cookie {
            builder = builder
                .header("cookie", cookie)
                .header("origin", "null")
                .header("sec-fetch-site", "same-origin");
        }
        let body = serde_urlencoded::to_string(params).unwrap();
        router
            .clone()
            .oneshot(builder.body(Body::from(body)).unwrap())
            .await
            .unwrap()
    }

    fn url(id: &str, redirect: &str, challenge: &str) -> String {
        let q = serde_urlencoded::to_string([
            ("client_id", id),
            ("redirect_uri", redirect),
            ("response_type", "code"),
            ("code_challenge", challenge),
            ("code_challenge_method", "S256"),
            ("state", "fixture"),
            ("resource", RES),
        ])
        .unwrap();
        format!("/authorize?{q}")
    }

    async fn body(response: Response) -> String {
        String::from_utf8(
            to_bytes(response.into_body(), 128 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn metadata_client_authorize_consent_exchange_refresh_and_revoke() {
        let cfg = crate::Config::new(ISS, RES);
        let clock = Arc::new(crate::SystemClock);
        let provider = Arc::new(Provider::open(None, cfg.clone(), clock.clone()).unwrap());
        let registry = CimdRegistry::default();
        let doc = json!({"client_id":ID,"redirect_uris":["http://127.0.0.1:8765/oauth/callback"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"]});
        registry
            .seed_fixture(&cfg, ID, &serde_json::to_vec(&doc).unwrap())
            .unwrap();
        let router = router_with_registry(provider.clone(), clock, Arc::new(|_| {}), registry);
        let challenge =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(VERIFIER));
        let discovery = get(&router, "/.well-known/oauth-authorization-server").await;
        assert_eq!(
            serde_json::from_str::<Value>(&body(discovery).await)
                .unwrap()
                .get("client_id_metadata_document_supported"),
            Some(&Value::Bool(true))
        );
        for (id, redirect) in [
            (ID, "http://127.0.0.1:52341/other"),
            ("https://127.1/doc", REDIRECT),
        ] {
            let r = get(&router, &url(id, redirect, &challenge)).await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST);
            assert!(!r.headers().contains_key(header::LOCATION));
        }
        let r = get(&router, &url(ID, REDIRECT, &challenge)).await;
        assert_eq!(r.status(), StatusCode::FOUND);
        let loc = r.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        let request = loc.strip_prefix("/connect?request=").unwrap();
        let page = get(&router, loc).await;
        assert_eq!(page.status(), StatusCode::OK);
        assert!(
            page.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("http://127.0.0.1:52341;")
        );
        let cookie = page
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let html = body(page).await;
        assert!(html.contains("Client metadata domain: <strong>client.example.org</strong>"));
        assert!(html.contains("does not verify the identity of a local application"));
        let decided = post(
            &router,
            "/connect",
            &[("request", request), ("decision", "approve")],
            Some(&cookie),
        )
        .await;
        assert_eq!(decided.status(), StatusCode::FOUND);
        let location = decided
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let query = location.strip_prefix(&format!("{REDIRECT}?")).unwrap();
        let params: HashMap<String, String> = serde_urlencoded::from_str(query).unwrap();
        assert_eq!(params.get("iss").map(String::as_str), Some(ISS));
        let code = params.get("code").unwrap();
        // Unsupported client authentication must not consume a valid PKCE grant.
        let unsupported = post(
            &router,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", ID),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("resource", RES),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", "invalid-fixture"),
            ],
            None,
        )
        .await;
        assert_eq!(
            serde_json::from_str::<Value>(&body(unsupported).await)
                .unwrap()
                .get("error")
                .and_then(Value::as_str),
            Some("invalid_client")
        );
        let exchange = post(
            &router,
            "/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", ID),
                ("code", code),
                ("redirect_uri", REDIRECT),
                ("code_verifier", VERIFIER),
                ("resource", RES),
            ],
            None,
        )
        .await;
        assert_eq!(exchange.status(), StatusCode::OK);
        let token: Value = serde_json::from_str(&body(exchange).await).unwrap();
        let access = token.get("access_token").unwrap().as_str().unwrap();
        let refresh = token.get("refresh_token").unwrap().as_str().unwrap();
        assert!(provider.verify(access).is_ok());
        let bad_resource = post(
            &router,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", ID),
                ("refresh_token", refresh),
                ("resource", "https://foreign.example.org/mcp"),
            ],
            None,
        )
        .await;
        assert_eq!(bad_resource.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            serde_json::from_str::<Value>(&body(bad_resource).await)
                .unwrap()
                .get("error")
                .and_then(Value::as_str),
            Some("invalid_target")
        );
        let rotated = post(
            &router,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", ID),
                ("refresh_token", refresh),
                ("resource", RES),
            ],
            None,
        )
        .await;
        assert_eq!(rotated.status(), StatusCode::OK);
        let token: Value = serde_json::from_str(&body(rotated).await).unwrap();
        let access = token.get("access_token").unwrap().as_str().unwrap();
        let refresh = token.get("refresh_token").unwrap().as_str().unwrap();
        let revoked = post(
            &router,
            "/revoke",
            &[("client_id", ID), ("token", refresh)],
            None,
        )
        .await;
        assert_eq!(revoked.status(), StatusCode::OK);
        assert!(provider.verify(access).is_err());
    }
}
