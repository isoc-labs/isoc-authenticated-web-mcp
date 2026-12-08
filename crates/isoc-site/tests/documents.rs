#![allow(missing_docs, clippy::unwrap_used)]
use isoc_site::{Page, Site, SiteError};

fn site() -> Site {
    serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","content_marker":"Private docs","search_index":"madcap"}"#).unwrap()
}

#[test]
fn exact_scope_and_relative_links() {
    let s = site();
    s.validate().unwrap();
    let base = "https://docs.example.com/docs/Data/SearchTopic_Chunk0.js";
    assert_eq!(
        s.document_link(base, "../network.htm#section")
            .unwrap()
            .as_str(),
        "https://docs.example.com/docs/network.htm"
    );
    for href in [
        "https://other.example.com/docs/a.htm",
        "//docs.example.com/docs/a.htm",
        "../../auth/logout",
        "https://docs.example.com/docs/../auth/login",
        "https://docs.example.com/docs/%2fsecret",
    ] {
        assert!(s.document_link(base, href).is_err(), "{href}");
    }
    assert!(s.document("https://docs.example.com/auth/login").is_err());
    assert!(
        s.authentication("https://docs.example.com/docs/home.htm")
            .is_err()
    );
    let mut invalid = s.clone();
    invalid.auth_prefix = "/docs/".to_owned();
    assert!(invalid.validate().is_err());
}
#[test]
fn authenticated_origin_is_independent_of_document_tree() {
    let s = site();
    for path in [
        "/alternate/topic.htm",
        "/older/manual.pdf",
        "/public/guide.htm",
    ] {
        let url = format!("{}{}", s.origin, path);
        assert!(s.document(&url).is_ok(), "{url}");
    }
    assert_eq!(
        s.document_link(
            "https://docs.example.com/docs/home.htm",
            "../alternate/topic.htm"
        )
        .unwrap()
        .as_str(),
        "https://docs.example.com/alternate/topic.htm"
    );
    for path in ["/auth/logout", "/auth", "/%61uth/logout", "/auth/%6cogout"] {
        assert!(
            s.document(&format!("{}{}", s.origin, path)).is_err(),
            "{path}"
        );
    }
    assert!(
        s.document("https://other.example.com/alternate/topic.htm")
            .is_err()
    );
}

#[test]
fn legacy_document_prefix_only_locates_search_index() {
    let s: Site = serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/nested/home.htm","document_prefix":"/docs/","content_marker":"Private docs","search_index":"madcap"}"#).unwrap();
    s.validate().unwrap();
    assert_eq!(
        s.search_asset("Search.js").unwrap().as_str(),
        "https://docs.example.com/docs/Data/Search.js"
    );
    assert!(
        s.document("https://docs.example.com/alternate/topic.htm")
            .is_ok()
    );
    assert!(s.document("https://docs.example.com/auth").is_err());
    let default = site();
    assert_eq!(
        default.search_asset("Search.js").unwrap().as_str(),
        "https://docs.example.com/docs/Data/Search.js"
    );
}

#[test]
fn data_only_extraction() {
    let p = Page::parse("<title>Private docs</title><main>Network &amp; 한글 <a href='a.htm'>Reference</a></main><script>not document content</script><style>not CSS content</style><template>not template content</template>").unwrap();
    assert_eq!(p.title, "Private docs");
    assert!(p.text.contains("Network & 한글 Reference"));
    assert!(!p.text.contains("not "));
    assert_eq!(p.links.first().unwrap().title, "Reference");
    assert!(p.authenticated(&site(), "https://docs.example.com/docs/home.htm"));
}
#[test]
fn login_form_is_not_a_document() {
    let p = Page::parse(
        "<title>Private docs</title><form method='POST'><input type='email' name='email'></form>",
    )
    .unwrap();
    assert!(p.login_form);
    assert!(!p.authenticated(&site(), "https://docs.example.com/docs/home.htm"));
    assert!(
        p.chunk("https://docs.example.com/docs/home.htm", 0, None)
            .is_err()
    );
}
#[test]
fn unicode_pagination_and_changed_document() {
    let text = format!("{}한{}끝", "a".repeat(19999), "b".repeat(20000));
    let p = Page::parse(&text).unwrap();
    let a = p
        .chunk("https://docs.example.com/docs/a.htm", 0, None)
        .unwrap();
    let b = p
        .chunk(&a.url, a.next_offset.unwrap(), Some(&a.revision))
        .unwrap();
    let c = p
        .chunk(&a.url, b.next_offset.unwrap(), Some(&b.revision))
        .unwrap();
    assert!(a.text.ends_with('한'));
    assert_eq!(format!("{}{}{}", a.text, b.text, c.text), text);
    assert_eq!(c.next_offset, None);
    assert_eq!(p.chunk(&a.url, 1, None).unwrap_err(), SiteError::Offset);
    assert_eq!(
        Page::parse("updated document")
            .unwrap()
            .chunk(&a.url, 1, Some(&a.revision))
            .unwrap_err(),
        SiteError::Changed
    );
}

#[test]
fn configured_auth_action_is_not_document() {
    let p=Page::parse("<title>Private docs</title><form method='POST' action='/auth/start'><input name='id'></form>").unwrap();
    assert!(p.requires_login(&site(), "https://docs.example.com/docs/home.htm"));
    assert!(!p.authenticated(&site(), "https://docs.example.com/docs/home.htm"));
}

#[test]
fn document_landmark_removes_chrome_and_preserves_technical_structure() {
    let html = r#"<html><head><title>Manual</title></head><body>
    <header>Account Settings Logout</header><nav>Skip To Main Content</nav>
    <div role="main" id="mc-main-content"><div class="MCBreadcrumbsBox">You are here</div>
    <h1>Sensor setup</h1><p>Use eth<b>0</b> and UDP 4789.</p>
    <ul><li>Keep this warning</li><li>Restart only after validation</li></ul>
    <table><tr><th>Port</th><th>Protocol</th></tr><tr><td>4789</td><td>UDP</td></tr></table>
    <pre>if enabled:
    start()
    # 한국어
</pre><p>Account Settings is a legitimate feature name.</p>
    <script>do not execute</script></div><footer>Version 7.1</footer></body></html>"#;
    let p = Page::parse(html).unwrap();
    assert_eq!(p.title, "Manual");
    assert!(p.text.contains("Sensor setup\nUse eth0 and UDP 4789."));
    assert!(
        p.text
            .contains("- Keep this warning\n- Restart only after validation")
    );
    assert!(p.text.contains("Port\tProtocol\n4789\tUDP"));
    assert!(p.text.contains("if enabled:\n    start()\n    # 한국어"));
    assert!(
        p.text
            .contains("Account Settings is a legitimate feature name.")
    );
    for noise in [
        "Logout",
        "Skip To Main Content",
        "You are here",
        "Version 7.1",
        "do not execute",
    ] {
        assert!(!p.text.contains(noise), "{noise}");
    }
}

#[test]
fn fallback_preserves_multiple_articles_and_login_detection() {
    let p=Page::parse("<nav>Navigation</nav><article><header>First</header><p>One</p></article><article><p>Two</p></article>").unwrap();
    assert!(p.text.contains("First"));
    assert!(p.text.contains("One"));
    assert!(p.text.contains("Two"));
    assert!(!p.text.contains("Navigation"));
    let p=Page::parse("<main>Private docs</main><form method='post' action='/auth/start'><input name='email' type='email'></form>").unwrap();
    assert!(p.requires_login(&site(), "https://docs.example.com/docs/home.htm"));
    assert!(!p.authenticated(&site(), "https://docs.example.com/docs/home.htm"));
}

#[test]
fn site_marker_outside_landmark_and_document_footnote_are_preserved_appropriately() {
    let p = Page::parse("<header>Private docs</header><main><h1>Sensor</h1><pre>line 1<br>    line 2</pre><footer>Technical footnote</footer></main><footer>Global footer</footer>").unwrap();
    assert!(p.authenticated(&site(), "https://docs.example.com/docs/home.htm"));
    assert!(!p.text.contains("Private docs"));
    assert!(!p.text.contains("Global footer"));
    assert!(p.text.contains("Technical footnote"));
    assert!(p.text.contains("line 1\n    line 2"));
}
