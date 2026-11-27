#![allow(missing_docs, clippy::unwrap_used)]
use isoc_site::{Page, Site, SiteError};

fn site() -> Site {
    serde_json::from_str(r#"{"origin":"https://docs.example.com","login_path":"/auth/login","auth_prefix":"/auth/","probe_path":"/docs/home.htm","document_prefix":"/docs/","content_marker":"Private docs","search_index":"madcap"}"#).unwrap()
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
fn data_only_extraction() {
    let p = Page::parse("<title>Private docs</title><main>Network &amp; 한글<a href='a.htm'>Reference</a></main><script>not document content</script><style>not CSS content</style><template>not template content</template>").unwrap();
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
