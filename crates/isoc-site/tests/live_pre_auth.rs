#![allow(missing_docs, clippy::unwrap_used)]
use isoc_site::{Session, Site};
#[tokio::test]
#[ignore = "explicit live GET-only check against user-selected authorized login page"]
async fn discovered_get_only() {
    let url = std::env::var("ISOC_LIVE_PROTECTED_URL").unwrap();
    let mut s = Session::new(Site::discovery(&url).unwrap(), None).unwrap();
    let f = s.begin_discovery().await.unwrap();
    assert!(!f.fields.is_empty());
    // No form submission, email challenge or authenticated data access.
}
