#![allow(missing_docs, clippy::unwrap_used)]
use isoc_site::{Session, Site};
#[tokio::test]
#[ignore = "explicit live GET-only check against authorized public login page"]
async fn stellar_get_only() {
    let sites: Vec<Site> =
        serde_json::from_str(include_str!("../../../config/sites.example.json")).unwrap();
    let s = Session::new(sites.first().unwrap().clone(), None).unwrap();
    assert!(!s.probe().await.unwrap());
    let f = s.begin().await.unwrap();
    assert!(f.fields.iter().any(|f| f.kind == "email"));
    // No form submission, email challenge or authenticated data access.
}
