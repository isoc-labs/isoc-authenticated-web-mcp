//! Encrypted storage behaviour.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    missing_docs
)]

use isoc_store::{ProfileStore, StoreError, StoreKey, open, seal};
use std::fs;
use std::os::unix::fs::PermissionsExt;

const O: &str = "https://docs.example.com";

fn key(n: u8) -> StoreKey {
    StoreKey::from_bytes([n; 32])
}

#[test]
fn seal_open_roundtrip_and_fresh_nonce() {
    let a = seal(&key(1), "subj", O, b"cookie=secret").unwrap();
    let b = seal(&key(1), "subj", O, b"cookie=secret").unwrap();
    assert_ne!(a, b, "nonce must differ per seal");
    assert_eq!(open(&key(1), "subj", O, &a).unwrap(), b"cookie=secret");
    assert!(!a.windows(6).any(|w| w == b"secret"));
}

#[test]
fn wrong_key_subject_origin_or_tamper_is_rejected() {
    let blob = seal(&key(1), "subj", O, b"x").unwrap();
    assert!(matches!(
        open(&key(2), "subj", O, &blob),
        Err(StoreError::Corrupt)
    ));
    assert!(matches!(
        open(&key(1), "other", O, &blob),
        Err(StoreError::Corrupt)
    ));
    assert!(matches!(
        open(&key(1), "subj", "https://evil.example.com", &blob),
        Err(StoreError::Corrupt)
    ));
    for i in 0..blob.len() {
        let mut t = blob.clone();
        t[i] ^= 1;
        assert!(open(&key(1), "subj", O, &t).is_err(), "flip at {i}");
    }
    assert!(open(&key(1), "subj", O, &blob[..blob.len() - 1]).is_err());
    assert!(open(&key(1), "subj", O, &[]).is_err());
}

#[test]
fn subject_and_origin_cannot_be_shifted_across_the_boundary() {
    let blob = seal(&key(1), "ab", "c", b"x").unwrap();
    assert!(open(&key(1), "a", "bc", &blob).is_err());
}

#[test]
fn key_file_is_created_private_and_reloaded() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("profile.key");
    let k1 = StoreKey::load_or_create(&p).unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let blob = seal(&k1, "s", O, b"v").unwrap();
    let k2 = StoreKey::load_or_create(&p).unwrap();
    assert_eq!(open(&k2, "s", O, &blob).unwrap(), b"v");
    assert_eq!(format!("{k1:?}"), "StoreKey(..)");
}

#[test]
fn unsafe_or_damaged_key_files_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("profile.key");
    StoreKey::load_or_create(&p).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        StoreKey::load_or_create(&p),
        Err(StoreError::BadKey)
    ));
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&p, b"short").unwrap();
    assert!(matches!(
        StoreKey::load_or_create(&p),
        Err(StoreError::BadKey)
    ));
}

#[test]
fn profile_store_roundtrip_hides_plaintext_and_names() {
    let d = tempfile::tempdir().unwrap();
    let s = ProfileStore::open(d.path(), key(7)).unwrap();
    assert_eq!(s.load("alice-subject", O).unwrap(), None);
    s.save("alice-subject", O, b"session=TOPSECRET").unwrap();
    assert_eq!(
        s.load("alice-subject", O).unwrap().unwrap(),
        b"session=TOPSECRET"
    );
    let files: Vec<_> = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap())
        .collect();
    assert_eq!(files.len(), 1, "no temp files left behind");
    let name = files[0].file_name().into_string().unwrap();
    assert!(
        !name.contains("alice") && !name.contains("example"),
        "{name}"
    );
    assert_eq!(
        files[0].metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    let raw = fs::read(files[0].path()).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"TOPSECRET"));
}

#[test]
fn profile_files_cannot_be_moved_between_subjects_or_sites() {
    let d = tempfile::tempdir().unwrap();
    let s = ProfileStore::open(d.path(), key(7)).unwrap();
    s.save("alice", O, b"alice-cookie").unwrap();
    let src = fs::read_dir(d.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    s.save("bob", O, b"bob-cookie").unwrap();
    let bob = fs::read_dir(d.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| *p != src)
        .unwrap();
    fs::copy(&src, &bob).unwrap();
    assert!(
        s.load("bob", O).is_err(),
        "alice's file under bob's name must not open"
    );
    s.save("alice", "https://other.example.com", b"x").unwrap();
}

#[test]
fn delete_and_delete_subject_are_precise() {
    let d = tempfile::tempdir().unwrap();
    let s = ProfileStore::open(d.path(), key(7)).unwrap();
    let o2 = "https://other.example.com";
    s.save("a", O, b"1").unwrap();
    s.save("a", o2, b"2").unwrap();
    s.save("b", O, b"3").unwrap();
    s.delete("a", O).unwrap();
    s.delete("a", O).unwrap();
    assert_eq!(s.load("a", O).unwrap(), None);
    assert_eq!(s.load("a", o2).unwrap().unwrap(), b"2");
    assert_eq!(s.delete_subject("a").unwrap(), 1);
    assert_eq!(s.load("a", o2).unwrap(), None);
    assert_eq!(s.load("b", O).unwrap().unwrap(), b"3");
}

#[test]
fn save_overwrites() {
    let d = tempfile::tempdir().unwrap();
    let s = ProfileStore::open(d.path(), key(7)).unwrap();
    s.save("a", O, b"old").unwrap();
    s.save("a", O, b"new").unwrap();
    assert_eq!(s.load("a", O).unwrap().unwrap(), b"new");
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 1);
}
