//! Encrypted storage for website session material.
//!
//! Every profile is sealed with ChaCha20-Poly1305. The subject (one MCP connection) and the
//! website origin are bound in as associated data, so a profile file copied to another
//! connection or site fails authentication instead of being accepted. File names are digests,
//! files and directories are owner-only, and writes are atomic.
#![allow(clippy::missing_errors_doc)]

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const AAD_PREFIX: &[u8] = b"isoc-store/v1\0";

/// Storage failure. Messages never contain secret material.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Decryption or authentication failed.
    #[error("stored data could not be authenticated")]
    Corrupt,
    /// The key file is unusable.
    #[error("key file invalid")]
    BadKey,
    /// Filesystem error.
    #[error("storage I/O error")]
    Io(#[from] std::io::Error),
}

/// Master key for session storage. Zeroed on drop; never printed.
pub struct StoreKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey(..)")
    }
}

fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut buf = [0_u8; N];
    getrandom::fill(&mut buf)
        .map_err(|_| StoreError::Io(std::io::Error::other("system randomness unavailable")))?;
    Ok(buf)
}

fn private_file(path: &Path) -> Result<fs::File, std::io::Error> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

impl StoreKey {
    /// Load the key file or create it (owner-only) if absent.
    ///
    /// An existing key that is a symlink, is readable by group or others, or has the wrong
    /// size is refused rather than repaired.
    pub fn load_or_create(path: &Path) -> Result<Self, StoreError> {
        match fs::symlink_metadata(path) {
            Ok(_) => Self::load(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = random::<KEY_LEN>()?;
                match private_file(path) {
                    Ok(mut f) => {
                        f.write_all(&key)?;
                        f.sync_all()?;
                        Ok(Self(Zeroizing::new(key)))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Self::load(path),
                    Err(e) => Err(e.into()),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    fn load(path: &Path) -> Result<Self, StoreError> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() || meta.mode() & 0o077 != 0 || meta.len() != KEY_LEN as u64 {
            return Err(StoreError::BadKey);
        }
        let bytes = Zeroizing::new(fs::read(path)?);
        let key: [u8; KEY_LEN] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| StoreError::BadKey)?;
        Ok(Self(Zeroizing::new(key)))
    }

    /// Build a key from raw bytes (tests and key import).
    #[must_use]
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

fn aad(subject: &str, origin: &str) -> Vec<u8> {
    let mut out = AAD_PREFIX.to_vec();
    for part in [subject, origin] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part.as_bytes());
    }
    out
}

/// Encrypt `plaintext` bound to a subject and origin.
pub fn seal(
    key: &StoreKey,
    subject: &str,
    origin: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let nonce_bytes = random::<NONCE_LEN>()?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.0.as_slice()));
    let aad = aad(subject, origin);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| StoreError::Corrupt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt data sealed for exactly this subject and origin.
pub fn open(
    key: &StoreKey,
    subject: &str,
    origin: &str,
    blob: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let (version, rest) = blob.split_first().ok_or(StoreError::Corrupt)?;
    if *version != VERSION {
        return Err(StoreError::Corrupt);
    }
    let (nonce, ct) = rest
        .split_at_checked(NONCE_LEN)
        .ok_or(StoreError::Corrupt)?;
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key.0.as_slice()));
    let aad = aad(subject, origin);
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: &aad })
        .map_err(|_| StoreError::Corrupt)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn digest(tag: &str, value: &str) -> String {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(b"\0");
    h.update(value.as_bytes());
    hex(&h.finalize())
}

/// Directory of encrypted profiles, one file per (subject, origin).
#[derive(Debug)]
pub struct ProfileStore {
    dir: PathBuf,
    key: StoreKey,
}

impl ProfileStore {
    /// Open (creating if needed) a store directory, owner-only.
    pub fn open(dir: &Path, key: StoreKey) -> Result<Self, StoreError> {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            dir: dir.to_owned(),
            key,
        })
    }

    fn path(&self, subject: &str, origin: &str) -> PathBuf {
        self.dir.join(format!(
            "{}-{}.profile",
            digest("subject", subject),
            digest("origin", origin)
        ))
    }

    /// Save a profile atomically.
    pub fn save(&self, subject: &str, origin: &str, data: &[u8]) -> Result<(), StoreError> {
        let blob = seal(&self.key, subject, origin, data)?;
        let target = self.path(subject, origin);
        let tmp = self.dir.join(format!(".{}.tmp", hex(&random::<8>()?)));
        let written = (|| {
            let mut f = private_file(&tmp)?;
            f.write_all(&blob)?;
            f.sync_all()?;
            fs::rename(&tmp, &target)?;
            fs::File::open(&self.dir)?.sync_all()
        })();
        if written.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        written.map_err(StoreError::from)
    }

    /// Load a profile; `None` if absent. A file that fails authentication is an error.
    pub fn load(&self, subject: &str, origin: &str) -> Result<Option<Vec<u8>>, StoreError> {
        match fs::read(self.path(subject, origin)) {
            Ok(blob) => open(&self.key, subject, origin, &blob).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Delete one profile (absent is fine).
    pub fn delete(&self, subject: &str, origin: &str) -> Result<(), StoreError> {
        match fs::remove_file(self.path(subject, origin)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Remove well-formed profile files belonging to no live connection.
    pub fn prune_except(
        &self,
        live: &std::collections::BTreeSet<String>,
    ) -> Result<usize, StoreError> {
        let keep: std::collections::BTreeSet<_> =
            live.iter().map(|s| digest("subject", s)).collect();
        let mut removed = 0;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some((subject, site)) = name
                .strip_suffix(".profile")
                .and_then(|s| s.split_once('-'))
            else {
                continue;
            };
            let valid = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
            if valid(subject)
                && valid(site)
                && !keep.contains(subject)
                && entry.file_type()?.is_file()
            {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Delete every profile of a subject; returns how many were removed.
    pub fn delete_subject(&self, subject: &str) -> Result<usize, StoreError> {
        let prefix = format!("{}-", digest("subject", subject));
        let mut removed = 0;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix) {
                fs::remove_file(entry.path())?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}
