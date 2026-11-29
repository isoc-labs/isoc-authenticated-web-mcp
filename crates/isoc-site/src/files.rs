//! Bounded, original-byte file retrieval; no decoding or execution of file content.
use crate::{Site, SiteError, extract, selector};
use scraper::Html;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::{Arc, OnceLock},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use url::Url;

/// Maximum source file length.
pub const MAX_FILE: usize = 16 * 1024 * 1024;
/// Maximum binary payload embedded in an MCP response.
pub const MAX_INLINE: usize = 512 * 1024;
const MAX_REFERENCES: usize = 128;
static FILE_READS: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(crate) fn permit() -> Result<OwnedSemaphorePermit, SiteError> {
    FILE_READS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| SiteError::Busy)
}

#[derive(Clone, Debug, Serialize)]
/// A discovered in-scope file reference, not a downloaded file.
pub struct Asset {
    /// Original resolved URL.
    pub url: String,
    /// Image or attachment.
    pub kind: &'static str,
    /// Alternative text or link caption.
    pub title: String,
}
/// Original bytes with their verified media type.
pub struct FileData {
    /// Original response bytes (no conversion).
    pub bytes: Vec<u8>,
    /// Final source URL.
    pub url: String,
    /// Sanitized download filename.
    pub filename: String,
    /// Media type.
    pub mime: &'static str,
    /// Filename advertised by the source, before download-name sanitization.
    pub source_filename: String,
    /// Original Content-Type header (bounded).
    pub source_content_type: String,
    /// Source ETag, if present.
    pub source_etag: Option<String>,
    /// Source Last-Modified value, if present.
    pub last_modified: Option<String>,
    /// Original raster pixel dimensions, when the header provides them.
    pub dimensions: Option<(u32, u32)>,
    /// Digest of exactly the returned bytes.
    pub sha256: String,
    _permit: OwnedSemaphorePermit,
}
impl AsRef<[u8]> for FileData {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
fn path_extension(path: &str) -> Option<&'static str> {
    match path.rsplit('.').next()?.to_ascii_lowercase().as_str() {
        "png" => Some("image/png"),
        "jpg" | "jpeg" => Some("image/jpeg"),
        "gif" => Some("image/gif"),
        "webp" => Some("image/webp"),
        "svg" => Some("image/svg+xml"),
        "pdf" => Some("application/pdf"),
        "zip" => Some("application/zip"),
        "docx" => Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "pptx" => Some("application/vnd.openxmlformats-officedocument.presentationml.presentation"),
        "xlsx" => Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        _ => None,
    }
}
fn canonical_mime(mime: &str) -> Option<&'static str> {
    match mime {
        "image/png" => Some("image/png"),
        "image/jpeg" => Some("image/jpeg"),
        "image/gif" => Some("image/gif"),
        "image/webp" => Some("image/webp"),
        "image/svg+xml" => Some("image/svg+xml"),
        "application/pdf" => Some("application/pdf"),
        "application/zip" => Some("application/zip"),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => {
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
        }
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => {
            Some("application/vnd.openxmlformats-officedocument.presentationml.presentation")
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => {
            Some("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        }
        _ => None,
    }
}
fn disposition_filename(disposition: Option<&str>) -> Option<String> {
    let mut basic = None;
    let mut extended = None;
    for field in disposition?.split(';').skip(1) {
        if let Some((key, value)) = field.trim().split_once('=') {
            if key.eq_ignore_ascii_case("filename") {
                basic = Some(value.trim_matches('"').to_owned());
            } else if key.eq_ignore_ascii_case("filename*")
                && let Some((encoding, rest)) = value.split_once("'")
                && encoding.eq_ignore_ascii_case("utf-8")
                && let Some((_, encoded)) = rest.split_once("'")
                && let Ok(decoded) = percent_encoding::percent_decode_str(encoded).decode_utf8()
            {
                extended = Some(decoded.into_owned());
            }
        }
    }
    extended
        .or(basic)
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(512)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
}
pub(crate) fn media_type(
    header: &str,
    url: &Url,
    disposition: Option<&str>,
) -> Result<&'static str, SiteError> {
    let mime = header
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if mime == "application/octet-stream" {
        return path_extension(url.path())
            .or_else(|| disposition_filename(disposition).and_then(|name| path_extension(&name)))
            .ok_or(SiteError::Content);
    }
    canonical_mime(&mime).ok_or(SiteError::Content)
}
fn signature(mime: &str, bytes: &[u8]) -> bool {
    match mime {
        "image/png" => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => bytes.starts_with(b"\xff\xd8\xff"),
        "image/gif" => bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a"),
        "image/webp" => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        "application/pdf" => bytes.starts_with(b"%PDF-"),
        "image/svg+xml" => std::str::from_utf8(bytes).is_ok_and(|s| {
            let s = s.trim_start_matches('\u{feff}').trim_start();
            let s = if s.starts_with("<?xml") {
                s.split_once("?>").map_or("", |(_, rest)| rest.trim_start())
            } else {
                s
            };
            let mut s = s;
            for _ in 0..8 {
                if let Some(rest) = s.strip_prefix("<!--") {
                    s = rest
                        .split_once("-->")
                        .map_or("", |(_, tail)| tail.trim_start());
                } else {
                    break;
                }
            }
            s.strip_prefix("<svg")
                .is_some_and(|rest| rest.starts_with([' ', '\n', '\r', '\t', '>']))
        }),
        _ => bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06"),
    }
}
// Read intrinsic raster dimensions without decoding, resizing or rewriting the payload.
fn dimensions(mime: &str, bytes: &[u8]) -> Option<(u32, u32)> {
    fn be16(b: &[u8]) -> Option<u32> {
        Some(u32::from(u16::from_be_bytes(b.try_into().ok()?)))
    }
    fn le16(b: &[u8]) -> Option<u32> {
        Some(u32::from(u16::from_le_bytes(b.try_into().ok()?)))
    }
    fn be32(b: &[u8]) -> Option<u32> {
        Some(u32::from_be_bytes(b.try_into().ok()?))
    }
    fn le24(b: &[u8]) -> Option<u32> {
        let [a, b, c] = <[u8; 3]>::try_from(b).ok()?;
        Some(u32::from(a) | (u32::from(b) << 8) | (u32::from(c) << 16))
    }
    let size = match mime {
        "image/png" if bytes.get(12..16) == Some(b"IHDR") => {
            (be32(bytes.get(16..20)?)?, be32(bytes.get(20..24)?)?)
        }
        "image/gif" => (le16(bytes.get(6..8)?)?, le16(bytes.get(8..10)?)?),
        "image/webp" => match bytes.get(12..16)? {
            b"VP8X" => (le24(bytes.get(24..27)?)? + 1, le24(bytes.get(27..30)?)? + 1),
            b"VP8L" if bytes.get(20) == Some(&0x2f) => {
                let bits = u32::from_le_bytes(bytes.get(21..25)?.try_into().ok()?);
                ((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1)
            }
            b"VP8 " if bytes.get(23..26) == Some(b"\x9d\x01\x2a") => (
                le16(bytes.get(26..28)?)? & 0x3fff,
                le16(bytes.get(28..30)?)? & 0x3fff,
            ),
            _ => return None,
        },
        "image/jpeg" => {
            let mut i = 2;
            loop {
                if bytes.get(i) != Some(&0xff) {
                    return None;
                }
                while bytes.get(i) == Some(&0xff) {
                    i += 1;
                }
                let marker = *bytes.get(i)?;
                i += 1;
                if matches!(marker, 0xd9 | 0xda) {
                    return None;
                }
                if matches!(marker, 0x01 | 0xd0..=0xd8) {
                    continue;
                }
                let len = usize::try_from(be16(bytes.get(i..i + 2)?)?).ok()?;
                if len < 2 || i.checked_add(len)? > bytes.len() {
                    return None;
                }
                if matches!(marker,0xc0..=0xc3|0xc5..=0xc7|0xc9..=0xcb|0xcd..=0xcf) && len >= 7 {
                    break (
                        be16(bytes.get(i + 5..i + 7)?)?,
                        be16(bytes.get(i + 3..i + 5)?)?,
                    );
                }
                i += len;
            }
        }
        _ => return None,
    };
    (size.0 > 0 && size.1 > 0).then_some(size)
}
fn extension(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/gif" => "gif",
        "image/webp" => "webp",
        "image/svg+xml" => "svg",
        "application/pdf" => "pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => "docx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation" => "pptx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" => "xlsx",
        _ => "zip",
    }
}
impl FileData {
    pub(crate) fn source_metadata(
        &mut self,
        content_type: &str,
        disposition: Option<&str>,
        etag: Option<&str>,
        modified: Option<&str>,
    ) {
        fn clean(value: &str) -> String {
            value
                .chars()
                .filter(|c| !c.is_control())
                .take(512)
                .collect()
        }
        self.source_content_type = clean(content_type);
        self.source_etag = etag.map(clean);
        self.last_modified = modified.map(clean);
        if let Some(name) = disposition_filename(disposition) {
            self.source_filename = name;
        }
        // Keep the original Unicode name as metadata; the HTTP header gets a safe ASCII basename.
        let base = self
            .source_filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("download");
        let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
        let stem: String = stem
            .chars()
            .take(100)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let stem = if stem.is_empty() { "download" } else { &stem };
        self.filename = format!("{stem}.{}", extension(self.mime));
    }
    pub(crate) fn checked(
        url: &Url,
        mime: &'static str,
        bytes: Vec<u8>,
        guard: OwnedSemaphorePermit,
    ) -> Result<Self, SiteError> {
        if bytes.len() > MAX_FILE {
            return Err(SiteError::Size);
        }
        if !signature(mime, &bytes) {
            return Err(SiteError::Content);
        }
        let raw = url
            .path_segments()
            .and_then(Iterator::last)
            .unwrap_or("download");
        let stem = raw.rsplit_once('.').map_or(raw, |(s, _)| s);
        let stem: String = stem
            .chars()
            .take(100)
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let stem = if stem.is_empty() { "download" } else { &stem };
        Ok(Self {
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            filename: format!("{stem}.{}", extension(mime)),
            source_filename: percent_encoding::percent_decode_str(raw)
                .decode_utf8_lossy()
                .chars()
                .take(512)
                .collect(),
            source_content_type: mime.to_owned(),
            source_etag: None,
            last_modified: None,
            dimensions: dimensions(mime, &bytes),
            url: url.to_string(),
            mime,
            bytes,
            _permit: guard,
        })
    }
}
/// Find candidate file URLs in the document body without requesting them.
pub(crate) fn references(
    html: &Html,
    site: &Site,
    base: &str,
) -> Result<(Vec<Asset>, bool), SiteError> {
    let root = extract::content_root(html)?;
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut budget = 64 * 1024;
    for e in root.select(&selector(
        "img[src], img[data-src], img[data-original], img[data-lazy-src], img[srcset], picture source[srcset], a[href], object[data], embed[src]",
    )?) {
        if e.ancestors().filter_map(scraper::ElementRef::wrap).any(|a| extract::chrome(a.value())) { continue; }
        let v = e.value();
        let image = matches!(v.name(), "img" | "source");
        let label: String = v
            .attr("alt")
            .map(str::to_owned)
            .unwrap_or_else(|| e.text().collect::<Vec<_>>().join(" "))
            .chars()
            .take(300)
            .collect();
        // srcset descriptors are not URLs; include each ordinary candidate, preserving source bytes.
        let mut targets: Vec<&str> = ["data-original", "data-src", "data-lazy-src", "href", "src", "data"]
            .into_iter()
            .filter_map(|a| v.attr(a))
            .collect();
        if let Some(set) = v.attr("srcset").filter(|s| !s.contains("data:")) {
            targets.extend(
                set.split(',')
                    .take(32)
                    .filter_map(|s| s.split_whitespace().next()),
            );
        }
        for raw in targets {
            if raw.is_empty() || raw.starts_with('#') || raw.len() > 4096 || raw.starts_with("data:") {
                continue;
            }
            let Ok(url) = site.document_link(base, raw) else {
                continue;
            };
            // MadCap UI disclosure controls are not document images. Keep actual GIFs.
            let path = url.path().to_ascii_lowercase();
            if image && path.contains("/skins/") && path.ends_with("/transparent.gif") {
                continue;
            }
            let mime = path_extension(url.path());
            if !image && mime.is_none() && v.attr("download").is_none() && !v.attr("type").is_some_and(|m| canonical_mime(m).is_some()) {
                continue;
            }
            let kind = if image || mime.is_some_and(|m| m.starts_with("image/")) {
                "image"
            } else {
                "attachment"
            };
            if !seen.insert(url.to_string()) {
                continue;
            }
            let size = url.as_str().len() + label.len();
            if found.len() == MAX_REFERENCES || size > budget {
                return Ok((found, true));
            }
            budget -= size;
            found.push(Asset {
                url: url.to_string(),
                kind,
                title: label.clone(),
            });
        }
    }
    Ok((found, false))
}
