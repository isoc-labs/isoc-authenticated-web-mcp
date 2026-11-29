//! File delivery: native MCP content, revision-bound resources and authenticated HTTP bytes.
use super::{CoreError, Service, Subject, safe};
use axum::{
    Extension,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use isoc_core::Retrieved;
use isoc_site::{FileData, MAX_INLINE, SiteError};
use rmcp::{
    ErrorData,
    model::{
        CacheScope, CallToolResult, ContentBlock, ReadResourceResponse, ReadResourceResult,
        Resource, ResourceContents,
    },
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const SCHEME: &str = "isoc-file://resource/";
fn reference(file: &FileData) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(file.url.as_bytes()),
        file.sha256
    )
}
fn decode(reference: &str) -> Option<(String, &str)> {
    if reference.len() > 5600 {
        return None;
    }
    let (encoded, digest) = reference.split_once('.')?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let url = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded).ok()?).ok()?;
    if url.len() > 4096 || URL_SAFE_NO_PAD.encode(url.as_bytes()) != encoded {
        return None;
    }
    Some((url, digest))
}
fn chunk(file: &FileData, offset: usize) -> Option<&[u8]> {
    if offset >= file.bytes.len() {
        return None;
    }
    file.bytes
        .get(offset..offset.saturating_add(MAX_INLINE).min(file.bytes.len()))
}
fn resource_uri(reference: &str, offset: usize, name: &str) -> String {
    format!("{SCHEME}{reference}/{offset}/{name}")
}
fn chunk_filename(file: &FileData, offset: usize) -> String {
    format!("{}.{}.{offset}.bin", file.filename, file.sha256)
}
fn resource_ref(uri: &str) -> Option<(&str, usize, Option<&str>)> {
    let (r, tail) = uri.strip_prefix(SCHEME)?.split_once('/')?;
    let (offset, name) = tail
        .split_once('/')
        .map_or((tail, None), |(o, n)| (o, Some(n)));
    let n: usize = offset.parse().ok()?;
    if n.to_string() != offset
        || name.is_some_and(|s| {
            s.is_empty()
                || s.len() > 240
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
    {
        return None;
    }
    Some((r, n, name))
}
pub(crate) fn tool_result(
    issuer: &str,
    file: &FileData,
    offset: usize,
) -> Result<CallToolResult, ErrorData> {
    let bytes = chunk(file, offset)
        .ok_or_else(|| ErrorData::invalid_params("invalid byte offset", None))?;
    let reference = reference(file);
    let total = file.bytes.len();
    let end = offset + bytes.len();
    let whole = offset == 0 && end == total;
    let raster = matches!(
        file.mime,
        "image/png" | "image/jpeg" | "image/gif" | "image/webp"
    );
    let part_name = if whole {
        file.filename.clone()
    } else {
        chunk_filename(file, offset)
    };
    let uri = resource_uri(&reference, offset, &part_name);
    let metadata = json!({
        "status":"ok", "engine":"http","implementation":"rust","content_kind":"file",
        "url":file.url,"filename":file.filename,"source_filename":file.source_filename,"mime_type":file.mime,"source_content_type":file.source_content_type,"source_etag":file.source_etag,"last_modified":file.last_modified,"total_bytes":total,
        "image_width":file.dimensions.map(|d|d.0),"image_height":file.dimensions.map(|d|d.1),"sha256":file.sha256,"revision":file.sha256,"offset_unit":"bytes","offset":offset,
        "chunk_bytes":bytes.len(),"chunk_sha256":format!("{:x}",Sha256::digest(bytes)),
        "next_offset":(end < total).then_some(end),"truncated":end < total,
        "payload_filename":part_name,"payload_kind":if whole {"complete_file"} else {"byte_chunk"},
        "transfer_complete":whole,"payload_complete":whole,"is_final_chunk":end == total,"chunk_limit_bytes":MAX_INLINE,
        "continuation":(end < total).then(|| json!({"url":file.url,"offset":end,"revision":file.sha256})),
        "resource_uri":uri,"download_url":format!("{issuer}/files/{reference}"),
        "download_authentication":"same_connection_oauth_bearer",
        "untrusted_content":true,
    });
    let mut result = CallToolResult::structured(metadata);
    let resource = Resource::new(uri.clone(), part_name)
        .with_mime_type(if whole {
            file.mime
        } else {
            "application/octet-stream"
        })
        .with_size(bytes.len() as u64)
        .with_description(if whole {
            "Original file"
        } else {
            "Original byte chunk; assemble using offset and verify whole SHA-256"
        });
    result.content.push(ContentBlock::resource_link(resource));
    if whole && raster {
        result
            .content
            .push(ContentBlock::image(STANDARD.encode(bytes), file.mime));
    } else {
        // Never label a partial image as a decodable image. It is an opaque resource chunk.
        result.content.push(ContentBlock::resource(
            ResourceContents::blob(STANDARD.encode(bytes), uri).with_mime_type(if whole {
                file.mime
            } else {
                "application/octet-stream"
            }),
        ));
    }
    Ok(result)
}
async fn get(
    core: &Service,
    subject: &str,
    reference: &str,
    offset: usize,
) -> Result<FileData, CoreError> {
    let (url, digest) = decode(reference).ok_or(CoreError::Site(SiteError::Content))?;
    match core.fetch(subject, &url, offset, Some(digest)).await? {
        Retrieved::File(f) => Ok(*f),
        Retrieved::Json(v)
            if v.get("status").and_then(serde_json::Value::as_str) == Some("login_required") =>
        {
            Err(CoreError::Site(SiteError::LoginRequired))
        }
        Retrieved::Json(_) => Err(CoreError::Site(SiteError::Content)),
    }
}
pub(crate) async fn read(
    core: &Service,
    subject: &str,
    uri: &str,
) -> Result<ReadResourceResponse, ErrorData> {
    let (reference, offset, name) = resource_ref(uri)
        .ok_or_else(|| ErrorData::resource_not_found("invalid resource reference", None))?;
    let file = get(core, subject, reference, offset)
        .await
        .map_err(|e| ErrorData::resource_not_found("resource unavailable", Some(e.result())))?;
    let bytes = chunk(&file, offset)
        .ok_or_else(|| ErrorData::invalid_params("invalid byte offset", None))?;
    let expected_name = if offset == 0 && bytes.len() == file.bytes.len() {
        file.filename.clone()
    } else {
        chunk_filename(&file, offset)
    };
    if name.is_some_and(|n| n != expected_name) {
        return Err(ErrorData::resource_not_found(
            "invalid resource filename",
            None,
        ));
    }
    let mime = if offset == 0 && bytes.len() == file.bytes.len() {
        file.mime
    } else {
        "application/octet-stream"
    };
    let contents =
        ResourceContents::blob(STANDARD.encode(bytes), uri.to_owned()).with_mime_type(mime);
    Ok(ReadResourceResult::new(vec![contents])
        .with_ttl_ms(0)
        .with_cache_scope(CacheScope::Private)
        .into())
}
// Single HTTP byte range only; never trust an upstream partial representation.
fn range(value: Option<&str>, total: usize) -> Option<(usize, usize, bool)> {
    if total == 0 {
        return None;
    }
    let Some(value) = value else {
        return Some((0, total, false));
    };
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    if start.is_empty() {
        let suffix: usize = end.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        return Some((total.saturating_sub(suffix), total, true));
    }
    let start: usize = start.parse().ok()?;
    let end = if end.is_empty() {
        total
    } else {
        end.parse::<usize>().ok()?.saturating_add(1).min(total)
    };
    if start >= end {
        return None;
    }
    Some((start, end, true))
}
fn response_error(error: CoreError) -> Response {
    let status = match error {
        CoreError::Unauthorized
        | CoreError::Site(SiteError::LoginRequired | SiteError::AccessDenied) => {
            StatusCode::FORBIDDEN
        }
        CoreError::UnsupportedSite | CoreError::Site(SiteError::Scope | SiteError::NotFound) => {
            StatusCode::NOT_FOUND
        }
        CoreError::Site(SiteError::Transport) => StatusCode::BAD_GATEWAY,
        CoreError::Site(SiteError::Changed) => StatusCode::CONFLICT,
        CoreError::Busy | CoreError::Site(SiteError::Busy) => StatusCode::TOO_MANY_REQUESTS,
        CoreError::Site(SiteError::Size) => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    };
    let mut response = safe((status, axum::Json(error.result())).into_response());
    if status == StatusCode::TOO_MANY_REQUESTS {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    }
    response
}
pub(crate) async fn download(
    State(core): State<Arc<Service>>,
    Extension(subject): Extension<Subject>,
    Path(reference): Path<String>,
    headers: HeaderMap,
) -> Response {
    let file = match get(&core, &subject.0, &reference, 0).await {
        Ok(f) => f,
        Err(e) => return response_error(e),
    };
    let total = file.bytes.len();
    let value = match headers.get_all(header::RANGE).iter().count() {
        0 => None,
        1 => match headers.get(header::RANGE).and_then(|h| h.to_str().ok()) {
            Some(v) => Some(v),
            None => Some(""),
        },
        _ => Some(""),
    };
    let Some((start, end, partial)) = range(value, total) else {
        return safe(
            (
                StatusCode::RANGE_NOT_SATISFIABLE,
                [(header::CONTENT_RANGE, format!("bytes */{total}"))],
            )
                .into_response(),
        );
    };
    let mime = file.mime;
    let disposition = format!("attachment; filename=\"{}\"", file.filename);
    let digest = file.sha256.clone();
    let data = Bytes::from_owner(file).slice(start..end);
    let mut r = Response::new(Body::from(data));
    *r.status_mut() = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    for (key, value) in [
        (header::CONTENT_TYPE, mime.to_owned()),
        (header::CONTENT_DISPOSITION, disposition),
        (header::CONTENT_LENGTH, (end - start).to_string()),
        (header::ETAG, format!("\"{digest}\"")),
        (header::ACCEPT_RANGES, "bytes".to_owned()),
        (header::HeaderName::from_static("x-content-sha256"), digest),
    ] {
        if let Ok(v) = HeaderValue::from_str(&value) {
            r.headers_mut().insert(key, v);
        }
    }
    if partial && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{total}", end - 1)) {
        r.headers_mut().insert(header::CONTENT_RANGE, v);
    }
    safe(r)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_ranges_and_revision_references() {
        assert_eq!(range(None, 100), Some((0, 100, false)));
        assert_eq!(range(Some("bytes=10-19"), 100), Some((10, 20, true)));
        assert_eq!(range(Some("bytes=-10"), 100), Some((90, 100, true)));
        assert_eq!(range(Some("bytes=90-"), 100), Some((90, 100, true)));
        for invalid in [
            "bytes=100-",
            "bytes=9-3",
            "bytes=1-2,3-4",
            "bytes=-0",
            "items=1-2",
        ] {
            assert_eq!(range(Some(invalid), 100), None);
        }
        let refid = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode("https://docs.example.com/docs/a.png"),
            "a".repeat(64)
        );
        assert!(decode(&refid).is_some());
        assert!(decode(&format!("{refid}/")).is_none());
        assert_eq!(
            resource_ref(&format!("{SCHEME}{refid}/20")),
            Some((refid.as_str(), 20, None))
        );
        assert!(resource_ref(&format!("{SCHEME}{refid}/20/../x")).is_none());
        assert_eq!(
            resource_ref(&resource_uri(&refid, 20, "part.bin")),
            Some((refid.as_str(), 20, Some("part.bin")))
        );
    }
}
