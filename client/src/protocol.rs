use std::collections::BTreeMap;

use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::verify::looks_like_html;
#[cfg(any(feature = "ureq", feature = "reqwest"))]
use crate::verify::verify_index_response_security;
use crate::{
    HEADER_LEGACY_MISARIN_REVISION, HEADER_LEGACY_MISARIN_SIGNATURE, HEADER_PLUGIN_REVISION,
    HEADER_PLUGIN_SIGNATURE,
};

/// File entry in `v1/bootstrap.json` and `v1/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapFileEntry {
    pub size: u64,
    pub sha256: String,
}

/// Inlined icon entry in `v1/bootstrap.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapIconEntry {
    pub path: String,
    pub mime: String,
    pub base64: String,
}

/// Payload returned by `{mirror}/{app_id}/v1/bootstrap.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapPayload<T = serde_json::Value> {
    pub version: u32,
    #[serde(default)]
    pub app: Option<String>,
    pub revision: String,
    #[serde(default)]
    pub synced_at: String,
    pub index: T,
    #[serde(default)]
    pub icons: BTreeMap<String, BootstrapIconEntry>,
    #[serde(default)]
    pub files: BTreeMap<String, BootstrapFileEntry>,
}

/// Payload returned by `{mirror}/{app_id}/v1/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPayload {
    pub version: u32,
    #[serde(default)]
    pub app: Option<String>,
    pub revision: String,
    pub synced_at: String,
    #[serde(default)]
    pub files: BTreeMap<String, BootstrapFileEntry>,
}

/// Trusted file hash map derived from a verified bootstrap or manifest response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedFileHashes {
    files: BTreeMap<String, BootstrapFileEntry>,
}

impl TrustedFileHashes {
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }

    /// Construct from a raw map, normalizing keys and dropping unsafe paths.
    pub fn from_map(map: BTreeMap<String, BootstrapFileEntry>) -> Self {
        let mut normalized = BTreeMap::new();
        for (raw_path, entry) in map {
            if let Some(clean_path) = normalize_relative_path(&raw_path) {
                normalized.insert(clean_path, entry);
            }
        }
        Self { files: normalized }
    }

    /// Look up the trusted SHA-256 hex digest for `rel_path`.
    /// Automatically normalizes leading `./` and `/` segments.
    pub fn lookup_sha256(&self, rel_path: &str) -> Option<&str> {
        let clean = normalize_relative_path(rel_path)?;
        self.files
            .get(&clean)
            .map(|entry| entry.sha256.trim())
            .filter(|hash| !hash.is_empty())
    }

    /// Look up the full file entry for `rel_path`.
    pub fn lookup(&self, rel_path: &str) -> Option<&BootstrapFileEntry> {
        let clean = normalize_relative_path(rel_path)?;
        self.files.get(&clean)
    }

    /// Return `true` if `rel_path` exists in the trusted file table.
    pub fn has_file(&self, rel_path: &str) -> bool {
        normalize_relative_path(rel_path)
            .map(|clean| self.files.contains_key(&clean))
            .unwrap_or(false)
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn entries(&self) -> &BTreeMap<String, BootstrapFileEntry> {
        &self.files
    }
}

impl From<BTreeMap<String, BootstrapFileEntry>> for TrustedFileHashes {
    fn from(value: BTreeMap<String, BootstrapFileEntry>) -> Self {
        Self::from_map(value)
    }
}

/// Decoded inline icon bytes extracted from `BootstrapPayload::icons`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedIcon {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

/// Safely decode base64 inline icons, skipping malformed, oversized, or HTML payloads.
pub fn decode_inline_icons(
    icons: &BTreeMap<String, BootstrapIconEntry>,
    max_icon_bytes: usize,
) -> BTreeMap<String, DecodedIcon> {
    let mut decoded = BTreeMap::new();
    if max_icon_bytes == 0 {
        return decoded;
    }

    // Upper bound on valid base64 length for `max_icon_bytes` raw bytes.
    let max_b64_len = max_icon_bytes
        .saturating_div(3)
        .saturating_add(2)
        .saturating_mul(4);

    for (key, entry) in icons {
        let Some(clean_path) = normalize_relative_path(&entry.path) else {
            continue;
        };
        let trimmed_b64 = entry.base64.trim();
        if trimmed_b64.is_empty() || trimmed_b64.len() > max_b64_len {
            continue;
        }
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(trimmed_b64) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > max_icon_bytes || looks_like_html(&bytes) {
            continue;
        }
        decoded.insert(
            key.clone(),
            DecodedIcon {
                path: clean_path,
                mime: entry.mime.trim().to_string(),
                bytes,
            },
        );
    }

    decoded
}

/// Extract signature header value: prefers `x-plugin-signature`, falls back to `x-misarin-signature`.
pub fn extract_signature_header<'a, F>(mut lookup: F) -> Option<&'a str>
where
    F: FnMut(&str) -> Option<&'a str>,
{
    lookup(HEADER_PLUGIN_SIGNATURE)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup(HEADER_LEGACY_MISARIN_SIGNATURE)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

/// Extract revision header value: prefers `x-plugin-revision`, falls back to `x-misarin-revision`.
pub fn extract_revision_header<'a, F>(mut lookup: F) -> Option<&'a str>
where
    F: FnMut(&str) -> Option<&'a str>,
{
    lookup(HEADER_PLUGIN_REVISION)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            lookup(HEADER_LEGACY_MISARIN_REVISION)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

/// Loaded index metadata and payload returned by HTTP mirror transports.
#[derive(Debug, Clone)]
pub struct LoadedIndex {
    pub base_url: String,
    pub index_json: String,
    pub revision: Option<String>,
    pub etag: Option<String>,
    pub icons: BTreeMap<String, BootstrapIconEntry>,
    pub files: TrustedFileHashes,
    pub from_bootstrap: bool,
    pub verified_signature: bool,
}

/// Outcome of fetching a store index with conditional `If-None-Match` support.
#[derive(Debug, Clone)]
pub enum IndexFetchResult {
    NotModified {
        base_url: String,
        etag: Option<String>,
    },
    Loaded(LoadedIndex),
}

/// Normalize a repository-relative path, stripping leading `./` and `/`,
/// and rejecting `..` path traversal, backslashes, NUL bytes, or encoded traversal.
pub(crate) fn normalize_relative_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.contains("://")
    {
        return None;
    }

    // Reject percent-encoded traversal or path separators.
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return None;
    }

    let mut segments = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        if segments.is_empty() && seg.contains(':') {
            return None;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return None;
    }
    Some(segments.join("/"))
}

/// Shared response security verification + JSON/bootstrap parsing used by sync and async transports.
#[cfg(any(feature = "ureq", feature = "reqwest"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_and_parse_index_response(
    app_id: &str,
    request_url: &str,
    base_url: &str,
    is_bootstrap: bool,
    content_type: Option<&str>,
    signature_hex: Option<&str>,
    revision_header: Option<&str>,
    etag: Option<String>,
    body: &[u8],
    verifying_key_hex: &str,
    allowed_http_prefixes: &[String],
) -> Result<LoadedIndex, String> {
    verify_index_response_security(
        request_url,
        content_type,
        body,
        signature_hex,
        verifying_key_hex,
        allowed_http_prefixes,
    )?;

    let verified_signature = signature_hex
        .map(str::trim)
        .is_some_and(|sig| !sig.is_empty());

    if is_bootstrap {
        let payload: BootstrapPayload<serde_json::Value> = serde_json::from_slice(body)
            .map_err(|e| format!("invalid bootstrap JSON from {request_url}: {e}"))?;

        if let Some(ref payload_app) = payload.app {
            let trimmed_app = payload_app.trim();
            if !trimmed_app.is_empty() && trimmed_app != app_id {
                return Err(format!(
                    "bootstrap payload app mismatch from {request_url}: expected '{app_id}', got '{trimmed_app}'"
                ));
            }
        }

        let index_json = serde_json::to_string(&payload.index)
            .map_err(|e| format!("failed to serialize bootstrap index from {request_url}: {e}"))?;
        let revision = if !payload.revision.trim().is_empty() {
            Some(payload.revision)
        } else {
            revision_header.map(|s| s.to_string())
        };

        Ok(LoadedIndex {
            base_url: base_url.to_string(),
            index_json,
            revision,
            etag,
            icons: payload.icons,
            files: TrustedFileHashes::from_map(payload.files),
            from_bootstrap: true,
            verified_signature,
        })
    } else {
        let index_json = std::str::from_utf8(body)
            .map_err(|e| format!("index response from {request_url} is not valid UTF-8: {e}"))?
            .to_string();
        let _: serde_json::Value = serde_json::from_str(&index_json)
            .map_err(|e| format!("index response from {request_url} is not valid JSON: {e}"))?;

        Ok(LoadedIndex {
            base_url: base_url.to_string(),
            index_json,
            revision: revision_header.map(|s| s.to_string()),
            etag,
            icons: BTreeMap::new(),
            files: TrustedFileHashes::new(),
            from_bootstrap: false,
            verified_signature,
        })
    }
}
