use std::io::Read;
use std::time::Duration;

use crate::protocol::{
    IndexFetchResult, LoadedIndex, TrustedFileHashes, extract_revision_header,
    extract_signature_header, verify_and_parse_index_response,
};
use crate::verify::{
    is_allowed_http_url, is_html_content_type, looks_like_html, verify_sha256,
};
use crate::{
    AppMirrorSpec, StoreOrigin, ensure_trailing_slash, is_http_scheme, join_base_and_rel,
    ordered_origins, parent_base_url, record_preferred_origin,
};

const DEFAULT_INDEX_MAX_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 20;

/// Synchronous mirror client backed by `ureq` v3.
///
/// The host crate controls TLS backend features on `ureq`.
#[derive(Clone)]
pub struct UreqMirrorClient {
    spec: AppMirrorSpec,
    agent: ureq::Agent,
}

impl UreqMirrorClient {
    /// Construct a client with a default `ureq::Agent` (20s global timeout).
    pub fn new(spec: AppMirrorSpec) -> Self {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(DEFAULT_TIMEOUT_SECS)))
            .http_status_as_error(false)
            .build()
            .into();
        Self { spec, agent }
    }

    /// Construct a client reusing a caller-configured `ureq::Agent`.
    pub fn with_agent(spec: AppMirrorSpec, agent: ureq::Agent) -> Self {
        Self { spec, agent }
    }

    pub fn spec(&self) -> &AppMirrorSpec {
        &self.spec
    }

    pub fn agent(&self) -> &ureq::Agent {
        &self.agent
    }

    /// Fetch the plugin store index across `origins` in sticky preferred order.
    ///
    /// For origins with `supports_bootstrap == true`, tries `v1/bootstrap.json` first and
    /// falls back to `plugins.json` on HTTP 404. Supports conditional `If-None-Match` (304)
    /// and enforces Ed25519 / HTML / HTTP allowlist checks.
    pub fn fetch_index(
        &self,
        origins: &[StoreOrigin],
        cached_etag: Option<&str>,
    ) -> Result<IndexFetchResult, String> {
        let ordered = ordered_origins(&self.spec.app_id, origins);
        if ordered.is_empty() {
            return Err("no store origins configured".to_string());
        }

        let allowed_http = self.spec.allowed_http_prefixes();
        let mut errors = Vec::new();

        for origin in &ordered {
            let base = ensure_trailing_slash(&origin.base_url);
            if base.is_empty() {
                continue;
            }

            let attempts: &[(&str, bool)] = if origin.supports_bootstrap {
                &[("v1/bootstrap.json", true), ("plugins.json", false)]
            } else {
                &[("plugins.json", false)]
            };

            for &(rel, is_bootstrap) in attempts {
                let url = join_base_and_rel(&base, rel);
                match self.fetch_single_index(
                    &url,
                    &base,
                    is_bootstrap,
                    cached_etag,
                    &allowed_http,
                ) {
                    Ok(SingleIndexOutcome::NotModified { etag }) => {
                        record_preferred_origin(&self.spec.app_id, &base, origins);
                        return Ok(IndexFetchResult::NotModified {
                            base_url: base,
                            etag,
                        });
                    }
                    Ok(SingleIndexOutcome::Loaded(loaded)) => {
                        record_preferred_origin(&self.spec.app_id, &base, origins);
                        return Ok(IndexFetchResult::Loaded(loaded));
                    }
                    Ok(SingleIndexOutcome::BootstrapNotFound) => {
                        // 404 on v1/bootstrap.json -> fall back to plugins.json on same origin.
                        continue;
                    }
                    Err(err) => {
                        errors.push(format!("{url}: {err}"));
                        // Non-404 failure on this origin: move to next origin.
                        break;
                    }
                }
            }
        }

        Err(format!(
            "all store index origins failed: {}",
            errors.join("; ")
        ))
    }

    /// Fetch an asset relative to the repository across `origins`.
    ///
    /// Security rule: plaintext `http://` candidates are ONLY attempted when an expected
    /// SHA-256 digest is available (from `explicit_sha256` or `trusted_files`). Otherwise
    /// HTTP candidates are automatically skipped and only HTTPS candidates are used.
    pub fn fetch_asset(
        &self,
        origins: &[StoreOrigin],
        rel_path: &str,
        trusted_files: Option<&TrustedFileHashes>,
        explicit_sha256: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        let normalized_rel = self
            .spec
            .resolve_relative_path(rel_path)
            .ok_or_else(|| format!("invalid or disallowed relative asset path: {rel_path}"))?;

        let expected_sha256 = explicit_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| trusted_files.and_then(|files| files.lookup_sha256(&normalized_rel)));

        let allow_http = expected_sha256.is_some();
        let allowed_http = self.spec.allowed_http_prefixes();
        let candidates: Vec<String> = self
            .spec
            .asset_candidates_for_origins(origins, &normalized_rel, allow_http)
            .into_iter()
            .filter(|url| !is_http_scheme(url) || is_allowed_http_url(url, &allowed_http))
            .collect();

        if candidates.is_empty() {
            return Err(format!(
                "no eligible origins for asset '{normalized_rel}' (allow_http={allow_http})"
            ));
        }

        let lower_rel = normalized_rel.to_ascii_lowercase();
        let expect_html = lower_rel.ends_with(".html") || lower_rel.ends_with(".htm");
        let mut errors = Vec::new();

        for url in &candidates {
            match self.fetch_single_asset(url, expected_sha256, max_bytes, expect_html) {
                Ok(bytes) => {
                    record_preferred_origin(&self.spec.app_id, url, origins);
                    return Ok(bytes);
                }
                Err(err) => {
                    errors.push(format!("{url}: {err}"));
                }
            }
        }

        Err(format!(
            "failed to download asset '{normalized_rel}' from all origins: {}",
            errors.join("; ")
        ))
    }

    /// Fetch from an optional third-party/custom index URL (e.g. from an environment override),
    /// falling back to `fallback_origins` if `custom_url` is unset or fails.
    pub fn fetch_url_with_fallback(
        &self,
        custom_url: Option<&str>,
        fallback_origins: &[StoreOrigin],
        cached_etag: Option<&str>,
    ) -> Result<IndexFetchResult, String> {
        let Some(raw_custom) = custom_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.fetch_index(fallback_origins, cached_etag);
        };

        let base = parent_base_url(raw_custom);
        let path_no_query = raw_custom.split(['?', '#']).next().unwrap_or(raw_custom);
        let is_bootstrap = path_no_query
            .to_ascii_lowercase()
            .ends_with("/bootstrap.json");
        let allowed_http = self.spec.allowed_http_prefixes();

        let custom_err = match self.fetch_single_index(
            raw_custom,
            &base,
            is_bootstrap,
            cached_etag,
            &allowed_http,
        ) {
            Ok(SingleIndexOutcome::NotModified { etag }) => {
                return Ok(IndexFetchResult::NotModified {
                    base_url: base,
                    etag,
                });
            }
            Ok(SingleIndexOutcome::Loaded(loaded)) => {
                return Ok(IndexFetchResult::Loaded(loaded));
            }
            Ok(SingleIndexOutcome::BootstrapNotFound) => "HTTP 404 Not Found".to_string(),
            Err(err) => err,
        };

        if fallback_origins.is_empty() {
            return Err(format!("custom index URL {raw_custom} failed: {custom_err}"));
        }

        self.fetch_index(fallback_origins, cached_etag).map_err(|fb| {
            format!("custom index URL {raw_custom} failed ({custom_err}); fallback also failed: {fb}")
        })
    }

    fn fetch_single_index(
        &self,
        url: &str,
        base_url: &str,
        is_bootstrap: bool,
        cached_etag: Option<&str>,
        allowed_http: &[String],
    ) -> Result<SingleIndexOutcome, String> {
        if is_http_scheme(url) && !is_allowed_http_url(url, allowed_http) {
            return Err(format!("rejected non-allowlisted plaintext HTTP URL: {url}"));
        }

        let mut req = self
            .agent
            .get(url)
            .config()
            .http_status_as_error(false)
            .build();
        if let Some(etag) = cached_etag.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("If-None-Match", etag);
        }

        let response = req
            .call()
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        let status = response.status().as_u16();
        let etag = response
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        if status == 304 {
            return Ok(SingleIndexOutcome::NotModified { etag });
        }
        if is_bootstrap && status == 404 {
            return Ok(SingleIndexOutcome::BootstrapNotFound);
        }
        if !(200..300).contains(&status) {
            return Err(format!("unexpected HTTP status {status}"));
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let signature_hex = extract_signature_header(|name| {
            response.headers().get(name).and_then(|v| v.to_str().ok())
        })
        .map(|s| s.to_string());
        let revision_header = extract_revision_header(|name| {
            response.headers().get(name).and_then(|v| v.to_str().ok())
        })
        .map(|s| s.to_string());

        let body = read_body_limited(response, DEFAULT_INDEX_MAX_BYTES)?;

        let loaded = verify_and_parse_index_response(
            &self.spec.app_id,
            url,
            base_url,
            is_bootstrap,
            content_type.as_deref(),
            signature_hex.as_deref(),
            revision_header.as_deref(),
            etag,
            &body,
            &self.spec.verifying_key_hex,
            allowed_http,
        )?;
        Ok(SingleIndexOutcome::Loaded(loaded))
    }

    fn fetch_single_asset(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        max_bytes: usize,
        expect_html: bool,
    ) -> Result<Vec<u8>, String> {
        let response = self
            .agent
            .get(url)
            .config()
            .http_status_as_error(false)
            .build()
            .call()
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("unexpected HTTP status {status}"));
        }

        if let Some(len_str) = response
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            && let Ok(declared_len) = len_str.trim().parse::<u64>()
            && declared_len > max_bytes as u64
        {
            return Err(format!(
                "response content-length {declared_len} exceeds limit {max_bytes}"
            ));
        }

        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        if !expect_html && is_html_content_type(content_type.as_deref()) {
            return Err("rejected HTML content-type for non-HTML asset".to_string());
        }

        let bytes = read_body_limited(response, max_bytes)?;

        if !expect_html && looks_like_html(&bytes) {
            return Err("rejected HTML body for non-HTML asset".to_string());
        }

        if let Some(expected) = expected_sha256 {
            verify_sha256(&bytes, expected)?;
        }

        Ok(bytes)
    }
}

enum SingleIndexOutcome {
    NotModified { etag: Option<String> },
    BootstrapNotFound,
    Loaded(LoadedIndex),
}

fn read_body_limited(
    response: ureq::http::Response<ureq::Body>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let reader = response.into_body().into_reader();
    let limit = (max_bytes as u64).saturating_add(1);
    let mut limited = reader.take(limit);
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading HTTP body: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("response body exceeds maximum size {max_bytes} bytes"));
    }
    Ok(buf)
}
