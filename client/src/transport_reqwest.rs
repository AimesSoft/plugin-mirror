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

/// Asynchronous mirror client backed by `reqwest` v0.12.
///
/// The caller supplies its own `reqwest::Client` so TLS backend selection and connection
/// pooling remain controlled by the host crate.
#[derive(Clone)]
pub struct ReqwestMirrorClient {
    spec: AppMirrorSpec,
    client: reqwest::Client,
}

impl ReqwestMirrorClient {
    pub fn new(spec: AppMirrorSpec, client: reqwest::Client) -> Self {
        Self { spec, client }
    }

    pub fn spec(&self) -> &AppMirrorSpec {
        &self.spec
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Async equivalent of `UreqMirrorClient::fetch_index`.
    pub async fn fetch_index(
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
                match self
                    .fetch_single_index(&url, &base, is_bootstrap, cached_etag, &allowed_http)
                    .await
                {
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
                        continue;
                    }
                    Err(err) => {
                        errors.push(format!("{url}: {err}"));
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

    /// Async equivalent of `UreqMirrorClient::fetch_asset`.
    pub async fn fetch_asset(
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
            match self
                .fetch_single_asset(url, expected_sha256, max_bytes, expect_html)
                .await
            {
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

    /// Async equivalent of `UreqMirrorClient::fetch_url_with_fallback`.
    pub async fn fetch_url_with_fallback(
        &self,
        custom_url: Option<&str>,
        fallback_origins: &[StoreOrigin],
        cached_etag: Option<&str>,
    ) -> Result<IndexFetchResult, String> {
        let Some(raw_custom) = custom_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.fetch_index(fallback_origins, cached_etag).await;
        };

        let base = parent_base_url(raw_custom);
        let path_no_query = raw_custom.split(['?', '#']).next().unwrap_or(raw_custom);
        let is_bootstrap = path_no_query
            .to_ascii_lowercase()
            .ends_with("/bootstrap.json");
        let allowed_http = self.spec.allowed_http_prefixes();

        let custom_err = match self
            .fetch_single_index(raw_custom, &base, is_bootstrap, cached_etag, &allowed_http)
            .await
        {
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

        self.fetch_index(fallback_origins, cached_etag)
            .await
            .map_err(|fb| {
                format!(
                    "custom index URL {raw_custom} failed ({custom_err}); fallback also failed: {fb}"
                )
            })
    }

    async fn fetch_single_index(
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

        let mut req = self.client.get(url);
        if let Some(etag) = cached_etag.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("If-None-Match", etag);
        }

        let response = req
            .send()
            .await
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

        let body = read_body_limited(response, DEFAULT_INDEX_MAX_BYTES).await?;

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

    async fn fetch_single_asset(
        &self,
        url: &str,
        expected_sha256: Option<&str>,
        max_bytes: usize,
        expect_html: bool,
    ) -> Result<Vec<u8>, String> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;

        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(format!("unexpected HTTP status {status}"));
        }

        if let Some(declared_len) = response.content_length()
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

        let bytes = read_body_limited(response, max_bytes).await?;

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

async fn read_body_limited(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed reading HTTP body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response body exceeds maximum size {max_bytes} bytes"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}
