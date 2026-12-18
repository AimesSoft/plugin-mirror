use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

/// Decode a hexadecimal string into raw bytes.
pub(crate) fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let hex = input.trim();
    if hex.len() % 2 != 0 {
        return Err(format!("invalid hex length: {}", hex.len()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = decode_hex_nibble(pair[0])
            .ok_or_else(|| format!("invalid hex byte: 0x{:02x}", pair[0]))?;
        let lo = decode_hex_nibble(pair[1])
            .ok_or_else(|| format!("invalid hex byte: 0x{:02x}", pair[1]))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Decode a 64-byte Ed25519 signature encoded as either standard base64 (used by `aimes-plugin-mirror`
/// and legacy `misarin-plugin-mirror` servers) or 128-char hex.
fn decode_ed25519_signature(signature_raw: &str) -> Result<[u8; 64], String> {
    let trimmed = signature_raw.trim();
    if trimmed.is_empty() {
        return Err("empty Ed25519 signature".to_string());
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let sig_bytes = decode_hex(trimmed)
            .map_err(|e| format!("invalid Ed25519 signature hex: {e}"))?;
        return sig_bytes.try_into().map_err(|v: Vec<u8>| {
            format!(
                "invalid Ed25519 signature length: expected 64 bytes, got {}",
                v.len()
            )
        });
    }
    let sig_bytes = BASE64_STANDARD
        .decode(trimmed)
        .or_else(|_| BASE64_NO_PAD.decode(trimmed))
        .map_err(|e| format!("invalid Ed25519 signature base64/hex: {e}"))?;
    sig_bytes.try_into().map_err(|v: Vec<u8>| {
        format!(
            "invalid Ed25519 signature length: expected 64 bytes, got {}",
            v.len()
        )
    })
}

/// Verify an Ed25519 signature (standard base64 or 128-char hex) using `verify_strict`.
pub fn verify_ed25519_signature(
    payload: &[u8],
    signature_str: &str,
    verifying_key_hex: &str,
) -> Result<(), String> {
    let key_bytes = decode_hex(verifying_key_hex)
        .map_err(|e| format!("invalid Ed25519 verifying key hex: {e}"))?;
    let key_array: [u8; 32] = key_bytes.try_into().map_err(|v: Vec<u8>| {
        format!(
            "invalid Ed25519 verifying key length: expected 32 bytes, got {}",
            v.len()
        )
    })?;
    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;

    let sig_array = decode_ed25519_signature(signature_str)?;
    let signature = Signature::from_bytes(&sig_array);

    verifying_key
        .verify_strict(payload, &signature)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

/// Compute lowercase hexadecimal SHA-256 digest for `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_lower(&digest)
}

/// Verify that `bytes` matches `expected_hex` (64-char hex SHA-256).
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), String> {
    let expected_raw = expected_hex.trim();
    let expected_bytes = decode_hex(expected_raw)
        .map_err(|e| format!("invalid expected SHA-256 hex: {e}"))?;
    if expected_bytes.len() != 32 {
        return Err(format!(
            "invalid expected SHA-256 length: expected 32 bytes, got {}",
            expected_bytes.len()
        ));
    }
    let actual_digest = Sha256::digest(bytes);
    if !constant_time_eq(actual_digest.as_slice(), &expected_bytes) {
        let actual_hex = encode_hex_lower(&actual_digest);
        let expected_lower = encode_hex_lower(&expected_bytes);
        return Err(format!(
            "SHA-256 mismatch: expected {expected_lower}, got {actual_hex}"
        ));
    }
    Ok(())
}

/// Detect whether `bytes` appear to be an HTML document (e.g. captive portal, proxy error page).
pub fn looks_like_html(bytes: &[u8]) -> bool {
    let mut slice = bytes;
    if slice.starts_with(&[0xEF, 0xBB, 0xBF]) {
        slice = &slice[3..];
    }
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    if slice.is_empty() || slice[0] != b'<' {
        return false;
    }

    let sample_len = slice.len().min(512);
    let prefix = String::from_utf8_lossy(&slice[..sample_len]).to_ascii_lowercase();

    prefix.starts_with("<!doctype html")
        || prefix.starts_with("<html")
        || prefix.starts_with("<head")
        || prefix.starts_with("<body")
        || prefix.starts_with("<script")
        || prefix.starts_with("<title")
        || prefix.contains("<!doctype html")
        || prefix.contains("<html")
        || prefix.contains("</html>")
        || prefix.contains("<head>")
        || prefix.contains("<body>")
}

/// Detect whether an HTTP `Content-Type` header indicates HTML.
pub fn is_html_content_type(ct: Option<&str>) -> bool {
    let Some(raw) = ct else {
        return false;
    };
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    media_type == "text/html"
        || media_type == "application/xhtml+xml"
        || media_type.contains("text/html")
}

fn split_http_authority_and_path(url: &str) -> Option<(&str, &str)> {
    if url.len() < 7 || !url[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &url[7..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let path = &rest[auth_end..];
    Some((authority, path))
}

fn authority_matches_host_any_port(authority: &str, host: &str) -> bool {
    if authority.eq_ignore_ascii_case(host) {
        return true;
    }
    if authority.len() > host.len()
        && authority[..host.len()].eq_ignore_ascii_case(host)
        && authority.as_bytes()[host.len()] == b':'
    {
        let port = &authority[host.len() + 1..];
        return !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

fn matches_configured_http_prefix(url_auth: &str, url_path: &str, prefix: &str) -> bool {
    let Some((pref_auth, pref_path)) = split_http_authority_and_path(prefix.trim()) else {
        return false;
    };
    if !url_auth.eq_ignore_ascii_case(pref_auth) {
        return false;
    }
    if pref_path.is_empty() || pref_path == "/" {
        return url_path.is_empty() || url_path.starts_with('/');
    }
    if pref_path.ends_with('/') {
        return url_path.starts_with(pref_path);
    }
    if url_path == pref_path {
        return true;
    }
    url_path.len() > pref_path.len()
        && url_path.starts_with(pref_path)
        && url_path.as_bytes()[pref_path.len()] == b'/'
}

/// Check whether a plaintext `http://` URL is on the allowlist.
///
/// By default, allows `http://43.142.85.190/`, `http://127.0.0.1` (any port),
/// `http://localhost` (any port), and any explicit `http://` prefix in `allowed_http_prefixes`.
/// All other plaintext HTTP URLs are rejected.
pub fn is_allowed_http_url(url: &str, allowed_http_prefixes: &[String]) -> bool {
    let trimmed = url.trim();
    let Some((url_auth, url_path)) = split_http_authority_and_path(trimmed) else {
        return false;
    };

    if url_auth.eq_ignore_ascii_case("43.142.85.190")
        && (url_path.is_empty() || url_path.starts_with('/'))
    {
        return true;
    }

    if authority_matches_host_any_port(url_auth, "127.0.0.1")
        || authority_matches_host_any_port(url_auth, "localhost")
    {
        return true;
    }

    allowed_http_prefixes
        .iter()
        .any(|prefix| matches_configured_http_prefix(url_auth, url_path, prefix))
}

/// Verify response security for index / bootstrap endpoints:
/// - Rejects empty or HTML responses;
/// - For `http://`: requires URL to pass `is_allowed_http_url` AND carry a valid Ed25519 signature;
/// - For `https://`: verifies Ed25519 signature if present, otherwise trusts TLS.
pub fn verify_index_response_security(
    url: &str,
    content_type: Option<&str>,
    body: &[u8],
    signature_hex: Option<&str>,
    verifying_key_hex: &str,
    allowed_http_prefixes: &[String],
) -> Result<(), String> {
    if body.is_empty() {
        return Err(format!("empty index response from {url}"));
    }
    if is_html_content_type(content_type) || looks_like_html(body) {
        return Err(format!(
            "rejected HTML response from {url} (possible proxy error or captive portal)"
        ));
    }

    let trimmed_url = url.trim();
    let sig = signature_hex.map(str::trim).filter(|s| !s.is_empty());

    if trimmed_url.len() >= 7 && trimmed_url[..7].eq_ignore_ascii_case("http://") {
        if !is_allowed_http_url(trimmed_url, allowed_http_prefixes) {
            return Err(format!("rejected non-allowlisted plaintext HTTP URL: {url}"));
        }
        let sig_hex = sig.ok_or_else(|| {
            format!("plaintext HTTP response from {url} is missing required Ed25519 signature")
        })?;
        verify_ed25519_signature(body, sig_hex, verifying_key_hex)?;
        return Ok(());
    }

    if trimmed_url.len() >= 8 && trimmed_url[..8].eq_ignore_ascii_case("https://") {
        if let Some(sig_hex) = sig {
            verify_ed25519_signature(body, sig_hex, verifying_key_hex)?;
        }
        return Ok(());
    }

    Err(format!("unsupported URL scheme for index response: {url}"))
}

/// Validate downloaded ZIP-based plugin package bytes (`.zip`, `.epk`, etc.).
///
/// Rejects empty payloads, HTML error pages, payloads without `PK` magic header,
/// and enforces SHA-256 verification when `expected_sha256` is provided.
pub fn validate_zip_package_bytes(
    bytes: &[u8],
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("package payload is empty".to_string());
    }
    if looks_like_html(bytes) {
        return Err("package payload looks like HTML instead of a ZIP archive".to_string());
    }
    if bytes.len() < 4 || &bytes[..2] != b"PK" {
        return Err("package payload is missing ZIP PK magic header".to_string());
    }
    if let Some(expected) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        verify_sha256(bytes, expected)?;
    }
    Ok(())
}
