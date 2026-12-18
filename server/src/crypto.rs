use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

type HmacSha256 = Hmac<Sha256>;

/// Wrapper around an Ed25519 signing key loaded from a 64-hex-char 32-byte seed file.
#[derive(Clone)]
pub struct MirrorSigner {
    signing_key: SigningKey,
    pubkey_hex: String,
}

impl std::fmt::Debug for MirrorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirrorSigner")
            .field("pubkey_hex", &self.pubkey_hex)
            .finish()
    }
}

impl MirrorSigner {
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, String> {
        let trimmed = seed_hex.trim();
        let bytes =
            hex::decode(trimmed).map_err(|e| format!("invalid hex in signing key: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "signing key seed must be exactly 32 bytes (64 hex chars), got {} bytes",
                bytes.len()
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        let signing_key = SigningKey::from_bytes(&arr);
        let pubkey_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Ok(Self {
            signing_key,
            pubkey_hex,
        })
    }

    pub fn from_key_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read signing key file {}: {e}", path.display()))?;
        Self::from_seed_hex(&raw)
    }

    pub fn pubkey_hex(&self) -> &str {
        &self.pubkey_hex
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Sign raw uncompressed bytes and return standard base64 signature string.
    pub fn sign_base64(&self, data: &[u8]) -> String {
        let sig = self.signing_key.sign(data);
        BASE64_STANDARD.encode(sig.to_bytes())
    }
}

pub fn parse_verifying_key_hex(pubkey_hex: &str) -> Result<VerifyingKey, String> {
    let trimmed = pubkey_hex.trim();
    let bytes =
        hex::decode(trimmed).map_err(|e| format!("invalid verifying pubkey hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "verifying pubkey must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))
}

/// Verify a standard base64 Ed25519 signature over raw uncompressed bytes.
pub fn verify_signature_base64(
    verifying_key: &VerifyingKey,
    data: &[u8],
    sig_b64: &str,
) -> Result<(), String> {
    let sig_bytes = BASE64_STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| format!("invalid base64 signature: {e}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Ed25519 signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify(data, &sig)
        .map_err(|e| format!("Ed25519 signature verification failed: {e}"))
}

/// Compute lowercase 64-char hex SHA-256 digest of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Compute `(byte_size, lowercase_sha256_hex)` by streaming a file from disk.
pub fn sha256_file(path: &Path) -> Result<(u64, String), String> {
    let file =
        File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Strong ETag formatted as `"<first-32-hex-of-sha256>"`.
pub fn strong_etag_32(bytes: &[u8]) -> String {
    let digest = sha256_hex(bytes);
    format!("\"{}\"", &digest[..32])
}

/// Verify GitHub `X-Hub-Signature-256: sha256=<64-hex>` in constant time.
pub fn verify_github_webhook_signature(secret: &str, body: &[u8], header_val: &str) -> bool {
    let Some(hex_sig) = header_val.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(expected_bytes) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&expected_bytes).is_ok()
}

/// Returns true if `s` is a valid 64-char ASCII hex string.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let seed = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let signer = MirrorSigner::from_seed_hex(seed).unwrap();
        assert_eq!(signer.pubkey_hex().len(), 64);

        let payload = br#"{"version":1,"plugins":[]}"#;
        let sig = signer.sign_base64(payload);
        let vk = parse_verifying_key_hex(signer.pubkey_hex()).unwrap();
        verify_signature_base64(&vk, payload, &sig).unwrap();

        let tampered = br#"{"version":1,"plugins":[1]}"#;
        assert!(verify_signature_base64(&vk, tampered, &sig).is_err());
    }

    #[test]
    fn github_webhook_hmac_verification() {
        let secret = "super-secret-webhook";
        let body = br#"{"ref":"refs/heads/main"}"#;
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

        assert!(verify_github_webhook_signature(secret, body, &sig));
        assert!(!verify_github_webhook_signature(secret, b"other", &sig));
        assert!(!verify_github_webhook_signature("wrong", body, &sig));
        assert!(!verify_github_webhook_signature(secret, body, "sha1=deadbeef"));
    }

    #[test]
    fn strong_etag_format() {
        let etag = strong_etag_32(b"hello");
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        assert_eq!(etag.len(), 34);
    }
}
