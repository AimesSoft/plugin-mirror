use std::collections::BTreeMap;

use aimes_plugin_mirror_client::{
    AppMirrorSpec, BootstrapFileEntry, BootstrapIconEntry, BootstrapPayload,
    DEFAULT_CN_MIRROR_ROOT, DEFAULT_JP_MIRROR_ROOT, HEADER_LEGACY_MISARIN_REVISION,
    HEADER_LEGACY_MISARIN_SIGNATURE, HEADER_PLUGIN_REVISION, HEADER_PLUGIN_SIGNATURE,
    LEGACY_MISARIN_CN_ORIGIN, ManifestPayload, StoreOrigin, TrustedFileHashes,
    decode_inline_icons, extract_revision_header, extract_signature_header, is_allowed_http_url,
    is_html_content_type, looks_like_html, ordered_origins, preferred_origin,
    record_preferred_origin, set_preferred_origin, sha256_hex, validate_zip_package_bytes,
    verify_ed25519_signature, verify_index_response_security, verify_sha256,
};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn preset_origins_order_desktop_and_web() {
    let misarin = AppMirrorSpec::misarin2();
    let erika = AppMirrorSpec::erika();
    let enji = AppMirrorSpec::enji();

    assert_eq!(misarin.app_id, "misarin2");
    assert_eq!(misarin.github_owner, "AimesSoft");
    assert_eq!(misarin.github_repo, "misarin2_plugin");
    assert_eq!(misarin.branch, "main");

    assert_eq!(erika.app_id, "erika");
    assert_eq!(erika.github_owner, "AimesSoft");
    assert_eq!(erika.github_repo, "erika_plugins");
    assert_eq!(erika.branch, "main");

    assert_eq!(enji.app_id, "enji");
    assert_eq!(enji.github_owner, "MCDFsteve");
    assert_eq!(enji.github_repo, "enji-plugins");
    assert_eq!(enji.branch, "main");

    // Verify exact desktop order for erika
    let desktop = erika.default_desktop_origins();
    let urls: Vec<&str> = desktop.iter().map(|o| o.base_url.as_str()).collect();
    assert_eq!(
        urls,
        vec![
            "http://43.142.85.190/plugins/erika/",
            "https://plugins.aimes-soft.com/erika/",
            "https://cdn.jsdelivr.net/gh/AimesSoft/erika_plugins@main/",
            "https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/",
            "https://ghfast.top/https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/",
            "https://gh-proxy.com/https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/",
            "https://ghproxy.net/https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/",
        ]
    );
    assert!(desktop[0].supports_bootstrap);
    assert!(desktop[1].supports_bootstrap);
    assert!(desktop[2..].iter().all(|o| !o.supports_bootstrap));

    // Web origins must exclude all plaintext HTTP and start with JP HTTPS mirror
    for spec in [&misarin, &erika, &enji] {
        let web = spec.default_web_origins();
        assert!(!web.is_empty());
        assert!(
            web.iter()
                .all(|o| !o.base_url.to_ascii_lowercase().starts_with("http://"))
        );
        assert_eq!(
            web[0].base_url,
            format!("{}{}/", DEFAULT_JP_MIRROR_ROOT, spec.app_id)
        );
        assert!(web[0].supports_bootstrap);
    }

    // Without public proxies
    let mut no_proxies = AppMirrorSpec::enji();
    no_proxies.include_public_proxies = false;
    assert_eq!(no_proxies.default_desktop_origins().len(), 4);
}

#[test]
fn resolve_relative_path_handles_all_mirrors_and_blocks_traversal() {
    let erika = AppMirrorSpec::erika();

    let valid_cases = [
        ("http://43.142.85.190/plugins/erika/dist/foo.epk", "dist/foo.epk"),
        ("https://plugins.aimes-soft.com/erika/dist/foo.epk?v=1", "dist/foo.epk"),
        (
            "https://cdn.jsdelivr.net/gh/AimesSoft/erika_plugins@main/plugins/foo/pack.json",
            "plugins/foo/pack.json",
        ),
        (
            "https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/dist/foo.epk",
            "dist/foo.epk",
        ),
        (
            "https://raw.githubusercontent.com/AimesSoft/erika_plugins/refs/heads/main/dist/foo.epk",
            "dist/foo.epk",
        ),
        (
            "https://ghfast.top/https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/dist/foo.epk",
            "dist/foo.epk",
        ),
        (
            "https://gh-proxy.com/https://raw.githubusercontent.com/AimesSoft/erika_plugins/refs/heads/main/plugins/foo/pack.json",
            "plugins/foo/pack.json",
        ),
        (
            "https://ghproxy.net/https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/plugins/foo/icon.png#top",
            "plugins/foo/icon.png",
        ),
        ("./dist/foo.epk", "dist/foo.epk"),
        ("/plugins/foo/pack.json", "plugins/foo/pack.json"),
        ("plugins//foo/./pack.json", "plugins/foo/pack.json"),
    ];

    for (input, expected) in valid_cases {
        assert_eq!(
            erika.resolve_relative_path(input).as_deref(),
            Some(expected),
            "failed to resolve: {input}"
        );
    }

    // Legacy misarin2 CN mirror resolves for misarin2 only
    let misarin = AppMirrorSpec::misarin2();
    assert_eq!(
        misarin
            .resolve_relative_path(&format!("{LEGACY_MISARIN_CN_ORIGIN}plugins/demo/pack.json"))
            .as_deref(),
        Some("plugins/demo/pack.json")
    );
    assert_eq!(
        erika.resolve_relative_path(&format!("{LEGACY_MISARIN_CN_ORIGIN}plugins/demo/pack.json")),
        None
    );

    // Path traversal & foreign URLs must be rejected
    let rejected_cases = [
        "",
        "   ",
        "../secret.json",
        "dist/../../etc/passwd",
        "dist/%2e%2e/secret",
        "dist\\foo.epk",
        "https://raw.githubusercontent.com/AimesSoft/erika_plugins/main/../../etc/passwd",
        "https://raw.githubusercontent.com/other/repo/main/dist/foo.epk",
        "https://evil.example.com/dist/foo.epk",
        "http://43.142.85.190/plugins/enji/dist/foo.epk",
        "javascript:alert(1)",
    ];
    for input in rejected_cases {
        assert_eq!(
            erika.resolve_relative_path(input),
            None,
            "should have rejected: {input}"
        );
    }
}

#[test]
fn sticky_preferred_origin_is_isolated_per_app_id() {
    let app_a = "test-sticky-app-a";
    let app_b = "test-sticky-app-b";

    set_preferred_origin(app_a, None);
    set_preferred_origin(app_b, None);

    let origins_a = vec![
        StoreOrigin::new("http://43.142.85.190/plugins/a/", true),
        StoreOrigin::new("https://plugins.aimes-soft.com/a/", true),
        StoreOrigin::new("https://raw.githubusercontent.com/org/a/main/", false),
    ];
    let origins_b = vec![
        StoreOrigin::new("http://43.142.85.190/plugins/b/", true),
        StoreOrigin::new("https://plugins.aimes-soft.com/b/", true),
        StoreOrigin::new("https://raw.githubusercontent.com/org/b/main/", false),
    ];

    record_preferred_origin(
        app_a,
        "https://plugins.aimes-soft.com/a/v1/bootstrap.json",
        &origins_a,
    );
    record_preferred_origin(
        app_b,
        "https://raw.githubusercontent.com/org/b/main/plugins.json",
        &origins_b,
    );

    assert_eq!(
        preferred_origin(app_a).as_deref(),
        Some("https://plugins.aimes-soft.com/a/")
    );
    assert_eq!(
        preferred_origin(app_b).as_deref(),
        Some("https://raw.githubusercontent.com/org/b/main/")
    );

    let ordered_a = ordered_origins(app_a, &origins_a);
    assert_eq!(ordered_a[0].base_url, "https://plugins.aimes-soft.com/a/");
    assert_eq!(ordered_a[1].base_url, "http://43.142.85.190/plugins/a/");

    let ordered_b = ordered_origins(app_b, &origins_b);
    assert_eq!(
        ordered_b[0].base_url,
        "https://raw.githubusercontent.com/org/b/main/"
    );
    assert_eq!(ordered_b[1].base_url, "http://43.142.85.190/plugins/b/");

    // Clearing app_a must not affect app_b
    set_preferred_origin(app_a, None);
    assert_eq!(preferred_origin(app_a), None);
    assert_eq!(
        preferred_origin(app_b).as_deref(),
        Some("https://raw.githubusercontent.com/org/b/main/")
    );

    set_preferred_origin(app_b, None);
}

#[test]
fn ed25519_dual_headers_http_allowlist_and_html_rejection() {
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let verifying_key_hex = to_hex(signing_key.verifying_key().as_bytes());
    let payload = br#"{"plugins":[]}"#;
    let sig_hex = to_hex(&signing_key.sign(payload).to_bytes());

    // Direct verify_ed25519_signature
    verify_ed25519_signature(payload, &sig_hex, &verifying_key_hex).unwrap();
    assert!(verify_ed25519_signature(b"tampered", &sig_hex, &verifying_key_hex).is_err());

    // Header extraction prefers x-plugin-* and falls back to legacy x-misarin-*
    let mut headers = BTreeMap::new();
    headers.insert(HEADER_LEGACY_MISARIN_SIGNATURE, "legacy-sig");
    headers.insert(HEADER_LEGACY_MISARIN_REVISION, "rev-legacy");
    assert_eq!(
        extract_signature_header(|k| headers.get(k).copied()),
        Some("legacy-sig")
    );
    assert_eq!(
        extract_revision_header(|k| headers.get(k).copied()),
        Some("rev-legacy")
    );

    headers.insert(HEADER_PLUGIN_SIGNATURE, "new-sig");
    headers.insert(HEADER_PLUGIN_REVISION, "rev-new");
    assert_eq!(
        extract_signature_header(|k| headers.get(k).copied()),
        Some("new-sig")
    );
    assert_eq!(
        extract_revision_header(|k| headers.get(k).copied()),
        Some("rev-new")
    );

    // Allowlisted plaintext HTTP WITH valid signature passes
    let cn_url = format!("{DEFAULT_CN_MIRROR_ROOT}erika/v1/bootstrap.json");
    verify_index_response_security(
        &cn_url,
        Some("application/json"),
        payload,
        Some(&sig_hex),
        &verifying_key_hex,
        &[],
    )
    .unwrap();

    // Allowlisted plaintext HTTP WITHOUT signature is rejected
    assert!(
        verify_index_response_security(
            &cn_url,
            Some("application/json"),
            payload,
            None,
            &verifying_key_hex,
            &[],
        )
        .is_err()
    );

    // Non-allowlisted plaintext HTTP is rejected EVEN WITH a valid signature
    assert!(
        verify_index_response_security(
            "http://evil.example.com/plugins/erika/v1/bootstrap.json",
            Some("application/json"),
            payload,
            Some(&sig_hex),
            &verifying_key_hex,
            &[],
        )
        .is_err()
    );

    // Allowlist spoofing defenses
    assert!(is_allowed_http_url("http://43.142.85.190/plugins/erika/", &[]));
    assert!(is_allowed_http_url("http://127.0.0.1:8080/v1/bootstrap.json", &[]));
    assert!(is_allowed_http_url("http://localhost:3000/plugins.json", &[]));
    assert!(!is_allowed_http_url("http://43.142.85.190.evil.com/plugins/", &[]));
    assert!(!is_allowed_http_url("http://127.0.0.1@evil.com/plugins/", &[]));
    assert!(!is_allowed_http_url("http://localhost.evil.com/", &[]));
    assert!(is_allowed_http_url(
        "http://10.0.0.8:9000/custom/erika/plugins.json",
        &["http://10.0.0.8:9000/custom/".to_string()]
    ));
    assert!(!is_allowed_http_url(
        "http://10.0.0.8:9000/custom-other/erika/plugins.json",
        &["http://10.0.0.8:9000/custom".to_string()]
    ));

    // HTTPS without signature trusts TLS; HTTPS with invalid signature is rejected
    verify_index_response_security(
        "https://plugins.aimes-soft.com/erika/v1/bootstrap.json",
        Some("application/json"),
        payload,
        None,
        &verifying_key_hex,
        &[],
    )
    .unwrap();
    assert!(
        verify_index_response_security(
            "https://plugins.aimes-soft.com/erika/v1/bootstrap.json",
            Some("application/json"),
            payload,
            Some(&"00".repeat(64)),
            &verifying_key_hex,
            &[],
        )
        .is_err()
    );

    // HTML hijack pages rejected by content-type or body sniffing
    let html = b"<!DOCTYPE html><html><body>502 Bad Gateway</body></html>";
    assert!(looks_like_html(html));
    assert!(!looks_like_html(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"));
    assert!(is_html_content_type(Some("text/html; charset=utf-8")));
    assert!(!is_html_content_type(Some("application/json")));

    let html_sig = to_hex(&signing_key.sign(html).to_bytes());
    assert!(
        verify_index_response_security(
            &cn_url,
            Some("application/json"),
            html,
            Some(&html_sig),
            &verifying_key_hex,
            &[],
        )
        .is_err()
    );
    assert!(
        verify_index_response_security(
            "https://plugins.aimes-soft.com/erika/plugins.json",
            Some("text/html"),
            payload,
            None,
            &verifying_key_hex,
            &[],
        )
        .is_err()
    );
}

#[test]
fn bootstrap_payload_compat_trusted_hashes_and_allow_http_gate() {
    // 1. BootstrapPayload without `files` or `app` field (backward compatibility)
    let legacy_json = r#"{
        "version": 1,
        "revision": "abc123",
        "synced_at": "2026-01-01T00:00:00Z",
        "index": { "plugins": [] }
    }"#;
    let legacy_payload: BootstrapPayload = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy_payload.version, 1);
    assert_eq!(legacy_payload.app, None);
    assert!(legacy_payload.files.is_empty());
    assert!(legacy_payload.icons.is_empty());

    // 2. BootstrapPayload with `app`, `files`, and `icons`
    let zip_bytes = b"PK\x03\x04fake-epk-content";
    let zip_hash = sha256_hex(zip_bytes);
    let icon_b64 = base64::engine::general_purpose::STANDARD.encode(b"\x89PNG\r\n\x1a\nicon");
    let modern_json = format!(
        r#"{{
            "version": 1,
            "app": "erika",
            "revision": "def456",
            "synced_at": "2026-02-01T00:00:00Z",
            "index": {{ "plugins": [{{ "id": "demo" }}] }},
            "icons": {{
                "demo": {{ "path": "./plugins/demo/icon.png", "mime": "image/png", "base64": "{icon_b64}" }},
                "bad": {{ "path": "../evil.png", "mime": "image/png", "base64": "{icon_b64}" }},
                "oversized": {{ "path": "plugins/big/icon.png", "mime": "image/png", "base64": "{big}" }}
            }},
            "files": {{
                "./dist/demo.epk": {{ "size": {size}, "sha256": "{zip_hash}" }}
            }}
        }}"#,
        size = zip_bytes.len(),
        big = base64::engine::general_purpose::STANDARD.encode(vec![1u8; 256]),
    );
    let modern: BootstrapPayload = serde_json::from_str(&modern_json).unwrap();
    assert_eq!(modern.app.as_deref(), Some("erika"));

    let trusted = TrustedFileHashes::from_map(modern.files);
    assert!(!trusted.is_empty());
    assert!(trusted.has_file("dist/demo.epk"));
    assert!(trusted.has_file("./dist/demo.epk"));
    assert!(trusted.has_file("/dist/demo.epk"));
    assert!(!trusted.has_file("../dist/demo.epk"));
    assert_eq!(trusted.lookup_sha256("dist/demo.epk"), Some(zip_hash.as_str()));
    assert_eq!(trusted.lookup_sha256("/dist/demo.epk"), Some(zip_hash.as_str()));

    // ManifestPayload round-trip
    let manifest = ManifestPayload {
        version: 1,
        app: Some("erika".to_string()),
        revision: "def456".to_string(),
        synced_at: "2026-02-01T00:00:00Z".to_string(),
        files: BTreeMap::from([(
            "dist/demo.epk".to_string(),
            BootstrapFileEntry {
                size: zip_bytes.len() as u64,
                sha256: zip_hash.clone(),
            },
        )]),
    };
    let manifest_json = serde_json::to_string(&manifest).unwrap();
    let manifest_parsed: ManifestPayload = serde_json::from_str(&manifest_json).unwrap();
    assert_eq!(manifest_parsed, manifest);

    // Inline icon decoding rejects traversal & oversized icons
    let icons = decode_inline_icons(&modern.icons, 64);
    assert_eq!(icons.len(), 1);
    assert_eq!(icons["demo"].path, "plugins/demo/icon.png");
    assert_eq!(icons["demo"].mime, "image/png");

    // ZIP validation & SHA-256 verification
    validate_zip_package_bytes(zip_bytes, Some(&zip_hash)).unwrap();
    verify_sha256(zip_bytes, &zip_hash).unwrap();
    assert!(validate_zip_package_bytes(b"", None).is_err());
    assert!(validate_zip_package_bytes(b"<html>nope</html>", None).is_err());
    assert!(validate_zip_package_bytes(b"NOT_A_ZIP_HEADER", None).is_err());
    assert!(validate_zip_package_bytes(zip_bytes, Some(&"00".repeat(32))).is_err());

    // allow_http gating on asset_candidates
    let erika = AppMirrorSpec::erika();
    let extra = vec![StoreOrigin::new("http://127.0.0.1:8080/erika/", true)];
    let https_only = erika.asset_candidates("dist/demo.epk", false, &extra);
    assert!(!https_only.is_empty());
    assert!(
        https_only
            .iter()
            .all(|url| !url.to_ascii_lowercase().starts_with("http://")),
        "allow_http=false leaked HTTP URLs: {https_only:?}"
    );

    let with_http = erika.asset_candidates("dist/demo.epk", true, &extra);
    assert!(
        with_http
            .iter()
            .any(|url| url.starts_with("http://43.142.85.190/plugins/erika/dist/demo.epk"))
    );
    assert!(
        with_http
            .iter()
            .any(|url| url == "http://127.0.0.1:8080/erika/dist/demo.epk")
    );

    // Suppress unused import warning on BootstrapIconEntry by constructing one explicitly
    let _icon = BootstrapIconEntry {
        path: "a.png".to_string(),
        mime: "image/png".to_string(),
        base64: icon_b64,
    };
}

#[cfg(feature = "ureq")]
mod ureq_e2e {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use aimes_plugin_mirror_client::{
        AppMirrorSpec, IndexFetchResult, StoreOrigin, UreqMirrorClient, set_preferred_origin,
        sha256_hex,
    };
    use ed25519_dalek::{Signer, SigningKey};

    use super::to_hex;

    fn spawn_single_response_server(
        responses: Vec<(u16, Vec<(String, String)>, Vec<u8>)>,
    ) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for (status, headers, body) in responses {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                let reason = match status {
                    200 => "OK",
                    304 => "Not Modified",
                    404 => "Not Found",
                    _ => "Error",
                };
                let mut head = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        (format!("http://127.0.0.1:{}/", addr.port()), handle)
    }

    #[test]
    fn ureq_fetch_index_bootstrap_304_and_asset_http_gate() {
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let verifying_key_hex = to_hex(signing_key.verifying_key().as_bytes());

        let asset_bytes = b"PK\x03\x04hello-plugin-zip".to_vec();
        let asset_sha = sha256_hex(&asset_bytes);

        let bootstrap_body = format!(
            r#"{{
                "version": 1,
                "app": "erika-e2e",
                "revision": "rev-1",
                "synced_at": "2026-03-01T00:00:00Z",
                "index": {{ "plugins": [{{ "id": "p1" }}] }},
                "icons": {{}},
                "files": {{
                    "dist/p1.epk": {{ "size": {}, "sha256": "{asset_sha}" }}
                }}
            }}"#,
            asset_bytes.len()
        )
        .into_bytes();
        let sig_hex = to_hex(&signing_key.sign(&bootstrap_body).to_bytes());

        let (base_url, handle) = spawn_single_response_server(vec![
            (
                200,
                vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("ETag".into(), "\"etag-v1\"".into()),
                    ("x-plugin-signature".into(), sig_hex),
                    ("x-plugin-revision".into(), "rev-1".into()),
                ],
                bootstrap_body,
            ),
            (
                304,
                vec![("ETag".into(), "\"etag-v1\"".into())],
                Vec::new(),
            ),
            (
                200,
                vec![("Content-Type".into(), "application/octet-stream".into())],
                asset_bytes.clone(),
            ),
        ]);

        let mut spec = AppMirrorSpec::new("erika-e2e", "AimesSoft", "erika_plugins", "main");
        spec.verifying_key_hex = verifying_key_hex;
        set_preferred_origin(&spec.app_id, None);

        let client = UreqMirrorClient::new(spec.clone());
        let origins = vec![StoreOrigin::new(&base_url, true)];

        // 1. Fetch signed bootstrap over plaintext HTTP (127.0.0.1)
        let loaded = match client.fetch_index(&origins, None).unwrap() {
            IndexFetchResult::Loaded(l) => l,
            other => panic!("expected Loaded, got {other:?}"),
        };
        assert!(loaded.from_bootstrap);
        assert!(loaded.verified_signature);
        assert_eq!(loaded.revision.as_deref(), Some("rev-1"));
        assert_eq!(loaded.etag.as_deref(), Some("\"etag-v1\""));
        assert_eq!(
            loaded.files.lookup_sha256("dist/p1.epk"),
            Some(asset_sha.as_str())
        );

        // 2. Conditional ETag returns NotModified
        match client.fetch_index(&origins, loaded.etag.as_deref()).unwrap() {
            IndexFetchResult::NotModified { etag, .. } => {
                assert_eq!(etag.as_deref(), Some("\"etag-v1\""));
            }
            other => panic!("expected NotModified, got {other:?}"),
        }

        // 3. fetch_asset WITHOUT trusted hash refuses plaintext HTTP without hitting server
        assert!(
            client
                .fetch_asset(&origins, "dist/p1.epk", None, None, 1024 * 1024)
                .is_err()
        );

        // 4. fetch_asset WITH trusted hash succeeds over plaintext HTTP and verifies SHA-256
        let downloaded = client
            .fetch_asset(&origins, "dist/p1.epk", Some(&loaded.files), None, 1024 * 1024)
            .unwrap();
        assert_eq!(downloaded, asset_bytes);

        handle.join().unwrap();
        set_preferred_origin(&spec.app_id, None);
    }

    #[test]
    fn ureq_bootstrap_404_falls_back_to_plugins_json() {
        let signing_key = SigningKey::from_bytes(&[11u8; 32]);
        let verifying_key_hex = to_hex(signing_key.verifying_key().as_bytes());

        let plugins_body = br#"{"plugins":[{"id":"fallback"}]}"#.to_vec();
        let sig_hex = to_hex(&signing_key.sign(&plugins_body).to_bytes());

        let (base_url, handle) = spawn_single_response_server(vec![
            (404, vec![], b"not found".to_vec()),
            (
                200,
                vec![
                    ("Content-Type".into(), "application/json".into()),
                    ("x-misarin-signature".into(), sig_hex),
                ],
                plugins_body.clone(),
            ),
        ]);

        let mut spec = AppMirrorSpec::new("erika-404-e2e", "AimesSoft", "erika_plugins", "main");
        spec.verifying_key_hex = verifying_key_hex;
        set_preferred_origin(&spec.app_id, None);

        let client = UreqMirrorClient::new(spec.clone());
        let origins = vec![StoreOrigin::new(&base_url, true)];

        let loaded = match client.fetch_index(&origins, None).unwrap() {
            IndexFetchResult::Loaded(l) => l,
            other => panic!("expected Loaded, got {other:?}"),
        };
        assert!(!loaded.from_bootstrap);
        assert!(loaded.verified_signature);
        assert_eq!(loaded.index_json, String::from_utf8(plugins_body).unwrap());

        handle.join().unwrap();
        set_preferred_origin(&spec.app_id, None);
    }

    #[test]
    fn ureq_verifies_standard_base64_signature_from_live_server_format() {
        let signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let verifying_key_hex = to_hex(signing_key.verifying_key().as_bytes());
        let body = br#"{"version":1,"app":"enji-b64-e2e","revision":"rev1","index":{"plugins":[]},"icons":{},"files":{}}"#.to_vec();
        let sig_b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .encode(signing_key.sign(&body).to_bytes())
        };

        let (base_url, handle) = spawn_single_response_server(vec![(
            200,
            vec![
                ("Content-Type".into(), "application/json".into()),
                ("X-Plugin-Signature".into(), sig_b64.clone()),
                ("X-MisaRin-Signature".into(), sig_b64),
                ("X-Plugin-Revision".into(), "rev1".into()),
            ],
            body,
        )]);

        let mut spec = AppMirrorSpec::new("enji-b64-e2e", "MCDFsteve", "enji-plugins", "main");
        spec.verifying_key_hex = verifying_key_hex;
        set_preferred_origin(&spec.app_id, None);

        let client = UreqMirrorClient::new(spec.clone());
        let origins = vec![StoreOrigin::new(&base_url, true)];
        let loaded = match client.fetch_index(&origins, None).unwrap() {
            IndexFetchResult::Loaded(l) => l,
            other => panic!("expected Loaded, got {other:?}"),
        };
        assert!(loaded.from_bootstrap);
        assert!(loaded.verified_signature);
        assert_eq!(loaded.revision.as_deref(), Some("rev1"));

        handle.join().unwrap();
        set_preferred_origin(&spec.app_id, None);
    }

    /// Manual live smoke test against production CN HTTP node (`43.142.85.190`).
    /// Run with: `cargo test -p aimes-plugin-mirror-client --features ureq -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn live_cn_node_verifies_all_three_apps_and_legacy_route() {
        use aimes_plugin_mirror_client::{
            DEFAULT_CN_MIRROR_ROOT, LEGACY_MISARIN_CN_ORIGIN, decode_inline_icons,
            validate_zip_package_bytes,
        };
        // 1. Legacy MisaRin2 CN route
        let legacy_spec = AppMirrorSpec::misarin2();
        let legacy_client = UreqMirrorClient::new(legacy_spec);
        let legacy_origins = vec![StoreOrigin::new(LEGACY_MISARIN_CN_ORIGIN, true)];
        let legacy_loaded = match legacy_client.fetch_index(&legacy_origins, None).unwrap() {
            IndexFetchResult::Loaded(l) => l,
            other => panic!("legacy misarin2 expected Loaded, got {other:?}"),
        };
        assert!(legacy_loaded.from_bootstrap && legacy_loaded.verified_signature);
        assert!(!legacy_loaded.files.is_empty());

        // 2. Unified CN routes for misarin2, erika, enji
        for (spec, sample_ext) in [
            (AppMirrorSpec::misarin2(), ".msr"),
            (AppMirrorSpec::erika(), ".epk"),
            (AppMirrorSpec::enji(), ".enj"),
        ] {
            let cn_origin = StoreOrigin::new(
                format!("{}{}/", DEFAULT_CN_MIRROR_ROOT, spec.app_id),
                true,
            );
            let client = UreqMirrorClient::new(spec.clone());
            let loaded = match client.fetch_index(&[cn_origin.clone()], None).unwrap() {
                IndexFetchResult::Loaded(l) => l,
                other => panic!("{} expected Loaded, got {other:?}", spec.app_id),
            };
            assert!(
                loaded.from_bootstrap && loaded.verified_signature,
                "{} must load verified bootstrap from CN HTTP",
                spec.app_id
            );
            let decoded_icons = decode_inline_icons(&loaded.icons, 512 * 1024);
            assert!(
                !decoded_icons.is_empty(),
                "{} should contain valid inline icons",
                spec.app_id
            );

            // Verify package download if present in signed `files` (required for misarin2 .msr & enji .enj;
            // for erika, verifies .epk if committed to dist/ and always verifies loose plugin files)
            if let Some((pkg_path, pkg_entry)) = loaded
                .files
                .entries()
                .iter()
                .filter(|(p, _)| p.ends_with(sample_ext))
                .min_by_key(|(_, e)| e.size)
            {
                let pkg_bytes = client
                    .fetch_asset(
                        &[cn_origin.clone()],
                        pkg_path,
                        Some(&loaded.files),
                        None,
                        32 * 1024 * 1024,
                    )
                    .unwrap_or_else(|e| {
                        panic!("failed downloading {pkg_path} for {}: {e}", spec.app_id)
                    });
                validate_zip_package_bytes(&pkg_bytes, Some(&pkg_entry.sha256)).unwrap();
            } else {
                assert_eq!(
                    spec.app_id, "erika",
                    "no {sample_ext} package found in {} files",
                    spec.app_id
                );
            }

            // For Erika, also verify loose folder files (main.js & shaders/*.glsl) work via signed SHA-256 over CN HTTP
            if spec.app_id == "erika" {
                let (js_path, _) = loaded
                    .files
                    .entries()
                    .iter()
                    .find(|(p, _)| p.starts_with("plugins/") && p.ends_with("/main.js"))
                    .expect("erika full_plugins mode must retain plugins/*/main.js");
                let js_bytes = client
                    .fetch_asset(
                        &[cn_origin.clone()],
                        js_path,
                        Some(&loaded.files),
                        None,
                        2 * 1024 * 1024,
                    )
                    .unwrap_or_else(|e| panic!("failed downloading erika {js_path}: {e}"));
                assert!(!js_bytes.is_empty());

                let (glsl_path, _) = loaded
                    .files
                    .entries()
                    .iter()
                    .find(|(p, _)| p.starts_with("plugins/") && p.ends_with(".glsl"))
                    .expect("erika full_plugins mode must retain plugins/*/shaders/*.glsl");
                let glsl_bytes = client
                    .fetch_asset(&[cn_origin], glsl_path, Some(&loaded.files), None, 2 * 1024 * 1024)
                    .unwrap_or_else(|e| panic!("failed downloading erika {glsl_path}: {e}"));
                assert!(!glsl_bytes.is_empty());
            }
        }
    }
}
