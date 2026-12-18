use aimes_plugin_mirror::config::{AppConfig, Config, FilterMode, SyncMode};
use aimes_plugin_mirror::crypto::{
    MirrorSigner, parse_verifying_key_hex, sha256_hex, verify_signature_base64,
};
use aimes_plugin_mirror::http::{AppsStatusResponse, StatusResponse, build_router};
use aimes_plugin_mirror::snapshot::{BootstrapPayload, Manifest};
use aimes_plugin_mirror::sync::{MirrorState, SyncOutcome};
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

const TEST_SEED_HEX: &str =
    "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff";

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["-c", "core.excludesfile=/dev/null"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_base(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    run_git(dir, &["init", "-b", "main"]);
    run_git(dir, &["config", "user.name", "Test"]);
    run_git(dir, &["config", "user.email", "test@example.com"]);
}

fn init_misarin_style_repo(dir: &Path) -> String {
    init_git_base(dir);

    fs::create_dir_all(dir.join("dist")).unwrap();
    fs::create_dir_all(dir.join("plugins/demo-a/assets")).unwrap();
    fs::create_dir_all(dir.join("plugins/demo-a/media")).unwrap();
    fs::create_dir_all(dir.join("brushes/brush-b/brushes")).unwrap();
    fs::create_dir_all(dir.join("tools")).unwrap();

    let pkg_a = b"FAKE_MSR_PACKAGE_A_PAYLOAD_1234567890";
    let pkg_b = b"FAKE_MSR_PACKAGE_B_PAYLOAD_ABCDEFGHIJ";
    fs::write(dir.join("dist/demo-a-1.0.0.msr"), pkg_a).unwrap();
    fs::write(dir.join("dist/brush-b-1.0.0.msr"), pkg_b).unwrap();

    let svg_icon = b"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><rect width=\"16\" height=\"16\" fill=\"#ff0000\"/></svg>";
    let png_icon = b"\x89PNG\r\n\x1a\nFAKEPNGDATA";
    fs::write(dir.join("plugins/demo-a/icon.svg"), svg_icon).unwrap();
    fs::write(dir.join("plugins/demo-a/README.md"), "# Demo A\n").unwrap();
    fs::write(dir.join("plugins/demo-a/main.js"), "console.log('raw src');\n").unwrap();
    fs::write(dir.join("plugins/demo-a/assets/model.glb"), b"RAW_GLB").unwrap();
    fs::write(dir.join("plugins/demo-a/media/shot.png"), b"SHOT").unwrap();
    fs::write(dir.join("brushes/brush-b/icon.png"), png_icon).unwrap();
    fs::write(dir.join("brushes/brush-b/pack.json"), r#"{"id":"brush-b"}"#).unwrap();
    fs::write(dir.join("brushes/brush-b/brush_lang.json"), r#"{}"#).unwrap();
    fs::write(dir.join("brushes/brush-b/raw.bundle"), b"RAW_BUNDLE").unwrap();
    fs::write(dir.join("brushes/brush-b/brushes/preset.kpp"), b"KPP").unwrap();
    fs::write(dir.join("tools/pack.py"), "print('secret tool')\n").unwrap();
    fs::write(dir.join(".gitignore"), "*.tmp\n").unwrap();
    fs::write(dir.join("README.md"), "# Root Repo Readme\n").unwrap();

    let plugins_json = serde_json::json!({
        "version": 1,
        "plugins": [
            {
                "id": "demo-a",
                "title": "Demo A",
                "version": "1.0.0",
                "path": "plugins/demo-a",
                "icon": "icon.svg",
                "package": "dist/demo-a-1.0.0.msr",
                "sha256": sha256_hex(pkg_a),
                "size": pkg_a.len()
            },
            {
                "id": "brush-b",
                "title": "Brush B",
                "version": "1.0.0",
                "path": "brushes/brush-b",
                "icon": "./icon.png",
                "package": "dist/brush-b-1.0.0.msr",
                "sha256": sha256_hex(pkg_b),
                "size": pkg_b.len()
            }
        ]
    });
    fs::write(
        dir.join("plugins.json"),
        serde_json::to_vec_pretty(&plugins_json).unwrap(),
    )
    .unwrap();

    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial misarin plugins"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn init_erika_style_repo(dir: &Path) -> String {
    init_git_base(dir);

    fs::create_dir_all(dir.join("dist")).unwrap();
    fs::create_dir_all(dir.join("plugins/erika.bloom/shaders")).unwrap();
    fs::create_dir_all(dir.join("plugins/erika.bloom/media")).unwrap();
    fs::create_dir_all(dir.join("tools")).unwrap();

    fs::write(dir.join("dist/erika.bloom-1.0.0.epk"), b"EPK_ARCHIVE_BYTES").unwrap();
    fs::write(
        dir.join("plugins/erika.bloom/pack.json"),
        r#"{"id":"erika.bloom","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        dir.join("plugins/erika.bloom/main.js"),
        "export function activate() { return true; }\n",
    )
    .unwrap();
    fs::write(
        dir.join("plugins/erika.bloom/shaders/bloom.glsl"),
        "void main() { gl_FragColor = vec4(1.0); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("plugins/erika.bloom/icon.png"),
        b"\x89PNG\r\n\x1a\nERIKAICON",
    )
    .unwrap();
    fs::write(dir.join("plugins/erika.bloom/README.md"), "# Bloom Shader\n").unwrap();
    fs::write(dir.join("plugins/erika.bloom/media/demo.gif"), b"GIF89aDEMO").unwrap();
    fs::write(dir.join("plugins/erika.bloom/.DS_Store"), b"MAC_JUNK").unwrap();
    fs::write(dir.join("plugins/erika.bloom/raw.bundle"), b"UNREF_BUNDLE").unwrap();
    fs::write(dir.join("tools/build.py"), "print('build')\n").unwrap();
    fs::write(dir.join(".gitignore"), ".DS_Store\n").unwrap();
    fs::write(dir.join("README.md"), "# Root Repo Readme\n").unwrap();

    // Note: Erika plugins.json has neither `package` nor `sha256`
    let plugins_json = serde_json::json!({
        "version": 1,
        "plugins": [
            {
                "id": "erika.bloom",
                "name": "Bloom Shader",
                "version": "1.0.0",
                "icon": "icon.png",
                "main": "main.js",
                "path": "plugins/erika.bloom",
                "media": [{ "src": "media/demo.gif", "kind": "gif" }]
            }
        ]
    });
    fs::write(
        dir.join("plugins.json"),
        serde_json::to_vec_pretty(&plugins_json).unwrap(),
    )
    .unwrap();

    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial erika plugins"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn init_enji_style_repo(dir: &Path) -> String {
    init_git_base(dir);

    fs::create_dir_all(dir.join("dist")).unwrap();
    fs::create_dir_all(dir.join("plugins/enji.cover_pulse")).unwrap();

    fs::write(
        dir.join("dist/enji.cover_pulse-1.1.0.enj"),
        b"ENJ_PACKAGE_BYTES",
    )
    .unwrap();
    fs::write(
        dir.join("plugins/enji.cover_pulse/icon.png"),
        b"\x89PNG\r\n\x1a\nENJIICON",
    )
    .unwrap();
    fs::write(
        dir.join("plugins/enji.cover_pulse/main.js"),
        "export default {};\n",
    )
    .unwrap();

    // Note: Enji plugins.json declares `package` without `sha256`
    let plugins_json = serde_json::json!({
        "version": 1,
        "plugins": [
            {
                "id": "enji.cover_pulse",
                "name": "封面律动",
                "version": "1.1.0",
                "icon": "icon.png",
                "main": "main.js",
                "package": "dist/enji.cover_pulse-1.1.0.enj",
                "path": "plugins/enji.cover_pulse"
            }
        ]
    });
    fs::write(
        dir.join("plugins.json"),
        serde_json::to_vec_pretty(&plugins_json).unwrap(),
    )
    .unwrap();

    run_git(dir, &["add", "."]);
    run_git(dir, &["commit", "-m", "initial enji plugins"]);
    run_git(dir, &["rev-parse", "HEAD"])
}

fn write_test_key_file(dir: &Path) -> PathBuf {
    let key_path = dir.join("signing.key");
    fs::write(&key_path, format!("{TEST_SEED_HEX}\n")).unwrap();
    key_path
}

fn make_app_config(id: &str, repo_url: String, filter_mode: FilterMode) -> AppConfig {
    AppConfig {
        id: id.to_string(),
        repo_url,
        branch: "main".to_string(),
        filter_mode,
        include_prefixes: Vec::new(),
        exclude_prefixes: Vec::new(),
        exclude_extensions: Vec::new(),
        upstream_url: None,
        blob_sources: Vec::new(),
        sync_interval_secs: None,
        external_assets: None,
    }
}

fn sign_github_hmac(secret: &str, body: &[u8]) -> String {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn filter_modes_package_only_vs_full_plugins_and_bootstrap_files_dual_signatures() {
    let tmp = TempDir::new().unwrap();
    let misarin_repo = tmp.path().join("misarin-repo");
    let erika_repo = tmp.path().join("erika-repo");
    let enji_repo = tmp.path().join("enji-repo");

    let rev_misarin = init_misarin_style_repo(&misarin_repo);
    let rev_erika = init_erika_style_repo(&erika_repo);
    let rev_enji = init_enji_style_repo(&enji_repo);

    let key_file = write_test_key_file(tmp.path());
    let signer = MirrorSigner::from_key_file(&key_file).unwrap();
    let vk = parse_verifying_key_hex(signer.pubkey_hex()).unwrap();

    let cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        mode: SyncMode::Upstream,
        node: "jp".to_string(),
        data_dir: tmp.path().join("data"),
        default_app: Some("misarin2".to_string()),
        sync_interval_secs: 3600,
        signing_key_file: Some(key_file),
        verify_pubkey_hex: None,
        webhook_secret: Some("wh-secret".to_string()),
        upstream_base_url: None,
        max_inline_icon_bytes: 262_144,
        max_total_inline_icons_bytes: 2_097_152,
        apps: vec![
            make_app_config(
                "misarin2",
                misarin_repo.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
            make_app_config(
                "erika",
                erika_repo.to_string_lossy().to_string(),
                FilterMode::FullPlugins,
            ),
            make_app_config(
                "enji",
                enji_repo.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
        ],
    };

    let state = MirrorState::new(cfg).unwrap();
    for app in state.apps.values() {
        app.sync_once().await.unwrap();
    }

    // 1. Verify PackageOnly filtering on misarin2
    let m_snap = state.get_app("misarin2").unwrap().current_snapshot().unwrap();
    assert_eq!(m_snap.revision, rev_misarin);
    assert!(m_snap.manifest.files.contains_key("plugins.json"));
    assert!(m_snap.manifest.files.contains_key("dist/demo-a-1.0.0.msr"));
    assert!(m_snap.manifest.files.contains_key("plugins/demo-a/icon.svg"));
    assert!(m_snap.manifest.files.contains_key("plugins/demo-a/media/shot.png"));
    assert!(m_snap.manifest.files.contains_key("brushes/brush-b/pack.json"));
    assert!(m_snap.manifest.files.contains_key("brushes/brush-b/brush_lang.json"));
    assert!(!m_snap.manifest.files.contains_key("plugins/demo-a/main.js"));
    assert!(!m_snap.manifest.files.contains_key("plugins/demo-a/assets/model.glb"));
    assert!(!m_snap.manifest.files.contains_key("brushes/brush-b/raw.bundle"));
    assert!(!m_snap.manifest.files.contains_key("brushes/brush-b/brushes/preset.kpp"));
    assert!(!m_snap.manifest.files.contains_key("tools/pack.py"));
    assert!(!m_snap.manifest.files.contains_key("README.md"));

    // 2. Verify FullPlugins filtering on erika preserves main.js, shaders/*.glsl, pack.json, dist/*.epk
    let e_snap = state.get_app("erika").unwrap().current_snapshot().unwrap();
    assert_eq!(e_snap.revision, rev_erika);
    for expected in [
        "plugins.json",
        "dist/erika.bloom-1.0.0.epk",
        "plugins/erika.bloom/pack.json",
        "plugins/erika.bloom/main.js",
        "plugins/erika.bloom/shaders/bloom.glsl",
        "plugins/erika.bloom/icon.png",
        "plugins/erika.bloom/README.md",
        "plugins/erika.bloom/media/demo.gif",
    ] {
        assert!(
            e_snap.manifest.files.contains_key(expected),
            "erika full_plugins snapshot missing expected file '{expected}'"
        );
    }
    for excluded in [
        "plugins/erika.bloom/.DS_Store",
        "plugins/erika.bloom/raw.bundle",
        "tools/build.py",
        ".gitignore",
        "README.md",
    ] {
        assert!(
            !e_snap.manifest.files.contains_key(excluded),
            "erika full_plugins snapshot should exclude '{excluded}'"
        );
    }

    // 3. Verify enji (package declared without sha256) passes cleanly
    let enji_snap = state.get_app("enji").unwrap().current_snapshot().unwrap();
    assert_eq!(enji_snap.revision, rev_enji);
    assert!(enji_snap.manifest.files.contains_key("dist/enji.cover_pulse-1.1.0.enj"));
    assert!(!enji_snap.manifest.files.contains_key("plugins/enji.cover_pulse/main.js"));

    // 4. Verify bootstrap.json contains `app`, `icons`, and exact `files` matching manifest.json
    let router = build_router(Arc::clone(&state));
    let boot_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/erika/v1/bootstrap.json")
                .header(header::ORIGIN, "https://app.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), StatusCode::OK);

    // Verify dual signature & revision headers + CORS exposure
    let expose = boot_resp
        .headers()
        .get(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        .unwrap()
        .to_str()
        .unwrap()
        .to_ascii_lowercase();
    for h in [
        "etag",
        "x-plugin-revision",
        "x-plugin-signature",
        "x-misarin-revision",
        "x-misarin-signature",
    ] {
        assert!(expose.contains(h), "CORS expose_headers missing {h}: {expose}");
    }

    assert_eq!(
        boot_resp.headers().get("x-plugin-revision").unwrap(),
        rev_erika.as_str()
    );
    assert_eq!(
        boot_resp.headers().get("x-misarin-revision").unwrap(),
        rev_erika.as_str()
    );
    let plugin_sig = boot_resp
        .headers()
        .get("x-plugin-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let legacy_sig = boot_resp
        .headers()
        .get("x-misarin-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(plugin_sig, legacy_sig);

    let etag = boot_resp
        .headers()
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let boot_bytes = axum::body::to_bytes(boot_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    verify_signature_base64(&vk, &boot_bytes, &plugin_sig).unwrap();

    let boot_payload: BootstrapPayload = serde_json::from_slice(&boot_bytes).unwrap();
    assert_eq!(boot_payload.version, 1);
    assert_eq!(boot_payload.app, "erika");
    assert_eq!(boot_payload.revision, rev_erika);
    assert_eq!(boot_payload.files, e_snap.manifest.files);
    assert!(boot_payload.icons.contains_key("erika.bloom"));
    assert_eq!(boot_payload.icons["erika.bloom"].mime, "image/png");
    assert_eq!(
        BASE64_STANDARD
            .decode(&boot_payload.icons["erika.bloom"].base64)
            .unwrap(),
        b"\x89PNG\r\n\x1a\nERIKAICON"
    );

    // Conditional 304 check
    let resp_304 = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/erika/v1/bootstrap.json")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);

    // 5. Verify multi-app routing & default_app legacy root compatibility with zero conflicts
    let apps_resp = router
        .clone()
        .oneshot(Request::builder().uri("/v1/apps").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(apps_resp.status(), StatusCode::OK);
    let apps_body: AppsStatusResponse = serde_json::from_slice(
        &axum::body::to_bytes(apps_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(apps_body.node, "jp");
    assert_eq!(apps_body.mode, "upstream");
    assert_eq!(apps_body.default_app.as_deref(), Some("misarin2"));
    assert_eq!(apps_body.apps.len(), 3);
    assert_eq!(
        apps_body.apps["misarin2"].revision.as_deref(),
        Some(rev_misarin.as_str())
    );
    assert_eq!(
        apps_body.apps["erika"].revision.as_deref(),
        Some(rev_erika.as_str())
    );
    assert_eq!(
        apps_body.apps["enji"].revision.as_deref(),
        Some(rev_enji.as_str())
    );

    // Legacy root endpoints serve default_app (misarin2)
    let root_status_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(root_status_resp.status(), StatusCode::OK);
    let root_status: StatusResponse = serde_json::from_slice(
        &axum::body::to_bytes(root_status_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(root_status.app, "misarin2");
    assert_eq!(root_status.revision.as_deref(), Some(rev_misarin.as_str()));

    for legacy_uri in [
        "/v1/bootstrap.json",
        "/v1/manifest.json",
        "/plugins.json",
        "/dist/demo-a-1.0.0.msr",
        "/plugins/demo-a/icon.svg",
        "/brushes/brush-b/icon.png",
    ] {
        let resp = router
            .clone()
            .oneshot(Request::builder().uri(legacy_uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "legacy root route {legacy_uri} failed"
        );
        assert_eq!(
            resp.headers().get("x-plugin-revision").unwrap(),
            rev_misarin.as_str()
        );
    }

    // App-prefixed static routes serve their own app content & MIME types
    let glsl_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/erika/plugins/erika.bloom/shaders/bloom.glsl?rev={rev_erika}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(glsl_resp.status(), StatusCode::OK);
    assert_eq!(
        glsl_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        glsl_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "public, max-age=31536000, immutable"
    );

    let epk_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/erika/dist/erika.bloom-1.0.0.epk")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(epk_resp.status(), StatusCode::OK);
    assert_eq!(
        epk_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );

    let enj_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/enji/dist/enji.cover_pulse-1.1.0.enj")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enj_resp.status(), StatusCode::OK);
    assert_eq!(
        enj_resp.headers().get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );

    // Path traversal / hidden / tools blocked for both root and app-prefixed routes
    for bad in [
        "/..%2Fetc%2Fpasswd",
        "/erika/..%2Fetc%2Fpasswd",
        "/erika/.DS_Store",
        "/erika/tools/build.py",
        "/.git/config",
        "/tools/pack.py",
    ] {
        let resp = router
            .clone()
            .oneshot(Request::builder().uri(bad).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "expected 400/404 for {bad}, got {}",
            resp.status()
        );
    }

    // 6. Tampered .msr in misarin2 must be rejected while preserving rev_misarin
    fs::write(
        misarin_repo.join("dist/demo-a-1.0.0.msr"),
        b"TAMPERED_MALICIOUS",
    )
    .unwrap();
    run_git(&misarin_repo, &["add", "."]);
    run_git(&misarin_repo, &["commit", "-m", "tamper"]);
    let err = state
        .get_app("misarin2")
        .unwrap()
        .sync_once()
        .await
        .unwrap_err();
    assert!(err.contains("sha256 mismatch"), "got: {err}");
    assert_eq!(
        state
            .get_app("misarin2")
            .unwrap()
            .current_snapshot()
            .unwrap()
            .revision,
        rev_misarin
    );
}

#[tokio::test]
async fn upstream_to_downstream_http_sync_shared_cas_reuse_and_cross_app_gc_safety() {
    let tmp = TempDir::new().unwrap();
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");

    // Both repo_a and repo_b share an identical payload blob to test cross-app CAS reuse & GC safety
    let shared_payload = b"SHARED_CROSS_APP_BLOB_PAYLOAD_999999999999";
    let shared_sha = sha256_hex(shared_payload);
    let orphan_payload = b"ORPHAN_ONLY_IN_APP_A_REV1_PAYLOAD";
    let orphan_sha = sha256_hex(orphan_payload);

    // Init repo_a
    init_git_base(&repo_a);
    fs::create_dir_all(repo_a.join("dist")).unwrap();
    fs::write(repo_a.join("dist/shared.epk"), shared_payload).unwrap();
    fs::write(repo_a.join("dist/orphan.epk"), orphan_payload).unwrap();
    fs::write(
        repo_a.join("plugins.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "plugins": [
                { "id": "p-shared", "package": "dist/shared.epk", "sha256": shared_sha },
                { "id": "p-orphan", "package": "dist/orphan.epk", "sha256": orphan_sha }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    run_git(&repo_a, &["add", "."]);
    run_git(&repo_a, &["commit", "-m", "a rev1"]);
    let a_rev1 = run_git(&repo_a, &["rev-parse", "HEAD"]);

    // Init repo_b with the same shared blob
    init_git_base(&repo_b);
    fs::create_dir_all(repo_b.join("dist")).unwrap();
    fs::write(repo_b.join("dist/shared-copy.epk"), shared_payload).unwrap();
    fs::write(
        repo_b.join("plugins.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "version": 1,
            "plugins": [
                { "id": "b-shared", "package": "dist/shared-copy.epk", "sha256": shared_sha }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    run_git(&repo_b, &["add", "."]);
    run_git(&repo_b, &["commit", "-m", "b rev1"]);
    let b_rev1 = run_git(&repo_b, &["rev-parse", "HEAD"]);

    let key_file = write_test_key_file(tmp.path());
    let signer = MirrorSigner::from_key_file(&key_file).unwrap();
    let vk = parse_verifying_key_hex(signer.pubkey_hex()).unwrap();

    // Start live upstream HTTP server
    let upstream_cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        mode: SyncMode::Upstream,
        node: "jp".to_string(),
        data_dir: tmp.path().join("upstream-data"),
        default_app: Some("app_a".to_string()),
        sync_interval_secs: 3600,
        signing_key_file: Some(key_file.clone()),
        verify_pubkey_hex: None,
        webhook_secret: None,
        upstream_base_url: None,
        max_inline_icon_bytes: 262_144,
        max_total_inline_icons_bytes: 2_097_152,
        apps: vec![
            make_app_config(
                "app_a",
                repo_a.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
            make_app_config(
                "app_b",
                repo_b.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
        ],
    };
    let upstream_state = MirrorState::new(upstream_cfg).unwrap();
    upstream_state.get_app("app_a").unwrap().sync_once().await.unwrap();
    upstream_state.get_app("app_b").unwrap().sync_once().await.unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let upstream_base_url = format!("http://{addr}");
    let upstream_router = build_router(Arc::clone(&upstream_state));
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, upstream_router).await.unwrap();
    });

    // Verify gzip + Ed25519 signature via real reqwest client
    let client = reqwest::Client::builder().gzip(true).build().unwrap();
    let boot_resp = client
        .get(format!("{upstream_base_url}/app_a/v1/bootstrap.json"))
        .header(header::ACCEPT_ENCODING, "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(boot_resp.status(), reqwest::StatusCode::OK);
    let boot_sig = boot_resp
        .headers()
        .get("x-plugin-signature")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let boot_raw = boot_resp.bytes().await.unwrap();
    verify_signature_base64(&vk, &boot_raw, &boot_sig).unwrap();

    // Downstream server pointing to upstream_base_url
    let downstream_data = tmp.path().join("downstream-data");
    let downstream_cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        mode: SyncMode::Downstream,
        node: "cn".to_string(),
        data_dir: downstream_data.clone(),
        default_app: Some("app_a".to_string()),
        sync_interval_secs: 3600,
        signing_key_file: Some(key_file.clone()),
        verify_pubkey_hex: None,
        webhook_secret: None,
        upstream_base_url: Some(upstream_base_url.clone()),
        max_inline_icon_bytes: 262_144,
        max_total_inline_icons_bytes: 2_097_152,
        apps: vec![
            make_app_config(
                "app_a",
                repo_a.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
            make_app_config(
                "app_b",
                repo_b.to_string_lossy().to_string(),
                FilterMode::PackageOnly,
            ),
        ],
    };
    let downstream_state = MirrorState::new(downstream_cfg.clone()).unwrap();

    // 1. Sync app_a first -> downloads shared.epk, orphan.epk, plugins.json into shared CAS
    let out_a1 = downstream_state
        .get_app("app_a")
        .unwrap()
        .sync_once()
        .await
        .unwrap();
    match out_a1 {
        SyncOutcome::Updated {
            revision,
            source,
            reused_files,
            downloaded_files,
        } => {
            assert_eq!(revision, a_rev1);
            assert_eq!(source, "upstream");
            assert_eq!(reused_files, 0);
            assert_eq!(downloaded_files, 3);
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // 2. Sync app_b -> MUST reuse `shared_payload` from shared CAS without re-downloading!
    let out_b1 = downstream_state
        .get_app("app_b")
        .unwrap()
        .sync_once()
        .await
        .unwrap();
    match out_b1 {
        SyncOutcome::Updated {
            revision,
            source,
            reused_files,
            downloaded_files,
        } => {
            assert_eq!(revision, b_rev1);
            assert_eq!(source, "upstream");
            assert_eq!(reused_files, 1, "app_b must reuse shared blob from CAS");
            assert_eq!(downloaded_files, 1, "app_b should only download its plugins.json");
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    let blobs_dir = downstream_data.join("blobs");
    assert!(blobs_dir.join(&shared_sha).is_file());
    assert!(blobs_dir.join(&orphan_sha).is_file());

    // 3. Advance app_a by 3 more commits that remove BOTH shared.epk and orphan.epk
    // so app_a's retained 3 releases no longer reference either blob!
    fs::remove_file(repo_a.join("dist/shared.epk")).unwrap();
    fs::remove_file(repo_a.join("dist/orphan.epk")).unwrap();
    for i in 2..=4 {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let p = format!("APP_A_NEW_PAYLOAD_V{i}");
        let p_sha = sha256_hex(p.as_bytes());
        fs::write(repo_a.join("dist/new.epk"), p.as_bytes()).unwrap();
        fs::write(
            repo_a.join("plugins.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "plugins": [
                    { "id": "p-new", "package": "dist/new.epk", "sha256": p_sha }
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        run_git(&repo_a, &["add", "-A"]);
        run_git(&repo_a, &["commit", "-m", &format!("a rev{i}")]);

        upstream_state.get_app("app_a").unwrap().sync_once().await.unwrap();
        downstream_state.get_app("app_a").unwrap().sync_once().await.unwrap();
    }

    // Explicitly invoke GC too to verify idempotence & cross-app safety
    let _ = downstream_state.gc_shared_blobs().await.unwrap();

    // Critical assertion:
    // - `orphan_sha` (no longer referenced by ANY app) MUST be deleted!
    // - `shared_sha` (no longer referenced by app_a, STILL referenced by app_b) MUST SURVIVE!
    assert!(
        !blobs_dir.join(&orphan_sha).exists(),
        "orphan blob not referenced by any app should have been pruned"
    );
    assert!(
        blobs_dir.join(&shared_sha).is_file(),
        "shared blob still referenced by app_b must NOT be deleted when app_a prunes releases"
    );

    // 4. Verify zero-downtime restart recovery loads both apps from disk
    let restarted = MirrorState::new(downstream_cfg).unwrap();
    let loaded_b = restarted.get_app("app_b").unwrap().current_snapshot().unwrap();
    assert_eq!(loaded_b.revision, b_rev1);
    assert_eq!(loaded_b.source, "disk");
    let loaded_manifest: Manifest =
        serde_json::from_slice(&loaded_b.manifest_json.body).unwrap();
    assert_eq!(loaded_manifest.files["dist/shared-copy.epk"].sha256, shared_sha);

    // 5. Verify downstream rejects mismatched Ed25519 signature
    let wrong_key = tmp.path().join("wrong.key");
    fs::write(
        &wrong_key,
        "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
    )
    .unwrap();
    let bad_ds_cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        mode: SyncMode::Downstream,
        node: "cn".to_string(),
        data_dir: tmp.path().join("bad-ds-data"),
        default_app: None,
        sync_interval_secs: 3600,
        signing_key_file: Some(wrong_key),
        verify_pubkey_hex: None,
        webhook_secret: None,
        upstream_base_url: Some(upstream_base_url),
        max_inline_icon_bytes: 262_144,
        max_total_inline_icons_bytes: 2_097_152,
        apps: vec![make_app_config(
            "app_b",
            tmp.path().join("nonexistent-git").to_string_lossy().to_string(),
            FilterMode::PackageOnly,
        )],
    };
    let bad_ds = MirrorState::new(bad_ds_cfg).unwrap();
    let err = bad_ds.get_app("app_b").unwrap().sync_once().await.unwrap_err();
    assert!(
        err.contains("signature rejected"),
        "expected signature rejected error, got: {err}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn webhook_routing_by_repository_full_name_and_per_app_endpoint() {
    let tmp = TempDir::new().unwrap();
    let secret = "super-webhook-secret";

    let cfg = Config {
        listen: "127.0.0.1:0".to_string(),
        mode: SyncMode::Upstream,
        node: "jp".to_string(),
        data_dir: tmp.path().join("wh-data"),
        default_app: Some("misarin2".to_string()),
        sync_interval_secs: 3600,
        signing_key_file: None,
        verify_pubkey_hex: None,
        webhook_secret: Some(secret.to_string()),
        upstream_base_url: None,
        max_inline_icon_bytes: 262_144,
        max_total_inline_icons_bytes: 2_097_152,
        apps: vec![
            make_app_config(
                "misarin2",
                "https://github.com/AimesSoft/misarin2_plugin.git".to_string(),
                FilterMode::PackageOnly,
            ),
            make_app_config(
                "erika",
                "https://github.com/AimesSoft/erika_plugins.git".to_string(),
                FilterMode::FullPlugins,
            ),
            make_app_config(
                "enji",
                "https://github.com/MCDFsteve/enji-plugins.git".to_string(),
                FilterMode::PackageOnly,
            ),
        ],
    };

    let state = MirrorState::new(cfg).unwrap();
    let router = build_router(Arc::clone(&state));

    // 1. Invalid HMAC rejected with 401
    let body_erika = serde_json::to_vec(&serde_json::json!({
        "ref": "refs/heads/main",
        "repository": {
            "full_name": "AimesSoft/erika_plugins",
            "html_url": "https://github.com/AimesSoft/erika_plugins",
            "clone_url": "https://github.com/AimesSoft/erika_plugins.git"
        }
    }))
    .unwrap();
    let unauth = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/github")
                .header("x-hub-signature-256", "sha256=deadbeef")
                .body(Body::from(body_erika.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 2. Global webhook routes by repository.full_name -> wakes ONLY erika
    let erika_wait = state.get_app("erika").unwrap().sync_notify.notified();
    let misarin_wait = state.get_app("misarin2").unwrap().sync_notify.notified();
    tokio::pin!(erika_wait);
    tokio::pin!(misarin_wait);

    let sig_erika = sign_github_hmac(secret, &body_erika);
    let resp_erika = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/github")
                .header("x-hub-signature-256", sig_erika)
                .body(Body::from(body_erika))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_erika.status(), StatusCode::ACCEPTED);
    let json_erika: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_erika.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_erika["triggered_apps"], serde_json::json!(["erika"]));

    // erika notifier fired; misarin2 did not
    tokio::time::timeout(std::time::Duration::from_millis(100), erika_wait)
        .await
        .expect("erika sync_notify should have fired");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(30), misarin_wait)
            .await
            .is_err(),
        "misarin2 sync_notify should not have fired"
    );

    // 3. Global webhook without repository info wakes ALL apps
    let body_generic = br#"{"ref":"refs/heads/main"}"#;
    let sig_generic = sign_github_hmac(secret, body_generic);
    let resp_all = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/github")
                .header("x-hub-signature-256", sig_generic)
                .body(Body::from(body_generic.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_all.status(), StatusCode::ACCEPTED);
    let json_all: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_all.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        json_all["triggered_apps"],
        serde_json::json!(["enji", "erika", "misarin2"])
    );

    // 4. Per-app explicit webhook endpoint POST /{app}/v1/webhook/github
    let body_ping = br#"{"zen":"ok"}"#;
    let sig_ping = sign_github_hmac(secret, body_ping);
    let resp_enji = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/enji/v1/webhook/github")
                .header("x-hub-signature-256", &sig_ping)
                .body(Body::from(body_ping.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_enji.status(), StatusCode::ACCEPTED);
    let json_enji: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp_enji.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(json_enji["app"], "enji");

    let resp_unknown = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/unknown_app/v1/webhook/github")
                .header("x-hub-signature-256", &sig_ping)
                .body(Body::from(body_ping.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unknown.status(), StatusCode::NOT_FOUND);
}

#[test]
fn print_pubkey_cli_and_deploy_toml_templates_validate() {
    let tmp = TempDir::new().unwrap();
    let key_file = write_test_key_file(tmp.path());
    let expected_pubkey = MirrorSigner::from_key_file(&key_file)
        .unwrap()
        .pubkey_hex()
        .to_string();

    let bin = env!("CARGO_BIN_EXE_aimes-plugin-mirror");
    let cli_out = Command::new(bin)
        .args(["--signing-key-file"])
        .arg(&key_file)
        .arg("--print-pubkey")
        .output()
        .expect("run --print-pubkey");
    assert!(cli_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&cli_out.stdout).trim(),
        expected_pubkey
    );

    // Validate shipped deploy/repos-jp.toml and deploy/repos-cn.toml
    let deploy_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("deploy");
    for file in ["repos-jp.toml", "repos-cn.toml"] {
        let cfg = Config::from_toml_file(&deploy_dir.join(file))
            .unwrap_or_else(|e| panic!("failed to parse {file}: {e}"));
        cfg.validate()
            .unwrap_or_else(|e| panic!("validation failed for {file}: {e}"));
        assert_eq!(cfg.default_app.as_deref(), Some("misarin2"));
        assert_eq!(cfg.apps.len(), 3);
    }
}
