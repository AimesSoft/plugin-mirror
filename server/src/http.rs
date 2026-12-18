use crate::crypto::verify_github_webhook_signature;
use crate::snapshot::{SignedBlob, mime_for_path, sanitize_repo_rel_path};
use crate::sync::{AppSyncState, MirrorState};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, Response, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio_util::io::ReaderStream;
use tower_http::compression::CompressionLayer;
use tower_http::compression::predicate::Predicate;
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;

pub const HEADER_PLUGIN_REVISION: HeaderName = HeaderName::from_static("x-plugin-revision");
pub const HEADER_PLUGIN_SIGNATURE: HeaderName = HeaderName::from_static("x-plugin-signature");
pub const HEADER_LEGACY_REVISION: HeaderName = HeaderName::from_static("x-misarin-revision");
pub const HEADER_LEGACY_SIGNATURE: HeaderName = HeaderName::from_static("x-misarin-signature");
const HEADER_GITHUB_SIG: &str = "x-hub-signature-256";

const CACHE_BOOTSTRAP_AND_INDEX: &str = "public, max-age=30, stale-while-revalidate=300";
const CACHE_MANIFEST: &str = "public, max-age=30";
const CACHE_STATIC_DEFAULT: &str = "public, max-age=3600";
const CACHE_STATIC_IMMUTABLE: &str = "public, max-age=31536000, immutable";

#[derive(Clone, Copy, Default)]
struct CompressibleContentPredicate;

impl Predicate for CompressibleContentPredicate {
    fn should_compress<B>(&self, response: &Response<B>) -> bool
    where
        B: axum::body::HttpBody,
    {
        if response.headers().contains_key(header::CONTENT_ENCODING) {
            return false;
        }
        let Some(ct) = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        else {
            return false;
        };
        let ct_lower = ct.to_ascii_lowercase();
        ct_lower.starts_with("application/json")
            || ct_lower.starts_with("text/")
            || ct_lower.starts_with("image/svg+xml")
            || ct_lower.starts_with("application/javascript")
    }
}

pub fn build_router(state: Arc<MirrorState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::OPTIONS])
        .allow_headers([
            header::IF_NONE_MATCH,
            header::CONTENT_TYPE,
            HeaderName::from_static(HEADER_GITHUB_SIG),
        ])
        .expose_headers([
            header::ETAG,
            HEADER_PLUGIN_REVISION,
            HEADER_PLUGIN_SIGNATURE,
            HEADER_LEGACY_REVISION,
            HEADER_LEGACY_SIGNATURE,
        ]);

    let compression = CompressionLayer::new()
        .gzip(true)
        .compress_when(CompressibleContentPredicate);

    let global_webhook_route =
        post(handle_global_github_webhook).layer(DefaultBodyLimit::max(1024 * 1024));
    let unified_catch_all = get(handle_dispatch_get)
        .post(handle_dispatch_post)
        .layer(DefaultBodyLimit::max(1024 * 1024));

    Router::new()
        .route("/v1/apps", get(handle_apps_list))
        .route("/v1/status", get(handle_default_status))
        .route("/v1/bootstrap.json", get(handle_default_bootstrap))
        .route("/v1/manifest.json", get(handle_default_manifest))
        .route("/plugins.json", get(handle_default_plugins_index))
        .route("/v1/webhook/github", global_webhook_route)
        .route("/{*path}", unified_catch_all)
        .with_state(state)
        .layer(compression)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatusResponse {
    pub status: String,
    pub app: String,
    pub node: String,
    pub mode: String,
    pub revision: Option<String>,
    pub synced_at: Option<String>,
    pub plugin_count: usize,
    pub file_count: usize,
    pub inline_icon_count: usize,
    pub signed: bool,
    pub pubkey: Option<String>,
    pub last_sync_attempt_at: Option<String>,
    pub last_sync_error: Option<String>,
    pub consecutive_failures: u32,
    pub sync_source: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppsStatusResponse {
    pub node: String,
    pub mode: String,
    pub default_app: Option<String>,
    pub apps: BTreeMap<String, StatusResponse>,
}

fn build_app_status(state: &MirrorState, app: &AppSyncState) -> StatusResponse {
    let snap = app.current_snapshot();
    let rt = app.runtime_status();
    let pubkey = state.signer.as_ref().map(|k| k.pubkey_hex().to_string());

    match snap {
        Some(s) => StatusResponse {
            status: "ok".to_string(),
            app: app.app_id().to_string(),
            node: state.config.node.clone(),
            mode: state.config.mode.as_str().to_string(),
            revision: Some(s.revision.clone()),
            synced_at: Some(s.synced_at.clone()),
            plugin_count: s.plugin_count,
            file_count: s.manifest.files.len(),
            inline_icon_count: s.inline_icon_count,
            signed: state.signer.is_some(),
            pubkey,
            last_sync_attempt_at: rt.last_sync_attempt_at,
            last_sync_error: rt.last_sync_error,
            consecutive_failures: rt.consecutive_failures,
            sync_source: Some(s.source.clone()),
        },
        None => StatusResponse {
            status: "initializing".to_string(),
            app: app.app_id().to_string(),
            node: state.config.node.clone(),
            mode: state.config.mode.as_str().to_string(),
            revision: None,
            synced_at: None,
            plugin_count: 0,
            file_count: 0,
            inline_icon_count: 0,
            signed: state.signer.is_some(),
            pubkey,
            last_sync_attempt_at: rt.last_sync_attempt_at,
            last_sync_error: rt.last_sync_error,
            consecutive_failures: rt.consecutive_failures,
            sync_source: None,
        },
    }
}

async fn handle_apps_list(State(state): State<Arc<MirrorState>>) -> Response<Body> {
    let mut apps = BTreeMap::new();
    for (id, app) in &state.apps {
        apps.insert(id.clone(), build_app_status(&state, app));
    }
    let body = AppsStatusResponse {
        node: state.config.node.clone(),
        mode: state.config.mode.as_str().to_string(),
        default_app: state.config.default_app.clone(),
        apps,
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

async fn handle_default_status(State(state): State<Arc<MirrorState>>) -> Response<Body> {
    let Some(app) = state.default_app() else {
        return (StatusCode::NOT_FOUND, "no default_app configured").into_response();
    };
    serve_app_status(&state, app)
}

async fn handle_default_bootstrap(
    State(state): State<Arc<MirrorState>>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(app) = state.default_app() else {
        return (StatusCode::NOT_FOUND, "no default_app configured").into_response();
    };
    serve_app_bootstrap(app, &headers)
}

async fn handle_default_manifest(
    State(state): State<Arc<MirrorState>>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(app) = state.default_app() else {
        return (StatusCode::NOT_FOUND, "no default_app configured").into_response();
    };
    serve_app_manifest(app, &headers)
}

async fn handle_default_plugins_index(
    State(state): State<Arc<MirrorState>>,
    headers: HeaderMap,
) -> Response<Body> {
    let Some(app) = state.default_app() else {
        return (StatusCode::NOT_FOUND, "no default_app configured").into_response();
    };
    serve_app_plugins_index(app, &headers)
}

fn serve_app_status(state: &MirrorState, app: &AppSyncState) -> Response<Body> {
    let body = build_app_status(state, app);
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

fn serve_app_bootstrap(app: &AppSyncState, headers: &HeaderMap) -> Response<Body> {
    let Some(snap) = app.current_snapshot() else {
        return service_unavailable_response();
    };
    serve_signed_json(
        &snap.bootstrap_json,
        &snap.revision,
        CACHE_BOOTSTRAP_AND_INDEX,
        headers,
    )
}

fn serve_app_manifest(app: &AppSyncState, headers: &HeaderMap) -> Response<Body> {
    let Some(snap) = app.current_snapshot() else {
        return service_unavailable_response();
    };
    serve_signed_json(&snap.manifest_json, &snap.revision, CACHE_MANIFEST, headers)
}

fn serve_app_plugins_index(app: &AppSyncState, headers: &HeaderMap) -> Response<Body> {
    let Some(snap) = app.current_snapshot() else {
        return service_unavailable_response();
    };
    serve_signed_json(
        &snap.plugins_json,
        &snap.revision,
        CACHE_BOOTSTRAP_AND_INDEX,
        headers,
    )
}

fn serve_signed_json(
    blob: &SignedBlob,
    revision: &str,
    cache_control: &'static str,
    req_headers: &HeaderMap,
) -> Response<Body> {
    let is_not_modified = if_none_match_hit(req_headers, &blob.etag);

    let mut builder = Response::builder()
        .status(if is_not_modified {
            StatusCode::NOT_MODIFIED
        } else {
            StatusCode::OK
        })
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::ETAG, &blob.etag)
        .header(header::CACHE_CONTROL, cache_control)
        .header(HEADER_PLUGIN_REVISION, revision)
        .header(HEADER_LEGACY_REVISION, revision);

    if let Some(sig) = &blob.signature {
        builder = builder
            .header(HEADER_PLUGIN_SIGNATURE, sig)
            .header(HEADER_LEGACY_SIGNATURE, sig);
    }

    let body = if is_not_modified {
        Body::empty()
    } else {
        Body::from(blob.body.clone())
    };

    builder
        .body(body)
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[derive(Deserialize)]
struct StaticQuery {
    rev: Option<String>,
}

async fn handle_dispatch_get(
    State(state): State<Arc<MirrorState>>,
    Path(raw_path): Path<String>,
    Query(query): Query<StaticQuery>,
    headers: HeaderMap,
) -> Response<Body> {
    if is_malicious_path(&raw_path) {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }

    if let Some((first, rest)) = raw_path.split_once('/')
        && let Some(app) = state.get_app(first) {
            return dispatch_app_get(&state, app, rest, &query, &headers).await;
        }

    let Some(default_app) = state.default_app() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    serve_app_static_file(default_app, &raw_path, &query, &headers).await
}

async fn dispatch_app_get(
    state: &MirrorState,
    app: &AppSyncState,
    sub_path: &str,
    query: &StaticQuery,
    headers: &HeaderMap,
) -> Response<Body> {
    match sub_path {
        "v1/status" => serve_app_status(state, app),
        "v1/bootstrap.json" => serve_app_bootstrap(app, headers),
        "v1/manifest.json" => serve_app_manifest(app, headers),
        "plugins.json" => serve_app_plugins_index(app, headers),
        _ => serve_app_static_file(app, sub_path, query, headers).await,
    }
}

async fn serve_app_static_file(
    app: &AppSyncState,
    raw_path: &str,
    query: &StaticQuery,
    headers: &HeaderMap,
) -> Response<Body> {
    if is_malicious_path(raw_path) {
        return (StatusCode::BAD_REQUEST, "invalid path").into_response();
    }

    let clean_path = match sanitize_repo_rel_path(raw_path) {
        Ok(p) => p,
        Err(_) => return (StatusCode::NOT_FOUND, "not found").into_response(),
    };

    let Some(snap) = app.current_snapshot() else {
        return service_unavailable_response();
    };

    let Some(entry) = snap.manifest.files.get(&clean_path) else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };

    let etag = format!("\"{}\"", entry.sha256);
    let cache_control = match query.rev.as_deref().map(str::trim) {
        Some(r) if !r.is_empty() => CACHE_STATIC_IMMUTABLE,
        _ => CACHE_STATIC_DEFAULT,
    };

    if if_none_match_hit(headers, &etag) {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, &etag)
            .header(header::CACHE_CONTROL, cache_control)
            .header(HEADER_PLUGIN_REVISION, &snap.revision)
            .header(HEADER_LEGACY_REVISION, &snap.revision)
            .body(Body::empty())
            .unwrap_or_else(|_| Response::new(Body::empty()));
    }

    let file_path = snap.release_dir.join(&clean_path);
    let file = match tokio::fs::File::open(&file_path).await {
        Ok(f) => f,
        Err(err) => {
            tracing::error!(
                app = %app.app_id(),
                path = %file_path.display(),
                error = %err,
                "failed to open snapshot file"
            );
            return (StatusCode::NOT_FOUND, "not found").into_response();
        }
    };

    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    let content_type = mime_for_path(&clean_path);

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, entry.size.to_string())
        .header(header::ETAG, &etag)
        .header(header::CACHE_CONTROL, cache_control)
        .header(HEADER_PLUGIN_REVISION, &snap.revision)
        .header(HEADER_LEGACY_REVISION, &snap.revision)
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn verify_webhook_secret_if_configured(
    state: &MirrorState,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<(), Response<Body>> {
    if let Some(secret) = state
        .config
        .webhook_secret
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        let Some(sig_val) = headers
            .get(HEADER_GITHUB_SIG)
            .and_then(|v| v.to_str().ok())
        else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "accepted": false, "error": "missing X-Hub-Signature-256" })),
            )
                .into_response());
        };
        if !verify_github_webhook_signature(secret, body, sig_val) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "accepted": false, "error": "invalid webhook signature" })),
            )
                .into_response());
        }
    }
    Ok(())
}

async fn handle_global_github_webhook(
    State(state): State<Arc<MirrorState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    if let Err(resp) = verify_webhook_secret_if_configured(&state, &headers, &body) {
        return resp;
    }

    let triggered_apps = state.trigger_webhook_payload(&body);
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "accepted": true,
            "triggered_apps": triggered_apps,
        })),
    )
        .into_response()
}

async fn handle_dispatch_post(
    State(state): State<Arc<MirrorState>>,
    Path(raw_path): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    let Some((app_id, rest)) = raw_path.split_once('/') else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    if rest != "v1/webhook/github" {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    }

    if let Err(resp) = verify_webhook_secret_if_configured(&state, &headers, &body) {
        return resp;
    }

    let Some(app) = state.get_app(app_id) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "accepted": false, "error": "unknown app" })),
        )
            .into_response();
    };

    app.trigger_sync_soon();
    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "accepted": true,
            "app": app_id,
            "triggered_apps": [app_id],
        })),
    )
        .into_response()
}

fn service_unavailable_response() -> Response<Body> {
    let mut resp = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "error": "mirror snapshot not ready yet" })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

fn is_malicious_path(raw: &str) -> bool {
    if raw.is_empty() || raw.starts_with('/') || raw.contains('\\') || raw.contains('\0') {
        return true;
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return true;
        }
    }
    false
}

/// RFC 9110 weak comparison for `If-None-Match`.
pub fn if_none_match_hit(headers: &HeaderMap, current_etag: &str) -> bool {
    let current_norm = strip_weak_prefix(current_etag.trim());
    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let candidate = item.trim();
            if candidate == "*" {
                return true;
            }
            if strip_weak_prefix(candidate) == current_norm {
                return true;
            }
        }
    }
    false
}

fn strip_weak_prefix(tag: &str) -> &str {
    tag.strip_prefix("W/")
        .or_else(|| tag.strip_prefix("w/"))
        .unwrap_or(tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_none_match_variants() {
        let mut h = HeaderMap::new();
        h.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"abc123\""));
        assert!(if_none_match_hit(&h, "\"abc123\""));
        assert!(!if_none_match_hit(&h, "\"def456\""));

        let mut h_weak = HeaderMap::new();
        h_weak.insert(
            header::IF_NONE_MATCH,
            HeaderValue::from_static("\"other\", W/\"abc123\""),
        );
        assert!(if_none_match_hit(&h_weak, "\"abc123\""));

        let mut h_star = HeaderMap::new();
        h_star.insert(header::IF_NONE_MATCH, HeaderValue::from_static("*"));
        assert!(if_none_match_hit(&h_star, "\"anything\""));
    }

    #[test]
    fn malicious_path_detection() {
        assert!(is_malicious_path("../secret"));
        assert!(is_malicious_path("plugins/../secret"));
        assert!(is_malicious_path("/etc/passwd"));
        assert!(is_malicious_path("plugins\\secret"));
        assert!(is_malicious_path(".git/config"));
        assert!(is_malicious_path("plugins/.env"));
        assert!(!is_malicious_path("erika/v1/bootstrap.json"));
        assert!(!is_malicious_path("plugins/demo/icon.svg"));
    }
}
