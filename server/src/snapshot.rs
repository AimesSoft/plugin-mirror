use crate::config::{AppConfig, FilterMode};
use crate::crypto::{MirrorSigner, is_valid_sha256_hex, sha256_file, strong_etag_32};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

pub const MIRROR_META_DIR: &str = ".mirror-meta";
const RELEASES_TO_KEEP: usize = 3;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub fn next_temp_suffix() -> String {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}.{}", std::process::id(), seq)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestEntry {
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    pub revision: String,
    pub synced_at: String,
    pub files: BTreeMap<String, ManifestEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InlineIcon {
    pub path: String,
    pub mime: String,
    pub base64: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BootstrapPayload {
    pub version: u32,
    pub app: String,
    pub revision: String,
    pub synced_at: String,
    pub index: serde_json::Value,
    pub icons: BTreeMap<String, InlineIcon>,
    pub files: BTreeMap<String, ManifestEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PersistedMeta {
    #[serde(default)]
    pub app: Option<String>,
    pub revision: String,
    pub synced_at: String,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct SignedBlob {
    pub body: Bytes,
    pub etag: String,
    pub signature: Option<String>,
}

impl SignedBlob {
    pub fn new(raw: Vec<u8>, signer: Option<&MirrorSigner>) -> Self {
        let etag = strong_etag_32(&raw);
        let signature = signer.map(|s| s.sign_base64(&raw));
        Self {
            body: Bytes::from(raw),
            etag,
            signature,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub app_id: String,
    pub revision: String,
    pub synced_at: String,
    pub source: String,
    pub release_dir: PathBuf,
    pub plugin_count: usize,
    pub inline_icon_count: usize,
    pub manifest: Manifest,
    pub plugins_json: SignedBlob,
    pub manifest_json: SignedBlob,
    pub bootstrap_json: SignedBlob,
}

#[derive(Clone, Debug, Default)]
pub struct FilterPolicy {
    pub mode: FilterMode,
    pub include_prefixes: Vec<String>,
    pub exclude_prefixes: Vec<String>,
    pub exclude_extensions: Vec<String>,
}

impl FilterPolicy {
    pub fn new(mode: FilterMode) -> Self {
        Self {
            mode,
            include_prefixes: Vec::new(),
            exclude_prefixes: Vec::new(),
            exclude_extensions: Vec::new(),
        }
    }

    pub fn from_app_config(app: &AppConfig) -> Self {
        Self {
            mode: app.filter_mode,
            include_prefixes: normalize_prefixes(&app.include_prefixes),
            exclude_prefixes: normalize_prefixes(&app.exclude_prefixes),
            exclude_extensions: normalize_extensions(&app.exclude_extensions),
        }
    }

    /// Decide whether a sanitized repository-relative path should be included in the snapshot.
    pub fn should_include(&self, clean_rel: &str, explicit_refs: &BTreeSet<String>) -> bool {
        if clean_rel == "plugins.json" || explicit_refs.contains(clean_rel) {
            return true;
        }

        if matches_any_prefix(clean_rel, &self.exclude_prefixes) {
            return false;
        }

        if matches_any_extension(clean_rel, &self.exclude_extensions) {
            return false;
        }

        if matches_any_prefix(clean_rel, &self.include_prefixes) {
            return true;
        }

        match self.mode {
            FilterMode::PackageOnly => is_package_only_path(clean_rel),
            FilterMode::FullPlugins => is_full_plugins_path(clean_rel),
            FilterMode::All => true,
        }
    }
}

fn normalize_prefixes(raw: &[String]) -> Vec<String> {
    raw.iter()
        .map(|s| strip_leading_rel_prefixes(s).trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_extensions(raw: &[String]) -> Vec<String> {
    raw.iter()
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn matches_any_prefix(clean_rel: &str, prefixes: &[String]) -> bool {
    for prefix in prefixes {
        if clean_rel == prefix
            || (clean_rel.starts_with(prefix.as_str())
                && clean_rel.as_bytes().get(prefix.len()) == Some(&b'/'))
        {
            return true;
        }
    }
    false
}

fn matches_any_extension(clean_rel: &str, extensions: &[String]) -> bool {
    if extensions.is_empty() {
        return false;
    }
    let Some(ext) = Path::new(clean_rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
    else {
        return false;
    };
    extensions.iter().any(|blocked| blocked == &ext)
}

/// Sanitize and validate a relative path inside the mirrored repository.
/// Rejects absolute paths, backslashes, `..`, `.`, hidden files/dirs (`.` prefix),
/// `tools/` and `v1/` top-level directories, and NUL bytes.
pub fn sanitize_repo_rel_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(format!("invalid path: {raw:?}"));
    }

    let mut clean_segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.starts_with('.') {
            return Err(format!("forbidden path segment in {raw:?}"));
        }
        clean_segments.push(seg);
    }

    if clean_segments.is_empty() {
        return Err("empty relative path".to_string());
    }

    if clean_segments[0] == "tools" || clean_segments[0] == "v1" {
        return Err(format!("excluded top-level path: {raw:?}"));
    }

    Ok(clean_segments.join("/"))
}

/// Determine whether a tar/git relative path should be skipped during extraction.
/// Returns `Some(clean_path)` for servable files, or `None` for excluded files (like `.git/`, `.gitignore`, `tools/`, `v1/`).
pub fn filter_extract_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.strip_prefix("./").unwrap_or(raw);
    sanitize_repo_rel_path(trimmed).ok()
}

/// Normalize a declared relative path (trimming whitespace and leading `./` or `/`).
fn strip_leading_rel_prefixes(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn normalize_declared_rel_path(raw: &str) -> Result<String, String> {
    sanitize_repo_rel_path(strip_leading_rel_prefixes(raw))
}

fn insert_explicit_ref_candidates(out: &mut BTreeSet<String>, plugin_path: &str, raw_field: &str) {
    let trimmed = raw_field.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("data:")
    {
        return;
    }

    let is_root_anchored = trimmed.starts_with('/');
    let clean = strip_leading_rel_prefixes(trimmed);
    if clean.is_empty() {
        return;
    }

    let path_clean = strip_leading_rel_prefixes(plugin_path).trim_end_matches('/');

    if is_root_anchored {
        if let Ok(direct) = sanitize_repo_rel_path(clean) {
            out.insert(direct);
        }
        return;
    }

    if !clean.contains('/') && !path_clean.is_empty() {
        let joined = format!("{path_clean}/{clean}");
        if let Ok(rel) = sanitize_repo_rel_path(&joined) {
            out.insert(rel);
        }
    } else {
        if let Ok(direct) = sanitize_repo_rel_path(clean) {
            out.insert(direct);
        }
        if !path_clean.is_empty() && !clean.starts_with(&format!("{path_clean}/")) {
            let joined = format!("{path_clean}/{clean}");
            if let Ok(rel) = sanitize_repo_rel_path(&joined) {
                out.insert(rel);
            }
        }
    }
}

/// Collect all repository-relative file paths explicitly referenced by `plugins.json`:
/// `package`, `icon`, `readme`, all `i18n.*.{readme,icon}`, and all `media[].{src,poster,thumb,thumbnail}`.
pub fn collect_explicit_plugin_refs(index_val: &serde_json::Value) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let Some(plugins_arr) = index_val
        .as_object()
        .and_then(|obj| obj.get("plugins"))
        .and_then(|v| v.as_array())
    else {
        return refs;
    };

    for item in plugins_arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let plugin_path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("");

        for field in ["package", "icon", "readme"] {
            if let Some(val) = obj.get(field).and_then(|v| v.as_str()) {
                insert_explicit_ref_candidates(&mut refs, plugin_path, val);
            }
        }

        if let Some(i18n_obj) = obj.get("i18n").and_then(|v| v.as_object()) {
            for locale_val in i18n_obj.values() {
                if let Some(locale_obj) = locale_val.as_object() {
                    for field in ["readme", "icon"] {
                        if let Some(val) = locale_obj.get(field).and_then(|v| v.as_str()) {
                            insert_explicit_ref_candidates(&mut refs, plugin_path, val);
                        }
                    }
                }
            }
        }

        if let Some(media_arr) = obj.get("media").and_then(|v| v.as_array()) {
            for media_item in media_arr {
                if let Some(src) = media_item.as_str() {
                    insert_explicit_ref_candidates(&mut refs, plugin_path, src);
                } else if let Some(media_obj) = media_item.as_object() {
                    for field in ["src", "poster", "thumb", "thumbnail"] {
                        if let Some(val) = media_obj.get(field).and_then(|v| v.as_str()) {
                            insert_explicit_ref_candidates(&mut refs, plugin_path, val);
                        }
                    }
                }
            }
        }
    }

    refs
}

/// Base filter rule for `FilterMode::PackageOnly` (MisaRin2 / Enji package-based store semantics).
fn is_package_only_path(clean_rel: &str) -> bool {
    let segs: Vec<&str> = clean_rel.split('/').collect();
    if segs.is_empty() {
        return false;
    }

    let file_name_lower = segs.last().unwrap().to_ascii_lowercase();

    if file_name_lower.ends_with(".bundle") {
        return false;
    }
    if segs.len() >= 4 && matches!(segs[0], "plugins" | "brushes") && segs[2] == "assets" {
        return false;
    }
    if segs.len() >= 4
        && segs[0] == "brushes"
        && matches!(segs[2], "brushes" | "tips" | "patterns")
    {
        return false;
    }

    if segs[0] == "dist" {
        return true;
    }

    if matches!(segs[0], "plugins" | "brushes") {
        if segs.len() == 3 {
            if (file_name_lower.starts_with("icon.") && file_name_lower.len() > "icon.".len())
                || (file_name_lower.starts_with("readme") && file_name_lower.ends_with(".md"))
                || file_name_lower == "pack.json"
                || file_name_lower == "brush_lang.json"
            {
                return true;
            }
        } else if segs.len() >= 4 && segs[2] == "media" {
            return true;
        }
    }

    false
}

/// Base filter rule for `FilterMode::FullPlugins` (Erika-style full plugin tree + dist packages).
/// Keeps `dist/**`, `plugins/**`, `brushes/**` while excluding `*.bundle` (unless explicitly referenced).
fn is_full_plugins_path(clean_rel: &str) -> bool {
    let segs: Vec<&str> = clean_rel.split('/').collect();
    if segs.is_empty() {
        return false;
    }

    let file_name_lower = segs.last().unwrap().to_ascii_lowercase();
    if file_name_lower.ends_with(".bundle") {
        return false;
    }

    matches!(segs[0], "dist" | "plugins" | "brushes")
}

/// Normalize an icon path:
/// - If `icon` contains no `/` and `plugin_path` is non-empty -> `"{plugin_path}/{icon}"`
/// - Otherwise use normalized `icon` (stripping leading `./` and `/`), with fallback under `plugin_path`.
pub fn resolve_icon_rel_path(
    plugin_path: &str,
    icon: &str,
    available_files: &BTreeMap<String, ManifestEntry>,
) -> Option<String> {
    let icon_trimmed = icon.trim();
    if icon_trimmed.is_empty()
        || icon_trimmed.starts_with("http://")
        || icon_trimmed.starts_with("https://")
    {
        return None;
    }

    let icon_clean = strip_leading_rel_prefixes(icon_trimmed);
    if icon_clean.is_empty() {
        return None;
    }

    let path_clean = strip_leading_rel_prefixes(plugin_path).trim_end_matches('/');

    let primary = if !icon_clean.contains('/') && !path_clean.is_empty() {
        format!("{path_clean}/{icon_clean}")
    } else {
        icon_clean.to_string()
    };

    if let Ok(clean) = sanitize_repo_rel_path(&primary)
        && available_files.contains_key(&clean) {
            return Some(clean);
        }

    if icon_clean.contains('/') && !path_clean.is_empty() {
        let fallback = format!("{path_clean}/{icon_clean}");
        if let Ok(clean) = sanitize_repo_rel_path(&fallback)
            && available_files.contains_key(&clean) {
                return Some(clean);
            }
    }

    None
}

/// Content-Type for static files and inline icons.
pub fn mime_for_path(rel_path: &str) -> String {
    let ext = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("svg") => "image/svg+xml".to_string(),
        Some("png") => "image/png".to_string(),
        Some("jpg") | Some("jpeg") => "image/jpeg".to_string(),
        Some("gif") => "image/gif".to_string(),
        Some("webp") => "image/webp".to_string(),
        Some("ico") => "image/x-icon".to_string(),
        Some("json") => "application/json".to_string(),
        Some("md") => "text/markdown; charset=utf-8".to_string(),
        Some("txt") | Some("glsl") | Some("wgsl") | Some("vert") | Some("frag") => {
            "text/plain; charset=utf-8".to_string()
        }
        Some("js") | Some("mjs") => "application/javascript; charset=utf-8".to_string(),
        Some("css") => "text/css; charset=utf-8".to_string(),
        Some("msr") | Some("mrb") | Some("enj") | Some("epk") | Some("kpp") | Some("bundle") => {
            "application/octet-stream".to_string()
        }
        _ => mime_guess::from_path(rel_path)
            .first_or_octet_stream()
            .essence_str()
            .to_string(),
    }
}

fn scan_release_files(
    root: &Path,
    rel_prefix: &str,
    filter: Option<(&FilterPolicy, &BTreeSet<String>)>,
    prune_excluded: bool,
    out: &mut BTreeMap<String, ManifestEntry>,
) -> Result<(), String> {
    let dir = if rel_prefix.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel_prefix)
    };
    let entries = fs::read_dir(&dir)
        .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;

    for entry in entries {
        let entry =
            entry.map_err(|e| format!("failed to read dir entry in {}: {e}", dir.display()))?;
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if rel_prefix.is_empty() && (name == "tools" || name == "v1") {
            continue;
        }
        let rel = if rel_prefix.is_empty() {
            name.to_string()
        } else {
            format!("{rel_prefix}/{name}")
        };

        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)
            .map_err(|e| format!("failed to stat {}: {e}", entry_path.display()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            scan_release_files(root, &rel, filter, prune_excluded, out)?;
            if prune_excluded {
                let _ = fs::remove_dir(&entry_path);
            }
        } else if meta.is_file() {
            let clean_rel = sanitize_repo_rel_path(&rel)?;
            if let Some((policy, refs)) = filter
                && !policy.should_include(&clean_rel, refs) {
                    if prune_excluded {
                        let _ = fs::remove_file(&entry_path);
                    }
                    continue;
                }
            let (size, sha256) = sha256_file(&entry_path)?;
            out.insert(clean_rel, ManifestEntry { size, sha256 });
        }
    }

    Ok(())
}

/// Build, strictly validate, sign, and persist metadata for an app's release directory.
/// If any validation check fails (missing/invalid `plugins.json`, missing package,
/// SHA-256 mismatch), returns `Err` and leaves the active snapshot untouched.
#[allow(clippy::too_many_arguments)]
pub fn build_snapshot_in_dir(
    app_id: &str,
    release_dir: &Path,
    revision: String,
    synced_at: String,
    source: String,
    filter_policy: &FilterPolicy,
    signer: Option<&MirrorSigner>,
    max_inline_icon_bytes: usize,
    max_total_inline_icons_bytes: usize,
    persist_meta: bool,
) -> Result<Snapshot, String> {
    let plugins_json_path = release_dir.join("plugins.json");
    if !plugins_json_path.is_file() {
        return Err("snapshot validation failed: missing plugins.json".to_string());
    }

    let plugins_json_raw = fs::read(&plugins_json_path)
        .map_err(|e| format!("failed to read plugins.json: {e}"))?;
    let index_val: serde_json::Value = serde_json::from_slice(&plugins_json_raw)
        .map_err(|e| format!("snapshot validation failed: invalid plugins.json: {e}"))?;

    let plugins_arr = index_val
        .as_object()
        .and_then(|obj| obj.get("plugins"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            "snapshot validation failed: plugins.json must be a JSON object with a 'plugins' array"
                .to_string()
        })?;

    let explicit_refs = collect_explicit_plugin_refs(&index_val);

    let mut files = BTreeMap::new();
    scan_release_files(
        release_dir,
        "",
        Some((filter_policy, &explicit_refs)),
        persist_meta,
        &mut files,
    )?;

    if !files.contains_key("plugins.json") {
        return Err("snapshot validation failed: missing plugins.json".to_string());
    }

    // Strict integrity check for every plugin declaring BOTH `package` and non-empty `sha256`
    for (idx, item) in plugins_arr.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            format!("snapshot validation failed: plugins[{idx}] is not a JSON object")
        })?;
        let plugin_id = obj
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("<unknown>");

        let package_raw = obj
            .get("package")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let sha256_raw = obj
            .get("sha256")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");

        if !package_raw.is_empty() && !sha256_raw.is_empty() {
            if !is_valid_sha256_hex(sha256_raw) {
                return Err(format!(
                    "snapshot validation failed: plugin '{plugin_id}' has invalid sha256 '{sha256_raw}'"
                ));
            }
            let package_rel = normalize_declared_rel_path(package_raw).map_err(|e| {
                format!(
                    "snapshot validation failed: plugin '{plugin_id}' has invalid package path '{package_raw}': {e}"
                )
            })?;
            let entry = files.get(&package_rel).ok_or_else(|| {
                format!(
                    "snapshot validation failed: plugin '{plugin_id}' package '{package_rel}' is missing"
                )
            })?;
            let expected_sha = sha256_raw.to_ascii_lowercase();
            if entry.sha256 != expected_sha {
                return Err(format!(
                    "snapshot validation failed: plugin '{plugin_id}' package '{package_rel}' sha256 mismatch (expected {expected_sha}, got {})",
                    entry.sha256
                ));
            }
        }
    }

    // Build inline icons for bootstrap.json within per-icon and total byte budgets
    let mut icons = BTreeMap::new();
    let mut total_inline_bytes: usize = 0;

    for item in plugins_arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(plugin_id) = obj
            .get("id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(icon_raw) = obj.get("icon").and_then(|v| v.as_str()) else {
            continue;
        };
        let plugin_path = obj.get("path").and_then(|v| v.as_str()).unwrap_or("");

        let Some(resolved_rel) = resolve_icon_rel_path(plugin_path, icon_raw, &files) else {
            continue;
        };
        let Some(entry) = files.get(&resolved_rel) else {
            continue;
        };
        let Ok(icon_size) = usize::try_from(entry.size) else {
            continue;
        };
        if icon_size > max_inline_icon_bytes {
            continue;
        }
        if total_inline_bytes.saturating_add(icon_size) > max_total_inline_icons_bytes {
            continue;
        }

        let icon_bytes = match fs::read(release_dir.join(&resolved_rel)) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if icon_bytes.len() > max_inline_icon_bytes
            || total_inline_bytes.saturating_add(icon_bytes.len()) > max_total_inline_icons_bytes
        {
            continue;
        }

        total_inline_bytes += icon_bytes.len();
        icons.insert(
            plugin_id.to_string(),
            InlineIcon {
                mime: mime_for_path(&resolved_rel),
                path: resolved_rel,
                base64: BASE64_STANDARD.encode(&icon_bytes),
            },
        );
    }

    let plugin_count = plugins_arr.len();

    let manifest = Manifest {
        version: 1,
        app: Some(app_id.to_string()),
        revision: revision.clone(),
        synced_at: synced_at.clone(),
        files: files.clone(),
    };

    let bootstrap = BootstrapPayload {
        version: 1,
        app: app_id.to_string(),
        revision: revision.clone(),
        synced_at: synced_at.clone(),
        index: index_val,
        icons,
        files,
    };

    let manifest_bytes = serde_json::to_vec(&manifest)
        .map_err(|e| format!("failed to serialize manifest.json: {e}"))?;
    let bootstrap_bytes = serde_json::to_vec(&bootstrap)
        .map_err(|e| format!("failed to serialize bootstrap.json: {e}"))?;

    if persist_meta {
        let meta_dir = release_dir.join(MIRROR_META_DIR);
        fs::create_dir_all(&meta_dir)
            .map_err(|e| format!("failed to create {}: {e}", meta_dir.display()))?;
        let meta = PersistedMeta {
            app: Some(app_id.to_string()),
            revision: revision.clone(),
            synced_at: synced_at.clone(),
            source: source.clone(),
        };
        let meta_bytes = serde_json::to_vec_pretty(&meta)
            .map_err(|e| format!("failed to serialize meta.json: {e}"))?;
        fs::write(meta_dir.join("meta.json"), meta_bytes)
            .map_err(|e| format!("failed to write meta.json: {e}"))?;
        fs::write(meta_dir.join("manifest.json"), &manifest_bytes)
            .map_err(|e| format!("failed to write cached manifest.json: {e}"))?;
        fs::write(meta_dir.join("bootstrap.json"), &bootstrap_bytes)
            .map_err(|e| format!("failed to write cached bootstrap.json: {e}"))?;
    }

    let inline_icon_count = bootstrap.icons.len();

    let plugins_json = SignedBlob::new(plugins_json_raw, signer);
    let manifest_json = SignedBlob::new(manifest_bytes, signer);
    let bootstrap_json = SignedBlob::new(bootstrap_bytes, signer);

    Ok(Snapshot {
        app_id: app_id.to_string(),
        revision,
        synced_at,
        source,
        release_dir: release_dir.to_path_buf(),
        plugin_count,
        inline_icon_count,
        manifest,
        plugins_json,
        manifest_json,
        bootstrap_json,
    })
}

/// Atomically move `tmp_release_dir` into `app_data_dir/releases/<final_name>`,
/// swap `app_data_dir/current` symlink via `rename`, and prune old releases keeping the latest 3.
///
/// NOTE: Shared CAS blobs under `{root_data_dir}/blobs/` are NOT pruned here; cross-app
/// GC is performed by `prune_stale_shared_blobs(root_data_dir)` under the global GC lock.
pub fn activate_release_atomic(
    app_data_dir: &Path,
    tmp_release_dir: &Path,
    mut snapshot: Snapshot,
) -> Result<Snapshot, String> {
    let releases_dir = app_data_dir.join("releases");
    fs::create_dir_all(&releases_dir)
        .map_err(|e| format!("failed to create releases dir: {e}"))?;

    let safe_rev: String = snapshot
        .revision
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    let base_name = if safe_rev.is_empty() {
        "release".to_string()
    } else {
        safe_rev
    };

    let mut final_name = base_name.clone();
    let mut final_dir = releases_dir.join(&final_name);
    if final_dir.exists() {
        let millis = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        final_name = format!("{base_name}-{millis}-{}", next_temp_suffix());
        final_dir = releases_dir.join(&final_name);
    }

    fs::rename(tmp_release_dir, &final_dir).map_err(|e| {
        format!(
            "failed to move release {} -> {}: {e}",
            tmp_release_dir.display(),
            final_dir.display()
        )
    })?;

    let tmp_link = app_data_dir.join(format!(".current.new.{}", next_temp_suffix()));
    let current_link = app_data_dir.join("current");
    let link_target = PathBuf::from("releases").join(&final_name);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&link_target, &tmp_link).map_err(|e| {
            format!(
                "failed to create temp symlink {} -> {}: {e}",
                tmp_link.display(),
                link_target.display()
            )
        })?;
        fs::rename(&tmp_link, &current_link).map_err(|e| {
            let _ = fs::remove_file(&tmp_link);
            format!(
                "failed to atomically swap current symlink {} -> {}: {e}",
                tmp_link.display(),
                current_link.display()
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(&current_link);
        fs::write(&current_link, link_target.to_string_lossy().as_bytes())
            .map_err(|e| format!("failed to write current marker: {e}"))?;
    }

    snapshot.release_dir = final_dir;

    if let Err(err) = prune_old_releases(&releases_dir, &final_name, RELEASES_TO_KEEP) {
        tracing::warn!(app = %snapshot.app_id, "failed to prune old releases: {err}");
    }

    Ok(snapshot)
}

fn collect_referenced_shas_in_releases_dir(
    releases_dir: &Path,
    referenced_shas: &mut HashSet<String>,
) -> Result<(), String> {
    if !releases_dir.is_dir() {
        return Ok(());
    }
    let release_entries = fs::read_dir(releases_dir)
        .map_err(|e| format!("failed to read releases dir {}: {e}", releases_dir.display()))?;
    for entry in release_entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.contains(".tmp.") || !path.is_dir() {
            continue;
        }
        let manifest_path = path.join(MIRROR_META_DIR).join("manifest.json");
        if manifest_path.is_file() {
            let raw = fs::read(&manifest_path)
                .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
            let manifest: Manifest = serde_json::from_slice(&raw)
                .map_err(|e| format!("failed to parse {}: {e}", manifest_path.display()))?;
            for file_entry in manifest.files.values() {
                referenced_shas.insert(file_entry.sha256.to_ascii_lowercase());
            }
        } else {
            let mut fallback_files = BTreeMap::new();
            scan_release_files(&path, "", None, false, &mut fallback_files)?;
            for file_entry in fallback_files.values() {
                referenced_shas.insert(file_entry.sha256.to_ascii_lowercase());
            }
        }
    }
    Ok(())
}

/// Safely garbage-collect shared CAS files in `{root_data_dir}/blobs/` that are no longer
/// referenced by ANY app's surviving releases under `{root_data_dir}/apps/*/releases/`.
///
/// Callers must hold the global `cas_gc_lock` write lock so no app is concurrently staging blobs.
pub fn prune_stale_shared_blobs(root_data_dir: &Path) -> Result<usize, String> {
    let blobs_dir = root_data_dir.join("blobs");
    if !blobs_dir.is_dir() {
        return Ok(0);
    }

    let mut referenced_shas: HashSet<String> = HashSet::new();

    // Scan every app under `{root_data_dir}/apps/*`
    let apps_dir = root_data_dir.join("apps");
    if apps_dir.is_dir() {
        let app_entries = fs::read_dir(&apps_dir)
            .map_err(|e| format!("failed to read apps dir {}: {e}", apps_dir.display()))?;
        for app_entry in app_entries.flatten() {
            let app_path = app_entry.path();
            if !app_path.is_dir() {
                continue;
            }
            collect_referenced_shas_in_releases_dir(
                &app_path.join("releases"),
                &mut referenced_shas,
            )?;
        }
    }

    // Also preserve blobs referenced by any legacy `{root_data_dir}/releases/` if present
    collect_referenced_shas_in_releases_dir(
        &root_data_dir.join("releases"),
        &mut referenced_shas,
    )?;

    let blob_entries = fs::read_dir(&blobs_dir)
        .map_err(|e| format!("failed to read blobs dir {}: {e}", blobs_dir.display()))?;
    let mut removed = 0usize;

    for entry in blob_entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };

        if name.contains(".part.") {
            let modified = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            if SystemTime::now()
                .duration_since(modified)
                .map(|d| d.as_secs() > 300)
                .unwrap_or(false)
                && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            continue;
        }

        let lower = name.to_ascii_lowercase();
        if is_valid_sha256_hex(&lower) && !referenced_shas.contains(&lower)
            && fs::remove_file(&path).is_ok() {
                removed += 1;
            }
    }

    if removed > 0 {
        tracing::info!(removed, "pruned stale shared CAS blobs");
    }

    Ok(removed)
}

fn prune_old_releases(releases_dir: &Path, active_name: &str, keep: usize) -> Result<(), String> {
    let entries = fs::read_dir(releases_dir)
        .map_err(|e| format!("failed to read releases dir: {e}"))?;

    let mut dirs: Vec<(String, SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name == active_name {
            continue;
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(SystemTime::UNIX_EPOCH);
        if name.contains(".tmp.") {
            if SystemTime::now()
                .duration_since(modified)
                .map(|d| d.as_secs() > 300)
                .unwrap_or(false)
            {
                let _ = fs::remove_dir_all(&path);
            }
            continue;
        }
        if path.is_dir() {
            dirs.push((name, modified, path));
        }
    }

    dirs.sort_by_key(|a| std::cmp::Reverse(a.1));

    let retain_history = keep.saturating_sub(1);
    for (_, _, old_path) in dirs.into_iter().skip(retain_history) {
        tracing::info!("pruning old release {}", old_path.display());
        let _ = fs::remove_dir_all(&old_path);
    }

    Ok(())
}

/// Load existing snapshot from `app_data_dir/current` at startup for zero-downtime restarts.
pub fn load_existing_snapshot(
    app_id: &str,
    app_data_dir: &Path,
    filter_policy: &FilterPolicy,
    signer: Option<&MirrorSigner>,
    max_inline_icon_bytes: usize,
    max_total_inline_icons_bytes: usize,
) -> Result<Option<Arc<Snapshot>>, String> {
    let current_link = app_data_dir.join("current");
    if !current_link.exists() {
        return Ok(None);
    }

    let release_dir = fs::canonicalize(&current_link)
        .map_err(|e| format!("failed to resolve {}: {e}", current_link.display()))?;
    if !release_dir.is_dir() {
        return Ok(None);
    }

    let meta_path = release_dir.join(MIRROR_META_DIR).join("meta.json");
    let (revision, synced_at) = if meta_path.is_file() {
        let raw = fs::read(&meta_path)
            .map_err(|e| format!("failed to read {}: {e}", meta_path.display()))?;
        let meta: PersistedMeta = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse {}: {e}", meta_path.display()))?;
        (meta.revision, meta.synced_at)
    } else {
        let rev = release_dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        (rev, chrono::Utc::now().to_rfc3339())
    };

    let snapshot = build_snapshot_in_dir(
        app_id,
        &release_dir,
        revision,
        synced_at,
        "disk".to_string(),
        filter_policy,
        signer,
        max_inline_icon_bytes,
        max_total_inline_icons_bytes,
        false,
    )?;

    Ok(Some(Arc::new(snapshot)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_paths_blocks_traversal_and_hidden_and_tools() {
        assert_eq!(sanitize_repo_rel_path("plugins.json").unwrap(), "plugins.json");
        assert_eq!(
            sanitize_repo_rel_path("plugins/anime-pose-3d/icon.svg").unwrap(),
            "plugins/anime-pose-3d/icon.svg"
        );
        assert!(sanitize_repo_rel_path("../etc/passwd").is_err());
        assert!(sanitize_repo_rel_path("plugins/../../etc/passwd").is_err());
        assert!(sanitize_repo_rel_path("/etc/passwd").is_err());
        assert!(sanitize_repo_rel_path("plugins\\foo.msr").is_err());
        assert!(sanitize_repo_rel_path(".git/config").is_err());
        assert!(sanitize_repo_rel_path("plugins/.hidden").is_err());
        assert!(sanitize_repo_rel_path("tools/pack.py").is_err());
        assert!(sanitize_repo_rel_path("v1/status").is_err());
    }

    #[test]
    fn filter_modes_package_only_vs_full_plugins_vs_all() {
        let index = serde_json::json!({
            "version": 1,
            "plugins": [
                {
                    "id": "demo",
                    "path": "plugins/demo",
                    "icon": "icon.png",
                    "package": "dist/demo-1.0.0.epk",
                    "media": [{ "src": "media/shot.gif" }]
                }
            ]
        });
        let refs = collect_explicit_plugin_refs(&index);

        let pkg_only = FilterPolicy::new(FilterMode::PackageOnly);
        assert!(pkg_only.should_include("plugins.json", &refs));
        assert!(pkg_only.should_include("dist/demo-1.0.0.epk", &refs));
        assert!(pkg_only.should_include("plugins/demo/icon.png", &refs));
        assert!(pkg_only.should_include("plugins/demo/pack.json", &refs));
        assert!(pkg_only.should_include("plugins/demo/media/shot.gif", &refs));
        assert!(!pkg_only.should_include("plugins/demo/main.js", &refs));
        assert!(!pkg_only.should_include("plugins/demo/shaders/bloom.glsl", &refs));
        assert!(!pkg_only.should_include("brushes/b/raw.bundle", &refs));

        let full = FilterPolicy::new(FilterMode::FullPlugins);
        assert!(full.should_include("plugins.json", &refs));
        assert!(full.should_include("dist/demo-1.0.0.epk", &refs));
        assert!(full.should_include("plugins/demo/pack.json", &refs));
        assert!(full.should_include("plugins/demo/main.js", &refs));
        assert!(full.should_include("plugins/demo/shaders/bloom.glsl", &refs));
        assert!(full.should_include("plugins/demo/icon.png", &refs));
        assert!(full.should_include("plugins/demo/README.md", &refs));
        assert!(full.should_include("plugins/demo/media/shot.gif", &refs));
        assert!(!full.should_include("brushes/b/raw.bundle", &refs));
        assert!(!full.should_include("README.md", &refs));

        let all = FilterPolicy::new(FilterMode::All);
        assert!(all.should_include("README.md", &refs));
        assert!(all.should_include("docs/guide.md", &refs));
    }

    #[test]
    fn filter_policy_fine_grained_overrides() {
        let refs = BTreeSet::new();
        let policy = FilterPolicy {
            mode: FilterMode::PackageOnly,
            include_prefixes: normalize_prefixes(&["docs/".to_string()]),
            exclude_prefixes: normalize_prefixes(&["docs/internal".to_string()]),
            exclude_extensions: normalize_extensions(&[".bak".to_string(), "psd".to_string()]),
        };

        assert!(policy.should_include("docs/public.md", &refs));
        assert!(!policy.should_include("docs/internal/secret.md", &refs));
        assert!(!policy.should_include("docs/preview.psd", &refs));
        assert!(!policy.should_include("dist/old.bak", &refs));
        assert!(policy.should_include("dist/good.msr", &refs));
    }

    #[test]
    fn mime_types_cover_plugin_formats_and_shaders() {
        assert_eq!(mime_for_path("dist/foo.msr"), "application/octet-stream");
        assert_eq!(mime_for_path("dist/foo.enj"), "application/octet-stream");
        assert_eq!(mime_for_path("dist/foo.epk"), "application/octet-stream");
        assert_eq!(
            mime_for_path("plugins/a/shaders/bloom.glsl"),
            "text/plain; charset=utf-8"
        );
    }
}
