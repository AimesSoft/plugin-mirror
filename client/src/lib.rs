pub mod protocol;
pub mod verify;

#[cfg(feature = "ureq")]
pub mod transport_ureq;

#[cfg(feature = "reqwest")]
pub mod transport_reqwest;

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

pub use protocol::{
    BootstrapFileEntry, BootstrapIconEntry, BootstrapPayload, DecodedIcon, IndexFetchResult,
    LoadedIndex, ManifestPayload, TrustedFileHashes, decode_inline_icons, extract_revision_header,
    extract_signature_header,
};
pub use verify::{
    is_allowed_http_url, is_html_content_type, looks_like_html, sha256_hex,
    validate_zip_package_bytes, verify_ed25519_signature, verify_index_response_security,
    verify_sha256,
};

#[cfg(feature = "ureq")]
pub use transport_ureq::UreqMirrorClient;

#[cfg(feature = "reqwest")]
pub use transport_reqwest::ReqwestMirrorClient;

pub const DEFAULT_CN_MIRROR_ROOT: &str = "http://43.142.85.190/plugins/";
pub const DEFAULT_JP_MIRROR_ROOT: &str = "https://plugins.aimes-soft.com/";
pub const LEGACY_MISARIN_CN_ORIGIN: &str = "http://43.142.85.190/misarin-plugins/";
pub const DEFAULT_VERIFYING_KEY_HEX: &str =
    "520cc2a885ea5d1bd911c5c912d35bd7b5aa8526e3f4fcff8e48190ca9ef1159";

pub const HEADER_PLUGIN_SIGNATURE: &str = "x-plugin-signature";
pub const HEADER_PLUGIN_REVISION: &str = "x-plugin-revision";
pub const HEADER_LEGACY_MISARIN_SIGNATURE: &str = "x-misarin-signature";
pub const HEADER_LEGACY_MISARIN_REVISION: &str = "x-misarin-revision";

const PUBLIC_PROXY_PREFIXES: &[&str] = &[
    "https://ghfast.top/",
    "https://gh-proxy.com/",
    "https://ghproxy.net/",
];

/// A single plugin store origin (mirror or upstream raw host).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StoreOrigin {
    pub base_url: String,
    pub supports_bootstrap: bool,
}

impl StoreOrigin {
    pub fn new(base_url: impl Into<String>, supports_bootstrap: bool) -> Self {
        Self {
            base_url: ensure_trailing_slash(&base_url.into()),
            supports_bootstrap,
        }
    }

    pub fn join_url(&self, rel_path: &str) -> String {
        join_base_and_rel(&self.base_url, rel_path)
    }
}

/// Mirror specification for a given application's plugin repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppMirrorSpec {
    pub app_id: String,
    pub github_owner: String,
    pub github_repo: String,
    pub branch: String,
    pub cn_mirror_root: Option<String>,
    pub jp_mirror_root: Option<String>,
    pub verifying_key_hex: String,
    pub include_public_proxies: bool,
}

impl AppMirrorSpec {
    pub fn new(
        app_id: impl Into<String>,
        github_owner: impl Into<String>,
        github_repo: impl Into<String>,
        branch: impl Into<String>,
    ) -> Self {
        Self {
            app_id: app_id.into(),
            github_owner: github_owner.into(),
            github_repo: github_repo.into(),
            branch: branch.into(),
            cn_mirror_root: Some(DEFAULT_CN_MIRROR_ROOT.to_string()),
            jp_mirror_root: Some(DEFAULT_JP_MIRROR_ROOT.to_string()),
            verifying_key_hex: DEFAULT_VERIFYING_KEY_HEX.to_string(),
            include_public_proxies: true,
        }
    }

    pub fn misarin2() -> Self {
        Self::new("misarin2", "AimesSoft", "misarin2_plugin", "main")
    }

    pub fn erika() -> Self {
        Self::new("erika", "AimesSoft", "erika_plugins", "main")
    }

    pub fn enji() -> Self {
        Self::new("enji", "MCDFsteve", "enji-plugins", "main")
    }

    /// Default origin list for desktop and mobile clients (includes CN HTTP mirror first).
    pub fn default_desktop_origins(&self) -> Vec<StoreOrigin> {
        let mut origins = Vec::new();
        let app_id = self.app_id.trim().trim_matches('/');

        if let Some(root) = self
            .cn_mirror_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            origins.push(StoreOrigin::new(join_root_and_app(root, app_id), true));
        }

        if let Some(root) = self
            .jp_mirror_root
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            origins.push(StoreOrigin::new(join_root_and_app(root, app_id), true));
        }

        origins.push(StoreOrigin::new(
            format!(
                "https://cdn.jsdelivr.net/gh/{}/{}@{}/",
                self.github_owner, self.github_repo, self.branch
            ),
            false,
        ));

        let raw_base = format!(
            "https://raw.githubusercontent.com/{}/{}/{}/",
            self.github_owner, self.github_repo, self.branch
        );
        origins.push(StoreOrigin::new(raw_base.clone(), false));

        if self.include_public_proxies {
            for proxy in PUBLIC_PROXY_PREFIXES {
                origins.push(StoreOrigin::new(format!("{proxy}{raw_base}"), false));
            }
        }

        origins
    }

    /// Default origin list for Web/WASM clients (excludes plaintext `http://` origins; JP HTTPS first).
    pub fn default_web_origins(&self) -> Vec<StoreOrigin> {
        self.default_desktop_origins()
            .into_iter()
            .filter(|origin| !is_http_scheme(&origin.base_url))
            .collect()
    }

    /// Explicit `http://` prefixes configured on this spec (used for `is_allowed_http_url`).
    pub fn allowed_http_prefixes(&self) -> Vec<String> {
        let mut prefixes = Vec::new();
        if let Some(root) = self
            .cn_mirror_root
            .as_deref()
            .map(str::trim)
            .filter(|s| is_http_scheme(s))
        {
            prefixes.push(ensure_trailing_slash(root));
        }
        if let Some(root) = self
            .jp_mirror_root
            .as_deref()
            .map(str::trim)
            .filter(|s| is_http_scheme(s))
        {
            prefixes.push(ensure_trailing_slash(root));
        }
        prefixes
    }

    /// Build ordered candidate URLs for `rel_path` from sticky preferred origin + `extra_origins`
    /// + `default_desktop_origins()`.
    ///
    /// Strictly filters out all `http://` URLs when `allow_http == false`.
    pub fn asset_candidates(
        &self,
        rel_path: &str,
        allow_http: bool,
        extra_origins: &[StoreOrigin],
    ) -> Vec<String> {
        let mut combined = Vec::new();
        for origin in extra_origins
            .iter()
            .cloned()
            .chain(self.default_desktop_origins())
        {
            let norm = ensure_trailing_slash(&origin.base_url);
            if !combined
                .iter()
                .any(|existing: &StoreOrigin| ensure_trailing_slash(&existing.base_url) == norm)
            {
                combined.push(StoreOrigin {
                    base_url: norm,
                    supports_bootstrap: origin.supports_bootstrap,
                });
            }
        }
        self.asset_candidates_for_origins(&combined, rel_path, allow_http)
    }

    /// Build ordered candidate URLs for `rel_path` using an explicit `origins` list.
    ///
    /// Strictly filters out all `http://` URLs when `allow_http == false`.
    pub fn asset_candidates_for_origins(
        &self,
        origins: &[StoreOrigin],
        rel_path: &str,
        allow_http: bool,
    ) -> Vec<String> {
        let Some(clean_rel) = self.resolve_relative_path(rel_path) else {
            return Vec::new();
        };
        let ordered = ordered_origins(&self.app_id, origins);
        let mut urls = Vec::new();
        for origin in ordered {
            if !allow_http && is_http_scheme(&origin.base_url) {
                continue;
            }
            let url = join_base_and_rel(&origin.base_url, &clean_rel);
            if !allow_http && is_http_scheme(&url) {
                continue;
            }
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
        urls
    }

    /// Resolve any repository mirror/upstream URL or relative path into a normalized
    /// repository-relative path (e.g. `dist/foo.epk`, `plugins/foo/pack.json`).
    ///
    /// Rejects path traversal (`..`) and unrelated external URLs.
    pub fn resolve_relative_path(&self, url_or_rel: &str) -> Option<String> {
        let trimmed = url_or_rel.trim();
        if trimmed.is_empty() {
            return None;
        }

        // Handle full URLs.
        if looks_like_url(trimmed) {
            let stripped = strip_query_and_fragment(trimmed);

            // Unwrap known public GitHub proxy prefixes if present.
            let candidate = unwrap_public_proxy(stripped).unwrap_or(stripped);

            // 1. Check configured and default CN/JP mirror prefixes (+ legacy misarin2 CN origin).
            let app_id = self.app_id.trim().trim_matches('/');
            let mut mirror_bases = Vec::new();
            if let Some(root) = self
                .cn_mirror_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                mirror_bases.push(join_root_and_app(root, app_id));
            }
            if let Some(root) = self
                .jp_mirror_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                mirror_bases.push(join_root_and_app(root, app_id));
            }
            mirror_bases.push(join_root_and_app(DEFAULT_CN_MIRROR_ROOT, app_id));
            mirror_bases.push(join_root_and_app(DEFAULT_JP_MIRROR_ROOT, app_id));
            if app_id.eq_ignore_ascii_case("misarin2") {
                mirror_bases.push(ensure_trailing_slash(LEGACY_MISARIN_CN_ORIGIN));
            }

            for base in &mirror_bases {
                if let Some(rel) = strip_url_prefix_case_insensitive_origin(candidate, base) {
                    return protocol::normalize_relative_path(rel);
                }
            }

            // 2. Check jsDelivr URL: https://cdn.jsdelivr.net/gh/{owner}/{repo}@{branch}/{rel}
            let jsdelivr_prefix = format!(
                "https://cdn.jsdelivr.net/gh/{}/{}@{}/",
                self.github_owner, self.github_repo, self.branch
            );
            if let Some(rel) = strip_prefix_case_insensitive_repo(candidate, &jsdelivr_prefix) {
                return protocol::normalize_relative_path(rel);
            }

            // 3. Check raw.githubusercontent.com with or without `refs/heads/`.
            let raw_branch_prefix = format!(
                "https://raw.githubusercontent.com/{}/{}/{}/",
                self.github_owner, self.github_repo, self.branch
            );
            if let Some(rel) = strip_prefix_case_insensitive_repo(candidate, &raw_branch_prefix) {
                return protocol::normalize_relative_path(rel);
            }

            let raw_refs_prefix = format!(
                "https://raw.githubusercontent.com/{}/{}/refs/heads/{}/",
                self.github_owner, self.github_repo, self.branch
            );
            if let Some(rel) = strip_prefix_case_insensitive_repo(candidate, &raw_refs_prefix) {
                return protocol::normalize_relative_path(rel);
            }

            // 4. Check github.com raw URLs as well.
            let gh_raw_prefix = format!(
                "https://github.com/{}/{}/raw/{}/",
                self.github_owner, self.github_repo, self.branch
            );
            if let Some(rel) = strip_prefix_case_insensitive_repo(candidate, &gh_raw_prefix) {
                return protocol::normalize_relative_path(rel);
            }

            let gh_raw_refs_prefix = format!(
                "https://github.com/{}/{}/raw/refs/heads/{}/",
                self.github_owner, self.github_repo, self.branch
            );
            if let Some(rel) = strip_prefix_case_insensitive_repo(candidate, &gh_raw_refs_prefix) {
                return protocol::normalize_relative_path(rel);
            }

            return None;
        }

        // Plain relative path.
        protocol::normalize_relative_path(trimmed)
    }
}

fn preferred_origins_store() -> &'static Mutex<BTreeMap<String, String>> {
    static STORE: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// Get the sticky preferred origin `base_url` recorded for `app_id`.
pub fn preferred_origin(app_id: &str) -> Option<String> {
    let key = app_id.trim();
    if key.is_empty() {
        return None;
    }
    let guard = preferred_origins_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.get(key).cloned()
}

/// Set or clear the sticky preferred origin `base_url` for `app_id`.
pub fn set_preferred_origin(app_id: &str, origin: Option<String>) {
    let key = app_id.trim();
    if key.is_empty() {
        return;
    }
    let mut guard = preferred_origins_store()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match origin
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(base) => {
            guard.insert(key.to_string(), ensure_trailing_slash(base));
        }
        None => {
            guard.remove(key);
        }
    }
}

/// Record the matching origin in `origins` as the sticky preferred origin for `app_id`
/// based on a successful request `url`.
pub fn record_preferred_origin(app_id: &str, url: &str, origins: &[StoreOrigin]) {
    let trimmed_url = url.trim();
    if app_id.trim().is_empty() || trimmed_url.is_empty() {
        return;
    }
    let url_with_slash = ensure_trailing_slash(trimmed_url);

    let mut best_match: Option<String> = None;
    for origin in origins {
        let base = ensure_trailing_slash(&origin.base_url);
        let matched = trimmed_url.starts_with(&base) || url_with_slash == base;
        if matched
            && best_match
                .as_ref()
                .is_none_or(|current| base.len() > current.len())
        {
            best_match = Some(base);
        }
    }

    if let Some(matched_base) = best_match {
        set_preferred_origin(app_id, Some(matched_base));
    }
}

/// Return `origins` with the sticky preferred origin for `app_id` promoted to index 0 (if present).
pub fn ordered_origins(app_id: &str, origins: &[StoreOrigin]) -> Vec<StoreOrigin> {
    let Some(preferred) = preferred_origin(app_id) else {
        return origins.to_vec();
    };
    let preferred_norm = ensure_trailing_slash(&preferred);

    let Some(idx) = origins
        .iter()
        .position(|origin| ensure_trailing_slash(&origin.base_url) == preferred_norm)
    else {
        return origins.to_vec();
    };

    let mut reordered = Vec::with_capacity(origins.len());
    reordered.push(origins[idx].clone());
    for (i, origin) in origins.iter().enumerate() {
        if i != idx {
            reordered.push(origin.clone());
        }
    }
    reordered
}

pub(crate) fn ensure_trailing_slash(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/")
    }
}

pub(crate) fn join_root_and_app(root: &str, app_id: &str) -> String {
    let clean_root = root.trim().trim_end_matches('/');
    let clean_app = app_id.trim().trim_matches('/');
    if clean_app.is_empty() {
        format!("{clean_root}/")
    } else {
        format!("{clean_root}/{clean_app}/")
    }
}

pub(crate) fn join_base_and_rel(base_url: &str, rel_path: &str) -> String {
    let base = ensure_trailing_slash(base_url);
    let rel = rel_path.trim().trim_start_matches('/');
    format!("{base}{rel}")
}

pub(crate) fn is_http_scheme(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://")
}

#[cfg(any(feature = "ureq", feature = "reqwest"))]
pub(crate) fn parent_base_url(url: &str) -> String {
    let stripped = strip_query_and_fragment(url.trim());
    if let Some(pos) = stripped.rfind('/') {
        ensure_trailing_slash(&stripped[..=pos])
    } else {
        ensure_trailing_slash(stripped)
    }
}

fn looks_like_url(s: &str) -> bool {
    s.contains("://")
        || s.starts_with("//")
        || (s.len() >= 5 && s[..5].eq_ignore_ascii_case("http:"))
        || (s.len() >= 6 && s[..6].eq_ignore_ascii_case("https:"))
        || (s.len() >= 5 && s[..5].eq_ignore_ascii_case("data:"))
        || (s.len() >= 5 && s[..5].eq_ignore_ascii_case("file:"))
        || (s.len() >= 11 && s[..11].eq_ignore_ascii_case("javascript:"))
}

fn strip_query_and_fragment(url: &str) -> &str {
    match url.find(['?', '#']) {
        Some(idx) => &url[..idx],
        None => url,
    }
}

fn unwrap_public_proxy(url: &str) -> Option<&str> {
    const PROXY_HOSTS: &[&str] = &[
        "https://ghfast.top/",
        "http://ghfast.top/",
        "https://gh-proxy.com/",
        "http://gh-proxy.com/",
        "https://ghproxy.net/",
        "http://ghproxy.net/",
    ];
    for prefix in PROXY_HOSTS {
        if url.len() > prefix.len() && url[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Some(&url[prefix.len()..]);
        }
    }
    None
}

fn strip_url_prefix_case_insensitive_origin<'a>(url: &'a str, base: &str) -> Option<&'a str> {
    let base_norm = ensure_trailing_slash(base);
    let scheme_end = base_norm.find("://")?;
    let host_start = scheme_end + 3;
    let path_start = base_norm[host_start..]
        .find('/')
        .map(|i| host_start + i)
        .unwrap_or(base_norm.len());

    if url.len() < base_norm.len() {
        return None;
    }
    if !url[..path_start].eq_ignore_ascii_case(&base_norm[..path_start]) {
        return None;
    }
    if &url[path_start..base_norm.len()] != &base_norm[path_start..] {
        return None;
    }
    Some(&url[base_norm.len()..])
}

fn strip_prefix_case_insensitive_repo<'a>(url: &'a str, prefix: &str) -> Option<&'a str> {
    if url.len() > prefix.len() && url[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&url[prefix.len()..])
    } else {
        None
    }
}
