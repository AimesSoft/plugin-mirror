use crate::config::{AppConfig, Config, SyncMode};
use crate::crypto::{
    MirrorSigner, is_valid_sha256_hex, parse_verifying_key_hex, verify_signature_base64,
};
use crate::snapshot::{
    FilterPolicy, Manifest, Snapshot, activate_release_atomic, build_snapshot_in_dir,
    filter_extract_rel_path, load_existing_snapshot, next_temp_suffix, prune_stale_shared_blobs,
    sanitize_repo_rel_path,
};
use ed25519_dalek::VerifyingKey;
use futures_util::StreamExt;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::task::JoinSet;

const GIT_LS_REMOTE_TIMEOUT: Duration = Duration::from_secs(15);
const GIT_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const GIT_ARCHIVE_TIMEOUT: Duration = Duration::from_secs(90);
const UPSTREAM_STATUS_TIMEOUT: Duration = Duration::from_secs(15);
const UPSTREAM_MANIFEST_TIMEOUT: Duration = Duration::from_secs(30);
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
const BLOB_SOURCE_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const UPSTREAM_FILE_TIMEOUT: Duration = Duration::from_secs(300);
const PERIODIC_CAS_GC_INTERVAL: Duration = Duration::from_secs(300);
const DOWNSTREAM_MAX_CONCURRENT_DOWNLOADS: usize = 4;
const DOWNSTREAM_FILE_MAX_RETRIES: usize = 2;

#[derive(Clone, Debug, Default)]
pub struct SyncRuntimeStatus {
    pub last_sync_attempt_at: Option<String>,
    pub last_sync_error: Option<String>,
    pub consecutive_failures: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    UpToDate(String),
    Updated {
        revision: String,
        source: String,
        reused_files: usize,
        downloaded_files: usize,
    },
}

/// Multi-tenant mirror coordinator managing all configured apps and shared CAS storage.
pub struct MirrorState {
    pub config: Config,
    pub signer: Option<MirrorSigner>,
    pub verifying_key: Option<VerifyingKey>,
    pub apps: BTreeMap<String, Arc<AppSyncState>>,
    pub cas_gc_lock: Arc<tokio::sync::RwLock<()>>,
}

impl MirrorState {
    pub fn new(config: Config) -> Result<Arc<Self>, String> {
        config.validate()?;

        let signer = match &config.signing_key_file {
            Some(path) => Some(MirrorSigner::from_key_file(path)?),
            None => None,
        };

        let verifying_key = match &config.verify_pubkey_hex {
            Some(hex_str) if !hex_str.trim().is_empty() => {
                Some(parse_verifying_key_hex(hex_str)?)
            }
            _ => signer.as_ref().map(|s| s.verifying_key()),
        };

        fs::create_dir_all(&config.data_dir).map_err(|e| {
            format!(
                "failed to create data directory {}: {e}",
                config.data_dir.display()
            )
        })?;
        let shared_blobs_dir = config.data_dir.join("blobs");
        fs::create_dir_all(&shared_blobs_dir).map_err(|e| {
            format!(
                "failed to create shared blobs directory {}: {e}",
                shared_blobs_dir.display()
            )
        })?;
        let apps_root = config.data_dir.join("apps");
        fs::create_dir_all(&apps_root).map_err(|e| {
            format!(
                "failed to create apps directory {}: {e}",
                apps_root.display()
            )
        })?;

        let http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(STREAM_READ_TIMEOUT)
            .user_agent(concat!(
                "aimes-plugin-mirror/",
                env!("CARGO_PKG_VERSION")
            ))
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))?;

        let cas_gc_lock = Arc::new(tokio::sync::RwLock::new(()));
        let mut apps = BTreeMap::new();

        for app_cfg in &config.apps {
            if let Some(ext) = &app_cfg.external_assets
                && ext.enabled {
                    tracing::info!(
                        app = %app_cfg.id,
                        allowed_hosts = ?ext.allowed_hosts,
                        "external_assets config parsed (V1 placeholder: external release asset fetching is not enabled yet)"
                    );
                }

            let app_data_dir = apps_root.join(&app_cfg.id);
            fs::create_dir_all(&app_data_dir).map_err(|e| {
                format!(
                    "failed to create app data directory {}: {e}",
                    app_data_dir.display()
                )
            })?;

            let filter_policy = FilterPolicy::from_app_config(app_cfg);
            let existing = match load_existing_snapshot(
                &app_cfg.id,
                &app_data_dir,
                &filter_policy,
                signer.as_ref(),
                config.max_inline_icon_bytes,
                config.max_total_inline_icons_bytes,
            ) {
                Ok(Some(snap)) => {
                    tracing::info!(
                        app = %app_cfg.id,
                        revision = %snap.revision,
                        plugins = snap.plugin_count,
                        files = snap.manifest.files.len(),
                        "loaded existing snapshot from disk for zero-downtime startup"
                    );
                    Some(snap)
                }
                Ok(None) => None,
                Err(err) => {
                    tracing::warn!(
                        app = %app_cfg.id,
                        "existing snapshot on disk failed validation and will be ignored until resync: {err}"
                    );
                    None
                }
            };

            let app_state = Arc::new(AppSyncState {
                app_config: app_cfg.clone(),
                filter_policy,
                data_dir: config.data_dir.clone(),
                app_data_dir,
                shared_blobs_dir: shared_blobs_dir.clone(),
                mode: config.mode,
                upstream_url: config.effective_upstream_url(app_cfg),
                sync_interval_secs: config.effective_sync_interval_secs(app_cfg),
                max_inline_icon_bytes: config.max_inline_icon_bytes,
                max_total_inline_icons_bytes: config.max_total_inline_icons_bytes,
                signer: signer.clone(),
                verifying_key,
                snapshot: RwLock::new(existing),
                sync_status: RwLock::new(SyncRuntimeStatus::default()),
                sync_lock: Mutex::new(()),
                sync_notify: Arc::new(Notify::new()),
                http_client: http_client.clone(),
                cas_gc_lock: Arc::clone(&cas_gc_lock),
            });

            apps.insert(app_cfg.id.clone(), app_state);
        }

        Ok(Arc::new(Self {
            config,
            signer,
            verifying_key,
            apps,
            cas_gc_lock,
        }))
    }

    pub fn get_app(&self, app_id: &str) -> Option<&Arc<AppSyncState>> {
        self.apps.get(app_id)
    }

    pub fn default_app(&self) -> Option<&Arc<AppSyncState>> {
        let id = self
            .config
            .default_app
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        self.apps.get(id)
    }

    /// Trigger sync for apps matching a GitHub webhook payload.
    /// If the payload has no identifiable repository information, triggers all apps.
    /// Returns the list of triggered app IDs.
    pub fn trigger_webhook_payload(&self, body: &[u8]) -> Vec<String> {
        let candidates = extract_webhook_repo_candidates(body);
        if candidates.is_empty() {
            let mut ids = Vec::with_capacity(self.apps.len());
            for (id, app) in &self.apps {
                app.trigger_sync_soon();
                ids.push(id.clone());
            }
            return ids;
        }

        let mut triggered = Vec::new();
        for (id, app) in &self.apps {
            if repo_url_matches_candidates(&app.app_config.repo_url, &candidates) {
                app.trigger_sync_soon();
                triggered.push(id.clone());
            }
        }
        triggered
    }

    /// Run cross-app shared CAS garbage collection under the global write lock.
    pub async fn gc_shared_blobs(&self) -> Result<usize, String> {
        let _guard = self.cas_gc_lock.write().await;
        let data_dir = self.config.data_dir.clone();
        tokio::task::spawn_blocking(move || prune_stale_shared_blobs(&data_dir))
            .await
            .map_err(|e| format!("shared CAS GC task panicked: {e}"))?
    }

    /// Spawn one independent background sync loop per app plus a periodic shared CAS GC loop.
    pub fn spawn_sync_loops(self: &Arc<Self>) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = Vec::with_capacity(self.apps.len() + 1);
        for app in self.apps.values() {
            handles.push(app.spawn_sync_loop());
        }

        let state = Arc::clone(self);
        handles.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(PERIODIC_CAS_GC_INTERVAL).await;
                if let Err(err) = state.gc_shared_blobs().await {
                    tracing::warn!("periodic shared CAS GC failed: {err}");
                }
            }
        }));

        handles
    }
}

/// Independent sync runtime state for a single mirrored app.
pub struct AppSyncState {
    pub app_config: AppConfig,
    pub filter_policy: FilterPolicy,
    pub data_dir: PathBuf,
    pub app_data_dir: PathBuf,
    pub shared_blobs_dir: PathBuf,
    pub mode: SyncMode,
    pub upstream_url: Option<String>,
    pub sync_interval_secs: u64,
    pub max_inline_icon_bytes: usize,
    pub max_total_inline_icons_bytes: usize,
    pub signer: Option<MirrorSigner>,
    pub verifying_key: Option<VerifyingKey>,
    snapshot: RwLock<Option<Arc<Snapshot>>>,
    sync_status: RwLock<SyncRuntimeStatus>,
    sync_lock: Mutex<()>,
    pub sync_notify: Arc<Notify>,
    http_client: reqwest::Client,
    cas_gc_lock: Arc<tokio::sync::RwLock<()>>,
}

impl AppSyncState {
    pub fn app_id(&self) -> &str {
        &self.app_config.id
    }

    pub fn current_snapshot(&self) -> Option<Arc<Snapshot>> {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_snapshot(&self, snap: Arc<Snapshot>) {
        let mut guard = self.snapshot.write().unwrap_or_else(|e| e.into_inner());
        *guard = Some(snap);
    }

    pub fn runtime_status(&self) -> SyncRuntimeStatus {
        self.sync_status
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn trigger_sync_soon(&self) {
        self.sync_notify.notify_one();
    }

    /// Run a single sync cycle for this app (serialized per-app by `sync_lock`).
    pub async fn sync_once(&self) -> Result<SyncOutcome, String> {
        let _guard = self.sync_lock.lock().await;
        let attempt_at = chrono::Utc::now().to_rfc3339();
        {
            let mut st = self.sync_status.write().unwrap_or_else(|e| e.into_inner());
            st.last_sync_attempt_at = Some(attempt_at);
        }

        let result = match self.mode {
            SyncMode::Upstream => {
                let res = self.sync_from_git("github").await;
                if res.is_ok() {
                    let mut st = self.sync_status.write().unwrap_or_else(|e| e.into_inner());
                    st.last_sync_error = None;
                    st.consecutive_failures = 0;
                }
                res
            }
            SyncMode::Downstream => self.sync_downstream_with_fallback().await,
        };

        match &result {
            Ok(SyncOutcome::Updated { .. }) => {
                self.try_gc_shared_blobs().await;
            }
            Ok(SyncOutcome::UpToDate(_)) => {}
            Err(err) => {
                let mut st = self.sync_status.write().unwrap_or_else(|e| e.into_inner());
                st.last_sync_error = Some(err.clone());
                st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                tracing::error!(
                    app = %self.app_id(),
                    error = %err,
                    failures = st.consecutive_failures,
                    "sync failed"
                );
            }
        }

        result
    }

    async fn try_gc_shared_blobs(&self) {
        let Ok(_gc_write) = self.cas_gc_lock.try_write() else {
            // Another app is currently staging blobs; defer GC until it finishes or periodic tick.
            return;
        };
        let data_dir = self.data_dir.clone();
        match tokio::task::spawn_blocking(move || prune_stale_shared_blobs(&data_dir)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                tracing::warn!(app = %self.app_id(), "failed to prune shared CAS blobs: {err}");
            }
            Err(err) => {
                tracing::warn!(app = %self.app_id(), "shared CAS GC task panicked: {err}");
            }
        }
    }

    /// Spawn this app's independent polling + webhook-triggered background sync loop.
    pub fn spawn_sync_loop(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let app = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = app.sync_once().await {
                tracing::warn!(app = %app.app_id(), "initial sync failed: {err}");
            }

            let interval = Duration::from_secs(app.sync_interval_secs);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {
                        tracing::debug!(app = %app.app_id(), "periodic sync tick");
                    }
                    _ = app.sync_notify.notified() => {
                        tracing::info!(app = %app.app_id(), "webhook/manual sync trigger received");
                    }
                }
                match app.sync_once().await {
                    Ok(SyncOutcome::UpToDate(rev)) => {
                        tracing::debug!(app = %app.app_id(), revision = %rev, "already up to date");
                    }
                    Ok(SyncOutcome::Updated {
                        revision,
                        source,
                        reused_files,
                        downloaded_files,
                    }) => {
                        tracing::info!(
                            app = %app.app_id(),
                            revision = %revision,
                            source = %source,
                            reused_files,
                            downloaded_files,
                            "snapshot updated"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(app = %app.app_id(), "background sync error: {err}");
                    }
                }
            }
        })
    }

    async fn sync_downstream_with_fallback(&self) -> Result<SyncOutcome, String> {
        match self.sync_from_upstream_mirror().await {
            Ok(outcome) => {
                let mut st = self.sync_status.write().unwrap_or_else(|e| e.into_inner());
                st.last_sync_error = None;
                st.consecutive_failures = 0;
                Ok(outcome)
            }
            Err(upstream_err) => {
                let next_failures = self
                    .runtime_status()
                    .consecutive_failures
                    .saturating_add(1);
                let has_snapshot = self.current_snapshot().is_some();

                if next_failures >= 2 || !has_snapshot {
                    tracing::warn!(
                        app = %self.app_id(),
                        failures = next_failures,
                        has_snapshot,
                        error = %upstream_err,
                        "upstream mirror unreachable; falling back to direct git sync"
                    );
                    match self.sync_from_git("fallback_github").await {
                        Ok(outcome) => {
                            let mut st = self
                                .sync_status
                                .write()
                                .unwrap_or_else(|e| e.into_inner());
                            st.consecutive_failures = next_failures;
                            st.last_sync_error = Some(upstream_err);
                            Ok(outcome)
                        }
                        Err(git_err) => Err(format!(
                            "upstream failed ({upstream_err}); fallback git sync also failed ({git_err})"
                        )),
                    }
                } else {
                    Err(upstream_err)
                }
            }
        }
    }

    async fn sync_from_git(&self, source_label: &str) -> Result<SyncOutcome, String> {
        let remote_sha =
            git_ls_remote_head(&self.app_config.repo_url, &self.app_config.branch).await?;
        if let Some(curr) = self.current_snapshot()
            && curr.revision == remote_sha {
                return Ok(SyncOutcome::UpToDate(remote_sha));
            }

        let git_cache = self.app_data_dir.join("git-cache");
        let fetched_sha = git_shallow_fetch(
            &git_cache,
            &self.app_config.repo_url,
            &self.app_config.branch,
        )
        .await?;

        if let Some(curr) = self.current_snapshot()
            && curr.revision == fetched_sha {
                return Ok(SyncOutcome::UpToDate(fetched_sha));
            }

        let _gc_read = self.cas_gc_lock.read().await;

        let releases_dir = self.app_data_dir.join("releases");
        fs::create_dir_all(&releases_dir)
            .map_err(|e| format!("failed to create releases dir: {e}"))?;
        let tmp_dir = releases_dir.join(format!("{}.tmp.{}", fetched_sha, next_temp_suffix()));
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("failed to create temp release dir: {e}"))?;

        let extract_res = git_archive_extract(&git_cache, &fetched_sha, &tmp_dir).await;
        if let Err(err) = extract_res {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        let activated = self
            .finalize_release_dir(
                tmp_dir.clone(),
                fetched_sha.clone(),
                source_label.to_string(),
            )
            .await;

        match activated {
            Ok(snap) => {
                let file_count = snap.manifest.files.len();
                self.set_snapshot(Arc::new(snap));
                Ok(SyncOutcome::Updated {
                    revision: fetched_sha,
                    source: source_label.to_string(),
                    reused_files: 0,
                    downloaded_files: file_count,
                })
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                Err(err)
            }
        }
    }

    async fn sync_from_upstream_mirror(&self) -> Result<SyncOutcome, String> {
        let upstream_base = self
            .upstream_url
            .as_deref()
            .ok_or_else(|| format!("app '{}': missing upstream URL in downstream mode", self.app_id()))?;

        // 1. Poll {app_upstream_url}/v1/status
        let status_url = format!("{upstream_base}/v1/status");
        let status_resp = self
            .http_client
            .get(&status_url)
            .timeout(UPSTREAM_STATUS_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("failed to query upstream status {status_url}: {e}"))?;
        if !status_resp.status().is_success() {
            return Err(format!(
                "upstream status {status_url} returned HTTP {}",
                status_resp.status()
            ));
        }

        #[derive(Deserialize)]
        struct UpstreamStatus {
            revision: Option<String>,
        }

        let upstream_status: UpstreamStatus = status_resp
            .json()
            .await
            .map_err(|e| format!("failed to parse upstream status JSON: {e}"))?;
        let upstream_rev = upstream_status
            .revision
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upstream mirror has no active revision yet".to_string())?;

        let prev_snapshot = self.current_snapshot();
        if let Some(curr) = &prev_snapshot
            && curr.revision == upstream_rev {
                return Ok(SyncOutcome::UpToDate(upstream_rev));
            }

        // 2. Fetch {app_upstream_url}/v1/manifest.json and verify signature
        let manifest_url = format!("{upstream_base}/v1/manifest.json");
        let manifest_resp = self
            .http_client
            .get(&manifest_url)
            .timeout(UPSTREAM_MANIFEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("failed to fetch upstream manifest {manifest_url}: {e}"))?;
        if !manifest_resp.status().is_success() {
            return Err(format!(
                "upstream manifest {manifest_url} returned HTTP {}",
                manifest_resp.status()
            ));
        }

        // Prefer X-Plugin-Signature, fall back to legacy X-MisaRin-Signature
        let sig_header = manifest_resp
            .headers()
            .get("x-plugin-signature")
            .or_else(|| manifest_resp.headers().get("x-misarin-signature"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        let manifest_bytes = manifest_resp
            .bytes()
            .await
            .map_err(|e| format!("failed to read upstream manifest body: {e}"))?;

        if let Some(vk) = &self.verifying_key {
            let sig = sig_header.as_deref().ok_or_else(|| {
                "upstream manifest missing required X-Plugin-Signature / X-MisaRin-Signature header"
                    .to_string()
            })?;
            verify_signature_base64(vk, &manifest_bytes, sig)
                .map_err(|e| format!("upstream manifest signature rejected: {e}"))?;
        }

        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| format!("failed to parse upstream manifest JSON: {e}"))?;
        let target_rev = manifest.revision.trim().to_string();
        if target_rev.is_empty() {
            return Err("upstream manifest has empty revision".to_string());
        }

        if let Some(curr) = &prev_snapshot
            && curr.revision == target_rev {
                return Ok(SyncOutcome::UpToDate(target_rev));
            }

        // 3. Hold shared CAS GC read lock while staging & finalizing so cross-app GC cannot delete newly downloaded blobs
        let _gc_read = self.cas_gc_lock.read().await;

        let releases_dir = self.app_data_dir.join("releases");
        fs::create_dir_all(&releases_dir)
            .map_err(|e| format!("failed to create releases dir: {e}"))?;
        let tmp_dir = releases_dir.join(format!("{}.tmp.{}", target_rev, next_temp_suffix()));
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| format!("failed to create temp release dir: {e}"))?;

        let stage_res = self
            .stage_downstream_files(
                upstream_base,
                &target_rev,
                &manifest,
                prev_snapshot.as_deref(),
                &tmp_dir,
            )
            .await;

        let (reused_files, downloaded_files) = match stage_res {
            Ok(counts) => counts,
            Err(err) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(err);
            }
        };

        // 4. Validate locally, build bootstrap/manifest, sign locally, atomically swap `current`
        match self
            .finalize_release_dir(tmp_dir.clone(), target_rev.clone(), "upstream".to_string())
            .await
        {
            Ok(snap) => {
                self.set_snapshot(Arc::new(snap));
                Ok(SyncOutcome::Updated {
                    revision: target_rev,
                    source: "upstream".to_string(),
                    reused_files,
                    downloaded_files,
                })
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                Err(err)
            }
        }
    }

    async fn stage_downstream_files(
        &self,
        upstream_base: &str,
        target_rev: &str,
        manifest: &Manifest,
        prev_snapshot: Option<&Snapshot>,
        tmp_dir: &Path,
    ) -> Result<(usize, usize), String> {
        let blobs_dir = &self.shared_blobs_dir;
        fs::create_dir_all(blobs_dir)
            .map_err(|e| format!("failed to create blobs dir {}: {e}", blobs_dir.display()))?;

        struct MissingBlob {
            rel_path: String,
            size: u64,
            sha256: String,
            dst_paths: Vec<PathBuf>,
        }

        let mut reused_files = 0usize;
        let mut downloaded_files = 0usize;
        let mut missing_by_sha: BTreeMap<String, MissingBlob> = BTreeMap::new();

        for (raw_rel, entry) in &manifest.files {
            let clean_rel = sanitize_repo_rel_path(raw_rel)?;
            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(format!(
                    "upstream manifest contains invalid sha256 for '{clean_rel}'"
                ));
            }
            let expected_sha = entry.sha256.to_ascii_lowercase();
            let dst_path = tmp_dir.join(&clean_rel);
            if let Some(parent) = dst_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
            }

            // Priority 1: reuse unchanged file from this app's active snapshot via hard-link
            let mut reused = false;
            if let Some(prev) = prev_snapshot
                && let Some(prev_entry) = prev.manifest.files.get(&clean_rel)
                    && prev_entry.sha256 == expected_sha && prev_entry.size == entry.size {
                        let old_path = prev.release_dir.join(&clean_rel);
                        if old_path.is_file() {
                            link_or_copy(&old_path, &dst_path)?;
                            reused = true;
                        }
                    }

            // Priority 2: reuse verified shared CAS blob cache `{data_dir}/blobs/<sha256>`
            if !reused {
                let blob_path = blobs_dir.join(&expected_sha);
                if let Ok(meta) = fs::metadata(&blob_path)
                    && meta.is_file() && meta.len() == entry.size {
                        link_or_copy(&blob_path, &dst_path)?;
                        reused = true;
                    }
            }

            if reused {
                reused_files += 1;
                continue;
            }

            missing_by_sha
                .entry(expected_sha.clone())
                .and_modify(|m| m.dst_paths.push(dst_path.clone()))
                .or_insert_with(|| MissingBlob {
                    rel_path: clean_rel,
                    size: entry.size,
                    sha256: expected_sha,
                    dst_paths: vec![dst_path],
                });
        }

        if missing_by_sha.is_empty() {
            return Ok((reused_files, downloaded_files));
        }

        let blob_templates = self.app_config.normalized_blob_sources();
        let semaphore = Arc::new(Semaphore::new(DOWNSTREAM_MAX_CONCURRENT_DOWNLOADS));
        let mut join_set: JoinSet<Result<(usize, usize), String>> = JoinSet::new();

        for missing in missing_by_sha.into_values() {
            let mut sources: Vec<(String, Duration)> = blob_templates
                .iter()
                .map(|tpl| {
                    (
                        expand_blob_source_url(tpl, target_rev, &missing.rel_path),
                        BLOB_SOURCE_DOWNLOAD_TIMEOUT,
                    )
                })
                .collect();
            let fallback_url = format!(
                "{}/{}?rev={}",
                upstream_base,
                encode_url_path(&missing.rel_path),
                encode_url_component(target_rev)
            );
            sources.push((fallback_url, UPSTREAM_FILE_TIMEOUT));

            let client = self.http_client.clone();
            let blobs_dir = blobs_dir.clone();
            let sem = Arc::clone(&semaphore);

            join_set.spawn(async move {
                let _permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| "download semaphore closed".to_string())?;

                let blob_path = download_blob_with_fallback(
                    &client,
                    &sources,
                    &blobs_dir,
                    missing.size,
                    &missing.sha256,
                    &missing.rel_path,
                )
                .await?;

                for dst in &missing.dst_paths {
                    link_or_copy(&blob_path, dst)?;
                }

                let extra_reused = missing.dst_paths.len().saturating_sub(1);
                Ok((1usize, extra_reused))
            });
        }

        while let Some(res) = join_set.join_next().await {
            match res {
                Ok(Ok((dl, extra_reused))) => {
                    downloaded_files += dl;
                    reused_files += extra_reused;
                }
                Ok(Err(err)) => {
                    join_set.abort_all();
                    return Err(err);
                }
                Err(join_err) => {
                    join_set.abort_all();
                    return Err(format!("download task failed: {join_err}"));
                }
            }
        }

        Ok((reused_files, downloaded_files))
    }

    async fn finalize_release_dir(
        &self,
        tmp_dir: PathBuf,
        revision: String,
        source: String,
    ) -> Result<Snapshot, String> {
        let app_id = self.app_config.id.clone();
        let app_data_dir = self.app_data_dir.clone();
        let filter_policy = self.filter_policy.clone();
        let signer = self.signer.clone();
        let max_icon = self.max_inline_icon_bytes;
        let max_total_icons = self.max_total_inline_icons_bytes;
        let synced_at = chrono::Utc::now().to_rfc3339();

        tokio::task::spawn_blocking(move || {
            let snap = build_snapshot_in_dir(
                &app_id,
                &tmp_dir,
                revision,
                synced_at,
                source,
                &filter_policy,
                signer.as_ref(),
                max_icon,
                max_total_icons,
                true,
            )?;
            activate_release_atomic(&app_data_dir, &tmp_dir, snap)
        })
        .await
        .map_err(|e| format!("snapshot finalization task failed: {e}"))?
    }
}

fn extract_webhook_repo_candidates(body: &[u8]) -> Vec<String> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let Some(repo) = val.get("repository").and_then(|v| v.as_object()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for field in ["clone_url", "html_url", "ssh_url", "full_name"] {
        if let Some(s) = repo
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push(s.to_string());
        }
    }
    out
}

fn normalize_repo_identity(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .to_ascii_lowercase()
}

fn extract_owner_repo_slug(raw: &str) -> Option<String> {
    let norm = normalize_repo_identity(raw);
    if let Some(rest) = norm
        .strip_prefix("https://")
        .or_else(|| norm.strip_prefix("http://"))
        .or_else(|| norm.strip_prefix("ssh://"))
    {
        let (_host, path) = rest.split_once('/')?;
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            return Some(format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]));
        }
        return None;
    }

    if let Some((_, path)) = norm.split_once(':') {
        let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        if segs.len() >= 2 {
            return Some(format!("{}/{}", segs[segs.len() - 2], segs[segs.len() - 1]));
        }
        return None;
    }

    let segs: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() == 2 {
        return Some(format!("{}/{}", segs[0], segs[1]));
    }
    None
}

fn repo_url_matches_candidates(app_repo_url: &str, candidates: &[String]) -> bool {
    let app_norm = normalize_repo_identity(app_repo_url);
    let app_slug = extract_owner_repo_slug(app_repo_url);

    for cand in candidates {
        let cand_norm = normalize_repo_identity(cand);
        if !app_norm.is_empty() && app_norm == cand_norm {
            return true;
        }
        if let (Some(a_slug), Some(c_slug)) = (&app_slug, extract_owner_repo_slug(cand))
            && a_slug == &c_slug {
                return true;
            }
    }
    false
}

fn link_or_copy(src: &Path, dst: &Path) -> Result<(), String> {
    match fs::hard_link(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::copy(src, dst).map_err(|e| {
                format!(
                    "failed to copy reused file {} -> {}: {e}",
                    src.display(),
                    dst.display()
                )
            })?;
            Ok(())
        }
    }
}

pub fn expand_blob_source_url(template: &str, rev: &str, clean_rel_path: &str) -> String {
    let encoded_rev = encode_url_component(rev);
    let encoded_path = encode_url_path(clean_rel_path);
    template
        .replace("{rev}", &encoded_rev)
        .replace("{path}", &encoded_path)
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

struct DownloadAttemptError {
    message: String,
    permanent_for_source: bool,
}

async fn download_blob_with_fallback(
    client: &reqwest::Client,
    sources: &[(String, Duration)],
    blobs_dir: &Path,
    expected_size: u64,
    expected_sha256: &str,
    rel_path: &str,
) -> Result<PathBuf, String> {
    let blob_path = blobs_dir.join(expected_sha256);
    let mut bad_sources = vec![false; sources.len()];
    let mut last_error = String::from("no download sources configured");

    for round in 0..=DOWNSTREAM_FILE_MAX_RETRIES {
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(500 * round as u64)).await;
        }

        let mut tried_any = false;
        for (idx, (url, timeout)) in sources.iter().enumerate() {
            if bad_sources[idx] {
                continue;
            }
            tried_any = true;

            match download_and_verify_to_blob(
                client,
                url,
                *timeout,
                blobs_dir,
                &blob_path,
                expected_size,
                expected_sha256,
            )
            .await
            {
                Ok(()) => {
                    if idx > 0 || round > 0 {
                        tracing::info!(
                            path = %rel_path,
                            source_index = idx,
                            round,
                            "downloaded and verified blob after fallback/retry"
                        );
                    }
                    return Ok(blob_path);
                }
                Err(err) => {
                    tracing::warn!(
                        path = %rel_path,
                        source_index = idx,
                        round,
                        permanent = err.permanent_for_source,
                        error = %err.message,
                        "blob download attempt failed"
                    );
                    if err.permanent_for_source {
                        bad_sources[idx] = true;
                    }
                    last_error = err.message;
                }
            }
        }

        if !tried_any || bad_sources.iter().all(|&b| b) {
            break;
        }
    }

    Err(format!(
        "failed to download verified blob for '{rel_path}' after trying {} source(s): {last_error}",
        sources.len()
    ))
}

async fn download_and_verify_to_blob(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
    blobs_dir: &Path,
    blob_path: &Path,
    expected_size: u64,
    expected_sha256: &str,
) -> Result<(), DownloadAttemptError> {
    let resp = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(|e| DownloadAttemptError {
            message: format!("failed to download {url}: {e}"),
            permanent_for_source: false,
        })?;

    let status = resp.status();
    if !status.is_success() {
        let code = status.as_u16();
        let permanent = status.is_client_error() && code != 408 && code != 429;
        return Err(DownloadAttemptError {
            message: format!("downloading {url} returned HTTP {status}"),
            permanent_for_source: permanent,
        });
    }

    let part_path = blobs_dir.join(format!("{expected_sha256}.part.{}", next_temp_suffix()));
    let mut part_guard = TempFileGuard::new(part_path.clone());

    let mut file = tokio::fs::File::create(&part_path)
        .await
        .map_err(|e| DownloadAttemptError {
            message: format!("failed to create {}: {e}", part_path.display()),
            permanent_for_source: false,
        })?;

    let mut hasher = Sha256::new();
    let mut total: u64 = 0;

    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| DownloadAttemptError {
            message: format!("stream error downloading {url}: {e}"),
            permanent_for_source: false,
        })?;
        file.write_all(&chunk)
            .await
            .map_err(|e| DownloadAttemptError {
                message: format!("write error for {}: {e}", part_path.display()),
                permanent_for_source: false,
            })?;
        hasher.update(&chunk);
        total += chunk.len() as u64;
    }

    file.flush().await.map_err(|e| DownloadAttemptError {
        message: format!("flush error for {}: {e}", part_path.display()),
        permanent_for_source: false,
    })?;
    drop(file);

    if total != expected_size {
        return Err(DownloadAttemptError {
            message: format!(
                "downloaded file {url} size mismatch: expected {expected_size}, got {total}"
            ),
            permanent_for_source: true,
        });
    }

    let actual_sha = hex::encode(hasher.finalize());
    if actual_sha != expected_sha256 {
        return Err(DownloadAttemptError {
            message: format!(
                "downloaded file {url} sha256 mismatch: expected {expected_sha256}, got {actual_sha}"
            ),
            permanent_for_source: true,
        });
    }

    fs::rename(&part_path, blob_path).map_err(|e| DownloadAttemptError {
        message: format!(
            "failed to atomically move {} -> {}: {e}",
            part_path.display(),
            blob_path.display()
        ),
        permanent_for_source: false,
    })?;
    part_guard.disarm();

    Ok(())
}

async fn git_ls_remote_head(repo_url: &str, branch: &str) -> Result<String, String> {
    let ref_spec = format!("refs/heads/{branch}");
    let mut cmd = tokio::process::Command::new("git");
    cmd.args(["ls-remote", repo_url, &ref_spec])
        .env("GIT_TERMINAL_PROMPT", "0")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let output = tokio::time::timeout(GIT_LS_REMOTE_TIMEOUT, cmd.output())
        .await
        .map_err(|_| format!("git ls-remote timed out after {:?}", GIT_LS_REMOTE_TIMEOUT))?
        .map_err(|e| format!("failed to execute git ls-remote: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "git ls-remote failed (exit {}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(sha), Some(r)) = (parts.next(), parts.next())
            && r == ref_spec && is_valid_git_sha(sha) {
                return Ok(sha.to_ascii_lowercase());
            }
    }

    Err(format!(
        "git ls-remote returned no matching head for {ref_spec} in {repo_url}"
    ))
}

async fn git_shallow_fetch(
    git_cache: &Path,
    repo_url: &str,
    branch: &str,
) -> Result<String, String> {
    if !git_cache.join("HEAD").is_file() {
        fs::create_dir_all(git_cache)
            .map_err(|e| format!("failed to create git-cache dir: {e}"))?;
        let mut init_cmd = tokio::process::Command::new("git");
        init_cmd
            .args(["init", "--bare"])
            .arg(git_cache)
            .env("GIT_TERMINAL_PROMPT", "0")
            .kill_on_drop(true)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = tokio::time::timeout(Duration::from_secs(30), init_cmd.output())
            .await
            .map_err(|_| "git init --bare timed out".to_string())?
            .map_err(|e| format!("failed to run git init --bare: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git init --bare failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    let refspec = format!("+refs/heads/{branch}:refs/heads/{branch}");
    let mut fetch_cmd = tokio::process::Command::new("git");
    fetch_cmd
        .arg("--git-dir")
        .arg(git_cache)
        .args(["fetch", "--no-tags", "--depth=1", repo_url, &refspec])
        .env("GIT_TERMINAL_PROMPT", "0")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = tokio::time::timeout(GIT_FETCH_TIMEOUT, fetch_cmd.output())
        .await
        .map_err(|_| format!("git fetch timed out after {:?}", GIT_FETCH_TIMEOUT))?
        .map_err(|e| format!("failed to run git fetch: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git fetch failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let mut rev_cmd = tokio::process::Command::new("git");
    rev_cmd
        .arg("--git-dir")
        .arg(git_cache)
        .args(["rev-parse", &format!("refs/heads/{branch}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let rev_out = tokio::time::timeout(Duration::from_secs(15), rev_cmd.output())
        .await
        .map_err(|_| "git rev-parse timed out".to_string())?
        .map_err(|e| format!("failed to run git rev-parse: {e}"))?;
    if !rev_out.status.success() {
        return Err(format!(
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&rev_out.stderr).trim()
        ));
    }

    let sha = String::from_utf8_lossy(&rev_out.stdout)
        .trim()
        .to_ascii_lowercase();
    if !is_valid_git_sha(&sha) {
        return Err(format!("invalid git commit sha from rev-parse: {sha:?}"));
    }
    Ok(sha)
}

async fn git_archive_extract(git_cache: &Path, sha: &str, dst_dir: &Path) -> Result<(), String> {
    let git_cache = git_cache.to_path_buf();
    let sha = sha.to_string();
    let dst_dir = dst_dir.to_path_buf();

    tokio::time::timeout(
        GIT_ARCHIVE_TIMEOUT,
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let mut child = std::process::Command::new("git")
                .arg("--git-dir")
                .arg(&git_cache)
                .args(["archive", "--format=tar", &sha])
                .env("GIT_TERMINAL_PROMPT", "0")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("failed to spawn git archive: {e}"))?;

            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "git archive stdout pipe unavailable".to_string())?;

            let mut archive = tar::Archive::new(stdout);
            let entries = archive
                .entries()
                .map_err(|e| format!("failed to read tar entries from git archive: {e}"))?;

            for entry_res in entries {
                let mut entry =
                    entry_res.map_err(|e| format!("failed to read tar entry: {e}"))?;
                if !entry.header().entry_type().is_file() {
                    continue;
                }
                let raw_path = entry
                    .path()
                    .map_err(|e| format!("invalid path in tar entry: {e}"))?;
                let Some(path_str) = raw_path.to_str() else {
                    continue;
                };
                let Some(clean_rel) = filter_extract_rel_path(path_str) else {
                    continue;
                };

                let out_path = dst_dir.join(&clean_rel);
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
                }
                let mut out_file = File::create(&out_path)
                    .map_err(|e| format!("failed to create {}: {e}", out_path.display()))?;
                io::copy(&mut entry, &mut out_file)
                    .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;
            }

            let output = child
                .wait_with_output()
                .map_err(|e| format!("failed to wait on git archive: {e}"))?;
            if !output.status.success() {
                return Err(format!(
                    "git archive failed (exit {}): {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Ok(())
        }),
    )
    .await
    .map_err(|_| format!("git archive timed out after {:?}", GIT_ARCHIVE_TIMEOUT))?
    .map_err(|e| format!("git archive task panicked: {e}"))?
}

fn is_valid_git_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn encode_url_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_url_path(rel_path: &str) -> String {
    rel_path
        .split('/')
        .map(encode_url_component)
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_repo_matching_handles_clone_html_ssh_and_full_name() {
        let app_url = "https://github.com/AimesSoft/erika_plugins.git";
        assert!(repo_url_matches_candidates(
            app_url,
            &["AimesSoft/erika_plugins".to_string()]
        ));
        assert!(repo_url_matches_candidates(
            app_url,
            &["https://github.com/aimessoft/erika_plugins".to_string()]
        ));
        assert!(repo_url_matches_candidates(
            app_url,
            &["git@github.com:AimesSoft/erika_plugins.git".to_string()]
        ));
        assert!(!repo_url_matches_candidates(
            app_url,
            &["AimesSoft/misarin2_plugin".to_string()]
        ));
    }
}
