use clap::{Parser, ValueEnum};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

pub const DEFAULT_LISTEN: &str = "127.0.0.1:18780";
pub const DEFAULT_NODE: &str = "default";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/aimes-plugin-mirror";
pub const DEFAULT_BRANCH: &str = "main";
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_MAX_INLINE_ICON_BYTES: usize = 262_144; // 256 KiB
pub const DEFAULT_MAX_TOTAL_INLINE_ICONS_BYTES: usize = 2_097_152; // 2 MiB

pub const RESERVED_APP_IDS: &[&str] = &[
    "v1",
    "dist",
    "plugins",
    "brushes",
    "plugins.json",
    "health",
    "status",
    "apps",
    "webhook",
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    Upstream,
    Downstream,
}

impl SyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncMode::Upstream => "upstream",
            SyncMode::Downstream => "downstream",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterMode {
    #[default]
    PackageOnly,
    FullPlugins,
    All,
}

impl FilterMode {
    pub fn as_str(self) -> &'static str {
        match self {
            FilterMode::PackageOnly => "package_only",
            FilterMode::FullPlugins => "full_plugins",
            FilterMode::All => "all",
        }
    }
}

/// Reserved V1 configuration placeholder for future external release asset mirroring.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAssetsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
}

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

fn default_node() -> String {
    DEFAULT_NODE.to_string()
}

fn default_data_dir() -> PathBuf {
    PathBuf::from(DEFAULT_DATA_DIR)
}

fn default_branch() -> String {
    DEFAULT_BRANCH.to_string()
}

fn default_sync_interval_secs() -> u64 {
    DEFAULT_SYNC_INTERVAL_SECS
}

fn default_max_inline_icon_bytes() -> usize {
    DEFAULT_MAX_INLINE_ICON_BYTES
}

fn default_max_total_inline_icons_bytes() -> usize {
    DEFAULT_MAX_TOTAL_INLINE_ICONS_BYTES
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub id: String,
    pub repo_url: String,
    #[serde(default = "default_branch")]
    pub branch: String,
    #[serde(default)]
    pub filter_mode: FilterMode,
    #[serde(default)]
    pub include_prefixes: Vec<String>,
    #[serde(default)]
    pub exclude_prefixes: Vec<String>,
    #[serde(default)]
    pub exclude_extensions: Vec<String>,
    #[serde(default)]
    pub upstream_url: Option<String>,
    #[serde(default)]
    pub blob_sources: Vec<String>,
    #[serde(default)]
    pub sync_interval_secs: Option<u64>,
    #[serde(default)]
    pub external_assets: Option<ExternalAssetsConfig>,
}

impl AppConfig {
    pub fn normalized_blob_sources(&self) -> Vec<String> {
        self.blob_sources
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        validate_app_id(&self.id)?;

        if self.repo_url.trim().is_empty() {
            return Err(format!("app '{}': repo_url must not be empty", self.id));
        }

        if self.branch.trim().is_empty() {
            return Err(format!("app '{}': branch must not be empty", self.id));
        }

        if let Some(interval) = self.sync_interval_secs
            && interval == 0 {
                return Err(format!(
                    "app '{}': sync_interval_secs must be >= 1",
                    self.id
                ));
            }

        if let Some(up) = self.upstream_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !(up.starts_with("http://") || up.starts_with("https://")) {
                return Err(format!(
                    "app '{}': upstream_url '{up}' must start with http:// or https://",
                    self.id
                ));
            }

        for tpl in self.normalized_blob_sources() {
            if !(tpl.starts_with("http://") || tpl.starts_with("https://")) {
                return Err(format!(
                    "app '{}': invalid blob_sources template '{tpl}': must start with http:// or https://",
                    self.id
                ));
            }
        }

        if let Some(ext) = &self.external_assets {
            for host in &ext.allowed_hosts {
                let h = host.trim();
                if h.is_empty() || h.contains('/') || h.contains(char::is_whitespace) {
                    return Err(format!(
                        "app '{}': invalid external_assets.allowed_hosts entry '{host}'",
                        self.id
                    ));
                }
            }
        }

        Ok(())
    }
}

/// Strictly validate an app identifier:
/// - non-empty
/// - ASCII lowercase alphanumeric, `_`, or `-` only (`[a-z0-9_-]`)
/// - not in `RESERVED_APP_IDS`
pub fn validate_app_id(id: &str) -> Result<(), String> {
    if id.is_empty() {
        return Err("app id must not be empty".to_string());
    }
    if RESERVED_APP_IDS.contains(&id) {
        return Err(format!("app id '{id}' is a reserved path segment"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "invalid app id '{id}': only [a-z0-9_-] characters are allowed"
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default)]
    pub mode: SyncMode,
    #[serde(default = "default_node")]
    pub node: String,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub default_app: Option<String>,
    #[serde(default = "default_sync_interval_secs")]
    pub sync_interval_secs: u64,
    #[serde(default)]
    pub signing_key_file: Option<PathBuf>,
    #[serde(default)]
    pub verify_pubkey_hex: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub upstream_base_url: Option<String>,
    #[serde(default = "default_max_inline_icon_bytes")]
    pub max_inline_icon_bytes: usize,
    #[serde(default = "default_max_total_inline_icons_bytes")]
    pub max_total_inline_icons_bytes: usize,
    #[serde(default)]
    pub apps: Vec<AppConfig>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            mode: SyncMode::Upstream,
            node: default_node(),
            data_dir: default_data_dir(),
            default_app: None,
            sync_interval_secs: default_sync_interval_secs(),
            signing_key_file: None,
            verify_pubkey_hex: None,
            webhook_secret: None,
            upstream_base_url: None,
            max_inline_icon_bytes: default_max_inline_icon_bytes(),
            max_total_inline_icons_bytes: default_max_total_inline_icons_bytes(),
            apps: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Parser)]
#[command(
    name = "aimes-plugin-mirror",
    version,
    about = "Multi-app plugin store acceleration & sync mirror server"
)]
pub struct CliArgs {
    /// Path to TOML configuration file (e.g. /etc/aimes-plugin-mirror/repos.toml)
    #[arg(long, env = "AIMES_MIRROR_CONFIG")]
    pub config: Option<PathBuf>,

    /// Override HTTP listen address (default 127.0.0.1:18780)
    #[arg(long, env = "AIMES_MIRROR_LISTEN")]
    pub listen: Option<String>,

    /// Override sync mode (upstream or downstream)
    #[arg(long, value_enum, env = "AIMES_MIRROR_MODE")]
    pub mode: Option<SyncMode>,

    /// Override node identifier reported in /v1/status and /v1/apps
    #[arg(long, env = "AIMES_MIRROR_NODE")]
    pub node: Option<String>,

    /// Override persistent data directory
    #[arg(long, env = "AIMES_MIRROR_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Override default app mounted at legacy root paths (/v1/*, /plugins.json, /*)
    #[arg(long, env = "AIMES_MIRROR_DEFAULT_APP")]
    pub default_app: Option<String>,

    /// Override default background sync poll interval in seconds
    #[arg(long, env = "AIMES_MIRROR_SYNC_INTERVAL_SECS")]
    pub sync_interval_secs: Option<u64>,

    /// Override path to 64-hex-char Ed25519 32-byte private key seed file
    #[arg(long, env = "AIMES_MIRROR_SIGNING_KEY_FILE")]
    pub signing_key_file: Option<PathBuf>,

    /// Override 64-hex-char Ed25519 public key for verifying upstream manifests
    #[arg(long, env = "AIMES_MIRROR_VERIFY_PUBKEY_HEX")]
    pub verify_pubkey_hex: Option<String>,

    /// Override GitHub webhook HMAC-SHA256 secret (X-Hub-Signature-256)
    #[arg(long, env = "AIMES_MIRROR_WEBHOOK_SECRET")]
    pub webhook_secret: Option<String>,

    /// Override upstream mirror base URL for downstream mode
    #[arg(long, env = "AIMES_MIRROR_UPSTREAM_BASE_URL")]
    pub upstream_base_url: Option<String>,

    /// Override max raw byte size for a single inline icon in bootstrap.json
    #[arg(long, env = "AIMES_MIRROR_MAX_INLINE_ICON_BYTES")]
    pub max_inline_icon_bytes: Option<usize>,

    /// Override max combined raw byte size for all inline icons in bootstrap.json
    #[arg(long, env = "AIMES_MIRROR_MAX_TOTAL_INLINE_ICONS_BYTES")]
    pub max_total_inline_icons_bytes: Option<usize>,

    /// Print the 64-hex-char Ed25519 public key derived from signing_key_file and exit
    #[arg(long, default_value_t = false)]
    pub print_pubkey: bool,
}

impl Config {
    pub fn from_toml_str(raw: &str) -> Result<Self, String> {
        toml::from_str(raw).map_err(|e| format!("failed to parse TOML config: {e}"))
    }

    pub fn from_toml_file(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read config file {}: {e}", path.display()))?;
        Self::from_toml_str(&raw)
    }

    /// Load TOML configuration (when provided) and apply CLI / environment overrides.
    pub fn from_cli(cli: &CliArgs) -> Result<Self, String> {
        let mut cfg = match &cli.config {
            Some(path) => Self::from_toml_file(path)?,
            None => {
                if cli.print_pubkey {
                    Config::default()
                } else {
                    return Err(
                        "missing configuration file: pass --config <path> or set AIMES_MIRROR_CONFIG"
                            .to_string(),
                    );
                }
            }
        };

        if let Some(v) = &cli.listen {
            cfg.listen = v.clone();
        }
        if let Some(v) = cli.mode {
            cfg.mode = v;
        }
        if let Some(v) = &cli.node {
            cfg.node = v.clone();
        }
        if let Some(v) = &cli.data_dir {
            cfg.data_dir = v.clone();
        }
        if let Some(v) = &cli.default_app {
            let trimmed = v.trim();
            cfg.default_app = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
        }
        if let Some(v) = cli.sync_interval_secs {
            cfg.sync_interval_secs = v;
        }
        if let Some(v) = &cli.signing_key_file {
            cfg.signing_key_file = Some(v.clone());
        }
        if let Some(v) = &cli.verify_pubkey_hex {
            cfg.verify_pubkey_hex = Some(v.clone());
        }
        if let Some(v) = &cli.webhook_secret {
            cfg.webhook_secret = Some(v.clone());
        }
        if let Some(v) = &cli.upstream_base_url {
            cfg.upstream_base_url = Some(v.clone());
        }
        if let Some(v) = cli.max_inline_icon_bytes {
            cfg.max_inline_icon_bytes = v;
        }
        if let Some(v) = cli.max_total_inline_icons_bytes {
            cfg.max_total_inline_icons_bytes = v;
        }

        Ok(cfg)
    }

    pub fn normalized_upstream_base_url(&self) -> Option<String> {
        self.upstream_base_url
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn effective_upstream_url(&self, app: &AppConfig) -> Option<String> {
        if let Some(override_url) = app
            .upstream_url
            .as_deref()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty())
        {
            return Some(override_url);
        }
        self.normalized_upstream_base_url()
            .map(|base| format!("{base}/{}", app.id))
    }

    pub fn effective_sync_interval_secs(&self, app: &AppConfig) -> u64 {
        app.sync_interval_secs.unwrap_or(self.sync_interval_secs)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.sync_interval_secs == 0 {
            return Err("sync_interval_secs must be >= 1".to_string());
        }

        if let Some(base) = self.normalized_upstream_base_url()
            && !(base.starts_with("http://") || base.starts_with("https://")) {
                return Err(format!(
                    "upstream_base_url '{base}' must start with http:// or https://"
                ));
            }

        if self.apps.is_empty() {
            return Err("configuration must define at least one [[apps]] entry".to_string());
        }

        let mut seen_ids = HashSet::new();
        for app in &self.apps {
            app.validate()?;
            if !seen_ids.insert(app.id.as_str()) {
                return Err(format!("duplicate app id '{}'", app.id));
            }

            if self.mode == SyncMode::Downstream {
                let Some(up) = self.effective_upstream_url(app) else {
                    return Err(format!(
                        "downstream mode requires upstream_base_url or per-app upstream_url for app '{}'",
                        app.id
                    ));
                };
                if !(up.starts_with("http://") || up.starts_with("https://")) {
                    return Err(format!(
                        "app '{}': invalid effective upstream URL '{up}'",
                        app.id
                    ));
                }
            }
        }

        if let Some(default_app) = self.default_app.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !seen_ids.contains(default_app) {
                return Err(format!(
                    "default_app '{default_app}' does not match any configured [[apps]] id"
                ));
            }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_id_validation_rules() {
        for ok in ["misarin2", "erika", "enji", "my-app_01", "a"] {
            assert!(validate_app_id(ok).is_ok(), "expected '{ok}' to be valid");
        }
        for bad in [
            "",
            "v1",
            "dist",
            "plugins",
            "brushes",
            "plugins.json",
            "health",
            "status",
            "apps",
            "webhook",
            "Upper",
            "with space",
            "has.dot",
            "a/b",
        ] {
            assert!(
                validate_app_id(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn toml_config_parses_multi_app_and_external_assets() {
        let raw = r#"
listen = "127.0.0.1:18780"
mode = "downstream"
node = "cn"
data_dir = "/var/lib/aimes-plugin-mirror"
default_app = "misarin2"
upstream_base_url = "https://plugins.aimes-soft.com"
sync_interval_secs = 90

[[apps]]
id = "misarin2"
repo_url = "https://github.com/AimesSoft/misarin2_plugin.git"
branch = "main"
filter_mode = "package_only"
blob_sources = [
  "https://ghfast.top/https://raw.githubusercontent.com/AimesSoft/misarin2_plugin/{rev}/{path}",
]

[[apps]]
id = "erika"
repo_url = "https://github.com/AimesSoft/erika_plugins.git"
filter_mode = "full_plugins"
sync_interval_secs = 30
exclude_extensions = ["psd", "blend"]

[apps.external_assets]
enabled = true
allowed_hosts = ["github.com", "objects.githubusercontent.com"]
"#;
        let cfg = Config::from_toml_str(raw).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.apps.len(), 2);
        assert_eq!(
            cfg.effective_upstream_url(&cfg.apps[0]).as_deref(),
            Some("https://plugins.aimes-soft.com/misarin2")
        );
        assert_eq!(
            cfg.effective_upstream_url(&cfg.apps[1]).as_deref(),
            Some("https://plugins.aimes-soft.com/erika")
        );
        assert_eq!(cfg.effective_sync_interval_secs(&cfg.apps[0]), 90);
        assert_eq!(cfg.effective_sync_interval_secs(&cfg.apps[1]), 30);
        assert_eq!(cfg.apps[1].branch, "main");
        assert!(cfg.apps[1].external_assets.as_ref().unwrap().enabled);
    }

    #[test]
    fn reject_unknown_default_app() {
        let raw = r#"
default_app = "missing"
[[apps]]
id = "erika"
repo_url = "https://github.com/AimesSoft/erika_plugins.git"
"#;
        let cfg = Config::from_toml_str(raw).unwrap();
        let err = cfg.validate().unwrap_err();
        assert!(err.contains("default_app"));
    }
}
