use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Five-tier risk classification (docs/02-security-and-audit.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RiskLevel {
    L0,
    L1,
    L2,
    L3,
    L4,
}

impl RiskLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L0 => "L0",
            Self::L1 => "L1",
            Self::L2 => "L2",
            Self::L3 => "L3",
            Self::L4 => "L4",
        }
    }
}

/// Global permission mode controlling approval strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PermissionMode {
    Strict,
    #[default]
    Standard,
    Relaxed,
}

/// Target desktop application access control policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppAccessMode {
    /// Strict whitelist: only explicitly authorized apps are accessible.
    #[default]
    Allowlist,
    /// Blacklist mode: regular apps are allowed except built-in + custom denied apps.
    Denylist,
    /// Full grant mode: regular apps allowed (built-in self-protection deny list still applies).
    AllowAll,
}

fn default_true() -> bool {
    true
}

/// File deletion strategy used by `fs_delete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DeletionMode {
    /// Move targets into a timestamped Trash directory (recoverable).
    #[default]
    Trash,
    /// Permanently remove targets from disk (unrecoverable).
    Permanent,
}

/// User-configurable application settings persisted in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub locale: String,
    pub theme: String,
    pub app_access_mode: AppAccessMode,
    pub approval_timeout_secs: u64,
    #[serde(default = "default_true")]
    pub approval_timeout_auto_approve: bool,
    pub deletion_confirm_timeout_secs: u64,
    #[serde(default)]
    pub deletion_mode: DeletionMode,
    #[serde(default)]
    pub deletion_timeout_auto_approve: bool,
    pub default_delay_secs: u64,
    pub default_lease_minutes: u64,
    pub default_lease_max_steps: u32,
    pub audit_max_file_mb: u64,
    pub audit_max_files: usize,
    pub artifact_max_days: u64,
    pub sandbox_enabled: bool,
}

impl AppSettings {
    pub fn from_config(cfg: &CoreConfig) -> Self {
        Self {
            locale: "zh-CN".to_string(),
            theme: "system".to_string(),
            app_access_mode: AppAccessMode::Allowlist,
            approval_timeout_secs: cfg.approval_timeout_secs,
            approval_timeout_auto_approve: cfg.approval_timeout_auto_approve,
            deletion_confirm_timeout_secs: cfg.deletion_confirm_timeout_secs,
            deletion_mode: cfg.deletion_mode,
            deletion_timeout_auto_approve: cfg.deletion_timeout_auto_approve,
            default_delay_secs: cfg.default_delay_secs,
            default_lease_minutes: cfg.default_lease_minutes,
            default_lease_max_steps: cfg.default_lease_max_steps,
            audit_max_file_mb: (cfg.audit_max_file_bytes / (1024 * 1024)).max(1),
            audit_max_files: cfg.audit_max_files.max(2),
            artifact_max_days: cfg.artifact_max_days.max(1),
            sandbox_enabled: cfg.sandbox_enabled,
        }
    }
}

/// Execution domain tag used for RBAC and audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolDomain {
    Fs,
    Cli,
    Gui,
    Web,
    System,
}

/// Sandbox isolation tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxTier {
    Readonly,
    WorkspaceWrite,
    NetworkWrite,
}

impl SandboxTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Readonly => "readonly",
            Self::WorkspaceWrite => "workspace_write",
            Self::NetworkWrite => "network_write",
        }
    }
}

/// Fine-grained capabilities per authorized target desktop application.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoreConfig {
    pub bind_addr: String,
    pub port: u16,
    pub data_dir: PathBuf,
    pub audit_max_file_bytes: u64,
    pub audit_max_files: usize,
    pub artifact_max_bytes: u64,
    pub artifact_max_days: u64,
    pub approval_timeout_secs: u64,
    pub approval_timeout_auto_approve: bool,
    pub deletion_confirm_timeout_secs: u64,
    pub deletion_mode: DeletionMode,
    pub deletion_timeout_auto_approve: bool,
    pub default_delay_secs: u64,
    pub default_lease_minutes: u64,
    pub default_lease_max_steps: u32,
    pub trash_dir: PathBuf,
    pub delete_max_files: usize,
    pub delete_max_bytes: u64,
    pub allowed_egress_domains: Vec<String>,
    pub build_write_subdirs: Vec<String>,
    pub cache_dirs: Vec<PathBuf>,
    pub sandbox_enabled: bool,
}

impl Default for CoreConfig {
    fn default() -> Self {
        let data_dir = default_data_dir();
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
        let trash_dir = if cfg!(target_os = "macos") {
            home.join(".Trash")
        } else {
            data_dir.join("trash")
        };
        Self {
            bind_addr: "127.0.0.1".to_string(),
            port: 8931,
            data_dir,
            audit_max_file_bytes: 20 * 1024 * 1024, // 20 MiB
            audit_max_files: 10,                    // 10 files => 200 MiB cap
            artifact_max_bytes: 200 * 1024 * 1024,  // 200 MiB independent cap
            artifact_max_days: 7,
            approval_timeout_secs: 120,
            approval_timeout_auto_approve: true,
            deletion_confirm_timeout_secs: 180,
            deletion_mode: DeletionMode::Trash,
            deletion_timeout_auto_approve: false,
            default_delay_secs: 5,
            default_lease_minutes: 5,
            default_lease_max_steps: 20,
            trash_dir,
            delete_max_files: 500,
            delete_max_bytes: 1024 * 1024 * 1024,
            allowed_egress_domains: vec![
                "github.com".to_string(),
                "api.github.com".to_string(),
                "objects.githubusercontent.com".to_string(),
                "registry.npmjs.org".to_string(),
                "pypi.org".to_string(),
                "files.pythonhosted.org".to_string(),
                "crates.io".to_string(),
                "static.crates.io".to_string(),
                "index.crates.io".to_string(),
            ],
            build_write_subdirs: vec![
                "target".to_string(),
                "build".to_string(),
                "dist".to_string(),
                "out".to_string(),
                ".tmp".to_string(),
                "coverage".to_string(),
                "node_modules/.cache".to_string(),
            ],
            cache_dirs: vec![
                home.join(".cache"),
                home.join(".npm"),
                home.join(".cargo").join("registry"),
            ],
            sandbox_enabled: true,
        }
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home
                .join("Library")
                .join("Application Support")
                .join("ComputerSandboxMCP");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(local) = dirs::data_local_dir() {
            return local.join("ComputerSandboxMCP");
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("ComputerSandboxMCP")
}

/// Built-in immutable self-protection deny app identifiers (case-insensitive substring/exact match).
pub fn builtin_deny_apps() -> &'static [&'static str] {
    &[
        "computersandboxmcp",
        "computer-sandbox-mcp",
        "com.computersandbox.mcp",
        "diehao",
        "com.diehao",
        "multi-agent-account-manager",
        "terminal",
        "com.apple.terminal",
        "iterm",
        "iterm2",
        "com.googlecode.iterm2",
        "warp",
        "dev.warp.warp-stable",
        "alacritty",
        "kitty",
        "wezterm",
        "windowsterminal",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "script editor",
        "com.apple.scripteditor2",
        "automator",
        "shortcuts",
        "com.apple.shortcuts",
        "keychain access",
        "com.apple.keychainaccess",
        "passwords",
        "com.apple.passwords",
        "1password",
        "bitwarden",
        "keepass",
        "system settings",
        "system preferences",
        "com.apple.systempreferences",
        "activity monitor",
        "com.apple.activitymonitor",
        "regedit.exe",
        "mmc.exe",
        "taskmgr.exe",
        "spotlight",
        "com.apple.spotlight",
        "raycast",
        "com.raycast.macos",
        "alfred",
    ]
}

/// Check if an app identifier or display name hits the immutable self-protection deny list.
pub fn is_builtin_deny_app(app_id: &str, display_name: &str) -> bool {
    let id_l = app_id.trim().to_ascii_lowercase();
    let name_l = display_name.trim().to_ascii_lowercase();
    builtin_deny_apps().iter().any(|blocked| {
        (!id_l.is_empty() && (id_l == *blocked || id_l.contains(blocked)))
            || (!name_l.is_empty() && (name_l == *blocked || name_l.contains(blocked)))
    })
}

/// Built-in immutable deny read paths relative to user home.
pub fn builtin_deny_read_home_rel() -> &'static [&'static str] {
    &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".azure",
        ".docker",
        ".netrc",
        ".git-credentials",
        "Library/Keychains",
    ]
}

/// Built-in immutable deny write paths (absolute or relative to home/root).
pub fn builtin_deny_write_home_rel() -> &'static [&'static str] {
    &["Library/LaunchAgents"]
}

pub fn builtin_deny_write_abs() -> &'static [&'static str] {
    &["/Library/LaunchAgents", "/Library/LaunchDaemons"]
}

pub fn builtin_deny_write_root_rel() -> &'static [&'static str] {
    &[".git/hooks", ".git/config"]
}
