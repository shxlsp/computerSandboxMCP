use crate::types::GrantLifetime;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Per-caller shell execution mode bound to each Agent Key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellMode {
    #[default]
    Sandboxed,
    TrustedHost,
}

impl ShellMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sandboxed => "sandboxed",
            Self::TrustedHost => "trusted_host",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "trusted_host" => Self::TrustedHost,
            _ => Self::Sandboxed,
        }
    }
}

/// Network isolation strategy for a matched shell allowlist rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellNetworkMode {
    #[default]
    None,
    Proxy,
    Direct,
}

impl ShellNetworkMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Proxy => "proxy",
            Self::Direct => "direct",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "proxy" => Self::Proxy,
            "direct" => Self::Direct,
            _ => Self::None,
        }
    }
}

/// Approval policy when a command matches a shell allowlist rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ShellApprovalMode {
    L3EachTime,
    L3WithLease,
    #[default]
    Auto,
}

impl ShellApprovalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::L3EachTime => "l3_each_time",
            Self::L3WithLease => "l3_with_lease",
            Self::Auto => "auto",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "l3_each_time" => Self::L3EachTime,
            "l3_with_lease" => Self::L3WithLease,
            _ => Self::Auto,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_permanent() -> GrantLifetime {
    GrantLifetime::Permanent
}

fn default_now() -> DateTime<Utc> {
    Utc::now()
}

/// Persistent SQLite allowlist rule for sandboxed shell execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellAllowlistRule {
    pub rule_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub caller_ids: Vec<String>,
    pub cwd: String,
    pub program: String,
    #[serde(default)]
    pub argv_prefix: Vec<String>,
    #[serde(default)]
    pub argv_next_enum: Vec<String>,
    #[serde(default)]
    pub allow_extra_args: bool,
    #[serde(default)]
    pub extra_read_paths: Vec<String>,
    #[serde(default)]
    pub allow_keychain_read: bool,
    #[serde(default)]
    pub network_mode: ShellNetworkMode,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allow_rfc1918: bool,
    #[serde(default)]
    pub approval_mode: ShellApprovalMode,
    #[serde(default)]
    pub require_clean_git_files: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_permanent")]
    pub lifetime: GrantLifetime,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default = "default_now")]
    pub created_at: DateTime<Utc>,
}

impl ShellAllowlistRule {
    pub fn is_active_for(&self, caller_id: &str, now: DateTime<Utc>) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(exp) = self.expires_at {
            if exp <= now {
                return false;
            }
        }
        self.caller_ids.is_empty() || self.caller_ids.iter().any(|c| c == caller_id)
    }
}

/// Standard JSON envelope for exporting and importing shell allowlist rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShellAllowlistExport {
    #[serde(default = "default_export_version")]
    pub version: u32,
    pub rules: Vec<ShellAllowlistRule>,
}

fn default_export_version() -> u32 {
    1
}

/// Expand leading `~` or `~/` using the current user's home directory.
pub fn expand_tilde(raw: &str) -> PathBuf {
    let s = raw.trim();
    if s == "~" {
        return dirs::home_dir().unwrap_or_else(|| PathBuf::from(s));
    }
    if let Some(rest) = s.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest);
        }
    }
    PathBuf::from(s)
}

/// Dangerous privilege-escalation or destructive system binaries blocked in allowlist requests.
pub fn is_dangerous_shell_program(program: &str) -> bool {
    let base = Path::new(program.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(program.trim())
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "sudo"
            | "su"
            | "doas"
            | "mkfs"
            | "fdisk"
            | "dd"
            | "shutdown"
            | "reboot"
            | "halt"
            | "launchctl"
            | "crontab"
            | "reg"
            | "schtasks"
            | "diskutil"
    )
}

/// Protected directories/files that must never be exposed via `extra_read_paths`.
pub fn is_protected_extra_read_path(raw: &str, data_dir: &Path) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let expanded = expand_tilde(trimmed);
    let candidate = expanded.canonicalize().unwrap_or_else(|_| expanded.clone());
    let data_canon = data_dir.canonicalize().unwrap_or_else(|_| data_dir.to_path_buf());
    if candidate == data_canon || candidate.starts_with(&data_canon) || expanded.starts_with(data_dir) {
        return true;
    }
    let lower = candidate.to_string_lossy().to_ascii_lowercase();
    if lower.contains("computersandboxmcp") {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".azure",
            ".docker",
            ".netrc",
            ".git-credentials",
        ] {
            let p = home.join(rel);
            let p_canon = p.canonicalize().unwrap_or_else(|_| p.clone());
            if candidate == p || candidate.starts_with(&p) || candidate == p_canon || candidate.starts_with(&p_canon) {
                return true;
            }
        }
    }
    for comp in expanded.components() {
        if let Some(s) = comp.as_os_str().to_str() {
            let l = s.to_ascii_lowercase();
            if matches!(
                l.as_str(),
                ".ssh" | ".aws" | ".gnupg" | ".kube" | ".azure" | ".docker" | ".netrc" | ".git-credentials"
            ) {
                return true;
            }
        }
    }
    false
}
