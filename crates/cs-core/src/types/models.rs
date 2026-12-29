use crate::types::{AppAccessMode, AppSettings, PermissionMode, RiskLevel, ShellMode, ToolDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppCapabilities {
    pub can_observe: bool,
    pub can_input: bool,
    pub can_clipboard: bool,
    pub can_launch: bool,
}

impl AppCapabilities {
    pub fn all() -> Self {
        Self {
            can_observe: true,
            can_input: true,
            can_clipboard: true,
            can_launch: true,
        }
    }

    pub fn from_names(names: &[String]) -> Self {
        let mut caps = Self::default();
        for name in names {
            match name.trim().to_ascii_lowercase().as_str() {
                "observe" | "can_observe" | "ui_tree" | "screenshot" => caps.can_observe = true,
                "input" | "can_input" | "mouse" | "keyboard" => caps.can_input = true,
                "clipboard" | "can_clipboard" => caps.can_clipboard = true,
                "launch" | "can_launch" | "open" => caps.can_launch = true,
                "all" | "*" => return Self::all(),
                _ => {}
            }
        }
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantLifetime {
    Permanent,
    TemporaryTtl,
}

/// Target desktop application permission record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppPermissionRecord {
    pub app_id: String,
    pub display_name: String,
    #[serde(default)]
    pub team_or_signer: Option<String>,
    pub capabilities: AppCapabilities,
    pub lifetime: GrantLifetime,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Temporary in-memory directory root grant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempRootGrant {
    pub request_id: String,
    pub path: PathBuf,
    pub reason: String,
    pub caller_id: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// Registered external agent caller identity (never contains raw token in list responses).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallerRecord {
    pub caller_id: String,
    pub name: String,
    #[serde(default)]
    pub note: Option<String>,
    pub profile_id: String,
    pub token_sha256: String,
    #[serde(default)]
    pub has_recoverable_token: bool,
    pub allowed_domains: Vec<ToolDomain>,
    pub frozen: bool,
    pub revoked: bool,
    #[serde(default)]
    pub shell_mode: ShellMode,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
}

/// Scoped single-app session lease for GUI actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionLease {
    pub lease_id: String,
    pub caller_id: String,
    pub app_id: String,
    pub remaining_steps: u32,
    pub max_steps: u32,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    AllowLease,
    ApproveTtl,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKind {
    ShellExec,
    ShellAllowlist,
    FsEdit,
    FsWrite,
    FsDelete,
    WorkspaceAccess,
    AppAccess,
    GuiAction,
    Clipboard,
    WebFetch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalItem {
    pub approval_id: String,
    pub kind: ApprovalKind,
    pub risk: RiskLevel,
    pub caller_id: String,
    pub tool: String,
    pub summary: String,
    #[serde(default)]
    pub detail_lines: Vec<String>,
    #[serde(default)]
    pub diff_preview: Option<String>,
    #[serde(default)]
    pub target_app_id: Option<String>,
    #[serde(default)]
    pub target_app_name: Option<String>,
    #[serde(default)]
    pub target_path: Option<String>,
    #[serde(default)]
    pub window_title: Option<String>,
    pub args_sanitized: serde_json::Value,
    pub allow_lease: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovalHistoryItem {
    pub approval_id: String,
    pub kind: ApprovalKind,
    pub risk: RiskLevel,
    pub caller_id: String,
    pub tool: String,
    pub summary: String,
    pub decision: String,
    pub resolved_by: String,
    pub created_at: DateTime<Utc>,
    pub resolved_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HudState {
    pub active: bool,
    #[serde(default)]
    pub caller: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    pub step: u32,
    pub max_steps: u32,
    #[serde(default)]
    pub action_text: Option<String>,
    #[serde(default)]
    pub lease_id: Option<String>,
    #[serde(default)]
    pub emergency: bool,
}


/// IPC overview summary returned to UI / CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewState {
    pub version: String,
    pub bind_addr: String,
    pub port: u16,
    pub paused: bool,
    pub emergency_stopped: bool,
    pub permission_mode: PermissionMode,
    pub app_access_mode: AppAccessMode,
    pub locale: String,
    pub theme: String,
    pub sandbox_enabled: bool,
    pub pending_approvals: usize,
    pub active_leases: Vec<SessionLease>,
    pub static_roots_count: usize,
    pub authorized_apps_count: usize,
    pub callers_count: usize,
    #[serde(default)]
    pub trusted_host_callers: Vec<String>,
    pub hud: HudState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfCheckItem {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelfCheckReport {
    pub ok: bool,
    pub platform: String,
    pub arch: String,
    pub items: Vec<SelfCheckItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeReport {
    pub target_id: String,
    pub revoked_leases: usize,
    pub cancelled_tasks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmergencyStopReport {
    pub ts: DateTime<Utc>,
    pub source: String,
    pub revoked_leases: usize,
    pub cancelled_tasks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRootsState {
    pub static_roots: Vec<PathBuf>,
    pub temp_grants: Vec<TempRootGrant>,
    pub builtin_deny_read: Vec<String>,
    pub builtin_deny_write: Vec<String>,
    pub custom_deny_read: Vec<String>,
    pub custom_deny_write: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppInfo {
    pub app_id: String,
    pub display_name: String,
    pub path: String,
    pub denied_by_policy: bool,
}

/// Real-time events emitted from Core to UI (docs/04-mcp-and-ipc-spec.md).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "payload")]
pub enum CoreEvent {
    #[serde(rename = "approval:created")]
    ApprovalCreated(ApprovalItem),
    #[serde(rename = "approval:resolved")]
    ApprovalResolved {
        approval_id: String,
        decision: String,
        resolved_by: String,
    },
    #[serde(rename = "hud:state_changed")]
    HudStateChanged(HudState),
    #[serde(rename = "permission:revoked")]
    PermissionRevoked {
        kind: String,
        target_id: String,
        killed_tasks: usize,
    },
    #[serde(rename = "emergency:triggered")]
    EmergencyTriggered(EmergencyStopReport),
    #[serde(rename = "audit:appended")]
    AuditAppended(serde_json::Value),
    #[serde(rename = "plugin:status_changed")]
    PluginStatusChanged {
        plugin_id: String,
        health: serde_json::Value,
    },
    #[serde(rename = "settings:changed")]
    SettingsChanged(AppSettings),
}
