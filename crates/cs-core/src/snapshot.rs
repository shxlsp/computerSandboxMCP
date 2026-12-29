use crate::types::{
    builtin_deny_read_home_rel, builtin_deny_write_abs, builtin_deny_write_home_rel,
    builtin_deny_write_root_rel, is_builtin_deny_app, AppAccessMode, AppPermissionRecord,
    AppSettings, CallerRecord, CoreConfig, PermissionMode, ShellAllowlistRule, TempRootGrant,
};
use chrono::Utc;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Immutable, lock-free policy snapshot stored inside `ArcSwap<PolicySnapshot>`.
/// Any permission update or emergency revocation atomically replaces the entire snapshot
/// so enforcement sees the new state in 0ms without blocking in-flight reads.
#[derive(Debug, Clone)]
pub struct PolicySnapshot {
    pub version: u64,
    pub config: CoreConfig,
    pub settings: AppSettings,
    pub permission_mode: PermissionMode,
    pub app_access_mode: AppAccessMode,
    pub paused: bool,
    pub static_roots: Vec<PathBuf>,
    pub temp_roots: Vec<TempRootGrant>,
    pub custom_deny_read: Vec<PathBuf>,
    pub custom_deny_write: Vec<PathBuf>,
    pub custom_deny_apps: Vec<String>,
    pub authorized_apps: HashMap<String, AppPermissionRecord>,
    pub callers: HashMap<String, CallerRecord>,
    pub shell_allowlist_rules: Vec<ShellAllowlistRule>,
}

impl PolicySnapshot {
    pub fn empty(config: CoreConfig) -> Self {
        let settings = AppSettings::from_config(&config);
        Self {
            version: 0,
            config,
            settings,
            permission_mode: PermissionMode::Standard,
            app_access_mode: AppAccessMode::Allowlist,
            paused: false,
            static_roots: Vec::new(),
            temp_roots: Vec::new(),
            custom_deny_read: Vec::new(),
            custom_deny_write: Vec::new(),
            custom_deny_apps: Vec::new(),
            authorized_apps: HashMap::new(),
            callers: HashMap::new(),
            shell_allowlist_rules: Vec::new(),
        }
    }

    /// Returns static roots + currently unexpired temporary root grants.
    pub fn effective_roots(&self) -> Vec<PathBuf> {
        let now = Utc::now();
        let mut out = self.static_roots.clone();
        for g in &self.temp_roots {
            if g.expires_at > now && !out.contains(&g.path) {
                out.push(g.path.clone());
            }
        }
        out
    }

    /// Checks whether a canonicalized path lies inside any effective root.
    pub fn is_inside_roots(&self, candidate: &Path) -> bool {
        let roots = self.effective_roots();
        roots.iter().any(|r| candidate == r || candidate.starts_with(r))
    }

    /// Returns all absolute deny-read paths (built-in + data_dir + custom).
    pub fn all_deny_read_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for rel in builtin_deny_read_home_rel() {
                out.push(home.join(rel));
            }
        }
        // Protect our own database, audit logs, artifacts, and secrets.
        out.push(self.config.data_dir.clone());
        out.extend(self.custom_deny_read.clone());
        out
    }

    /// Returns all absolute deny-write paths (built-in + data_dir + custom).
    pub fn all_deny_write_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for rel in builtin_deny_write_home_rel() {
                out.push(home.join(rel));
            }
        }
        for abs in builtin_deny_write_abs() {
            out.push(PathBuf::from(abs));
        }
        out.push(self.config.data_dir.clone());
        for root in self.effective_roots() {
            for rel in builtin_deny_write_root_rel() {
                out.push(root.join(rel));
            }
        }
        out.extend(self.custom_deny_write.clone());
        out
    }

    pub fn is_denied_read(&self, candidate: &Path) -> bool {
        self.all_deny_read_paths()
            .iter()
            .any(|d| candidate == d || candidate.starts_with(d))
    }

    pub fn is_denied_write(&self, candidate: &Path) -> bool {
        // Also deny any nested `.git/hooks` or `.git/config` at arbitrary depth.
        let parts: Vec<&str> = candidate
            .components()
            .filter_map(|c| c.as_os_str().to_str())
            .collect();
        for w in parts.windows(2) {
            if w[0] == ".git" && (w[1] == "hooks" || w[1] == "config") {
                return true;
            }
        }
        self.all_deny_write_paths()
            .iter()
            .any(|d| candidate == d || candidate.starts_with(d))
    }

    /// Looks up an active, unexpired app permission record (case-insensitive id).
    pub fn find_app_permission(&self, app_id: &str) -> Option<&AppPermissionRecord> {
        let key = app_id.trim().to_ascii_lowercase();
        let rec = self.authorized_apps.get(&key)?;
        if let Some(exp) = rec.expires_at {
            if exp <= Utc::now() {
                return None;
            }
        }
        Some(rec)
    }

    /// Check whether an app matches the user's custom blacklist.
    pub fn is_custom_denied_app(&self, app_id: &str, display_name: &str) -> bool {
        let id_l = app_id.trim().to_ascii_lowercase();
        let name_l = display_name.trim().to_ascii_lowercase();
        self.custom_deny_apps.iter().any(|entry| {
            let b = entry.trim().to_ascii_lowercase();
            !b.is_empty()
                && ((!id_l.is_empty() && (id_l == b || id_l.contains(&b)))
                    || (!name_l.is_empty() && (name_l == b || name_l.contains(&b))))
        })
    }

    /// Evaluate target app access across all 3 modes (Allowlist / Denylist / AllowAll).
    /// Built-in self-protection deny list ALWAYS wins regardless of mode.
    pub fn check_app_capability(
        &self,
        app_id: &str,
        display_name: &str,
        capability: &str,
    ) -> Result<(), crate::error::CsError> {
        if is_builtin_deny_app(app_id, display_name) {
            return Err(crate::error::CsError::hard_deny(format!(
                "app '{}' ({app_id}) is in immutable self-protection deny list",
                display_name
            )));
        }
        match self.app_access_mode {
            AppAccessMode::AllowAll => Ok(()),
            AppAccessMode::Denylist => {
                if self.is_custom_denied_app(app_id, display_name) {
                    return Err(crate::error::CsError::hard_deny(format!(
                        "app '{}' ({app_id}) is blocked by user blacklist",
                        display_name
                    )));
                }
                Ok(())
            }
            AppAccessMode::Allowlist => {
                let perm = self.find_app_permission(app_id).ok_or_else(|| {
                    crate::error::CsError::app_unauthorized(format!(
                        "app '{}' ({app_id}) is not in authorized whitelist",
                        display_name
                    ))
                })?;
                let ok = match capability {
                    "observe" => perm.capabilities.can_observe,
                    "input" => perm.capabilities.can_input,
                    "clipboard" => perm.capabilities.can_clipboard,
                    "launch" => perm.capabilities.can_launch,
                    _ => false,
                };
                if !ok {
                    return Err(crate::error::CsError::app_unauthorized(format!(
                        "app '{}' ({app_id}) lacks capability '{capability}'",
                        display_name
                    )));
                }
                Ok(())
            }
        }
    }

    /// Returns enabled, unexpired shell allowlist rules applicable to `caller_id`.
    pub fn active_shell_rules_for_caller(&self, caller_id: &str) -> Vec<&ShellAllowlistRule> {
        let now = Utc::now();
        self.shell_allowlist_rules
            .iter()
            .filter(|r| r.is_active_for(caller_id, now))
            .collect()
    }

    /// Authenticate a raw Bearer token in constant time against all non-revoked, non-frozen callers.
    pub fn authenticate_caller(&self, raw_token: &str) -> Option<&CallerRecord> {
        for caller in self.callers.values() {
            if caller.revoked || caller.frozen {
                continue;
            }
            if crate::crypto::verify_token_hash(raw_token, &caller.token_sha256) {
                return Some(caller);
            }
        }
        None
    }
}
