use super::StateStore;
use crate::error::{CsError, CsResult};
use crate::types::{AppAccessMode, AppSettings, PermissionMode};
use chrono::Utc;
use rusqlite::params;

impl StateStore {
    pub fn set_permission_mode(&self, mode: PermissionMode) -> CsResult<()> {
        let mode_str = match mode {
            PermissionMode::Strict => "strict",
            PermissionMode::Standard => "standard",
            PermissionMode::Relaxed => "relaxed",
        };
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('permission_mode', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![mode_str],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn set_app_access_mode(&self, mode: AppAccessMode) -> CsResult<()> {
        let mode_str = match mode {
            AppAccessMode::Allowlist => "allowlist",
            AppAccessMode::Denylist => "denylist",
            AppAccessMode::AllowAll => "allow_all",
        };
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('app_access_mode', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![mode_str],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn get_app_settings(&self) -> AppSettings {
        self.snapshot.load().settings.clone()
    }

    pub fn update_app_settings(&self, mut next_settings: AppSettings) -> CsResult<AppSettings> {
        if next_settings.locale != "en-US" {
            next_settings.locale = "zh-CN".to_string();
        }
        if !matches!(next_settings.theme.as_str(), "system" | "dark" | "light") {
            next_settings.theme = "system".to_string();
        }
        next_settings.approval_timeout_secs = next_settings.approval_timeout_secs.clamp(10, 600);
        next_settings.deletion_confirm_timeout_secs =
            next_settings.deletion_confirm_timeout_secs.clamp(15, 900);
        next_settings.default_delay_secs = next_settings.default_delay_secs.min(60);
        next_settings.default_lease_minutes = next_settings.default_lease_minutes.clamp(1, 120);
        next_settings.default_lease_max_steps = next_settings.default_lease_max_steps.clamp(1, 200);
        next_settings.audit_max_file_mb = next_settings.audit_max_file_mb.clamp(1, 100);
        next_settings.audit_max_files = next_settings.audit_max_files.clamp(2, 50);
        next_settings.artifact_max_days = next_settings.artifact_max_days.clamp(1, 90);

        let json_val = serde_json::to_string(&next_settings)?;
        let am_str = match next_settings.app_access_mode {
            AppAccessMode::Allowlist => "allowlist",
            AppAccessMode::Denylist => "denylist",
            AppAccessMode::AllowAll => "allow_all",
        };
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('app_settings', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![json_val],
        )?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('app_access_mode', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![am_str],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(next_settings)
    }

    pub fn set_paused(&self, paused: bool) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT INTO settings (key, value) VALUES ('paused', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![if paused { "true" } else { "false" }],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn list_custom_deny_apps(&self) -> Vec<String> {
        self.snapshot.load().custom_deny_apps.clone()
    }

    pub fn update_custom_deny_apps(&self, app_ids: Vec<String>) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute("DELETE FROM custom_deny_apps", [])?;
        let now = Utc::now().to_rfc3339();
        for id in app_ids {
            let clean = id.trim();
            if !clean.is_empty() {
                conn.execute(
                    "INSERT OR IGNORE INTO custom_deny_apps (app_id, created_at) VALUES (?1, ?2)",
                    params![clean, now],
                )?;
            }
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

}
