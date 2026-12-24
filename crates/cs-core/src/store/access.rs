use super::StateStore;
use crate::error::{CsError, CsResult};
use crate::types::{AppPermissionRecord, GrantLifetime, TempRootGrant};
use chrono::Utc;
use rusqlite::params;
use std::path::{Path, PathBuf};
use std::sync::Arc;

impl StateStore {
    pub fn add_static_root(&self, raw_path: &Path) -> CsResult<PathBuf> {
        let canonical = raw_path
            .canonicalize()
            .map_err(|e| CsError::invalid_args(format!("invalid root path {}: {e}", raw_path.display())))?;
        if !canonical.is_dir() {
            return Err(CsError::invalid_args("root path must be an existing directory"));
        }
        if let Some(home) = dirs::home_dir() {
            if canonical == home.canonicalize().unwrap_or(home) {
                return Err(CsError::hard_deny(
                    "home directory itself cannot be added as a standing root",
                ));
            }
        }
        if canonical == Path::new("/") {
            return Err(CsError::hard_deny("filesystem root cannot be added"));
        }
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT OR IGNORE INTO static_roots (path, created_at) VALUES (?1, ?2)",
            params![canonical.to_string_lossy().to_string(), Utc::now().to_rfc3339()],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(canonical)
    }

    pub fn remove_static_root(&self, raw_path: &Path) -> CsResult<()> {
        let canonical = raw_path.canonicalize().unwrap_or_else(|_| raw_path.to_path_buf());
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "DELETE FROM static_roots WHERE path = ?1 OR path = ?2",
            params![
                raw_path.to_string_lossy().to_string(),
                canonical.to_string_lossy().to_string()
            ],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn add_temp_root(&self, grant: TempRootGrant) {
        let prev = self.snapshot.load_full();
        let mut next = (*prev).clone();
        next.version += 1;
        let now = Utc::now();
        next.temp_roots.retain(|g| g.expires_at > now && g.path != grant.path);
        next.temp_roots.push(grant);
        self.snapshot.store(Arc::new(next));
    }

    pub fn revoke_temp_root(&self, request_id: &str) -> bool {
        let prev = self.snapshot.load_full();
        let mut next = (*prev).clone();
        let before = next.temp_roots.len();
        next.temp_roots.retain(|g| g.request_id != request_id);
        let removed = next.temp_roots.len() != before;
        if removed {
            next.version += 1;
            self.snapshot.store(Arc::new(next));
        }
        removed
    }

    pub fn update_custom_deny_rules(&self, read: Vec<String>, write: Vec<String>) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute("DELETE FROM custom_deny_rules", [])?;
        for p in read {
            let clean = p.trim();
            if !clean.is_empty() {
                conn.execute(
                    "INSERT OR IGNORE INTO custom_deny_rules (kind, path) VALUES ('read', ?1)",
                    params![clean],
                )?;
            }
        }
        for p in write {
            let clean = p.trim();
            if !clean.is_empty() {
                conn.execute(
                    "INSERT OR IGNORE INTO custom_deny_rules (kind, path) VALUES ('write', ?1)",
                    params![clean],
                )?;
            }
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn upsert_app_permission(&self, rec: AppPermissionRecord) -> CsResult<AppPermissionRecord> {
        if crate::types::is_builtin_deny_app(&rec.app_id, &rec.display_name) {
            return Err(CsError::hard_deny(format!(
                "app '{}' is in the immutable self-protection deny list",
                rec.app_id
            )));
        }
        let lifetime = match rec.lifetime {
            GrantLifetime::Permanent => "permanent",
            GrantLifetime::TemporaryTtl => "temporary_ttl",
        };
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO app_permissions (
                app_id, display_name, team_or_signer, can_observe, can_input, can_clipboard, can_launch,
                lifetime, expires_at, created_at, reason
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(app_id) DO UPDATE SET
                display_name = excluded.display_name,
                team_or_signer = excluded.team_or_signer,
                can_observe = excluded.can_observe,
                can_input = excluded.can_input,
                can_clipboard = excluded.can_clipboard,
                can_launch = excluded.can_launch,
                lifetime = excluded.lifetime,
                expires_at = excluded.expires_at,
                reason = excluded.reason
            "#,
            params![
                rec.app_id,
                rec.display_name,
                rec.team_or_signer,
                i64::from(rec.capabilities.can_observe),
                i64::from(rec.capabilities.can_input),
                i64::from(rec.capabilities.can_clipboard),
                i64::from(rec.capabilities.can_launch),
                lifetime,
                rec.expires_at.map(|d| d.to_rfc3339()),
                rec.created_at.to_rfc3339(),
                rec.reason,
            ],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(rec)
    }

    pub fn remove_app_permission(&self, app_id: &str) -> CsResult<bool> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "DELETE FROM app_permissions WHERE lower(app_id) = lower(?1)",
            params![app_id.trim()],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(changed > 0)
    }

}
