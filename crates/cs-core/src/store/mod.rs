mod access;
mod callers;
mod schema;
mod settings;
mod shell_rules;
#[cfg(test)]
mod tests;

use crate::crypto::load_or_create_master_key;
use crate::error::CsResult;
use crate::snapshot::PolicySnapshot;
use crate::types::{AppPermissionRecord, CoreConfig};
use arc_swap::ArcSwap;
use chrono::Utc;
use rusqlite::Connection;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Durable SQLite state store paired with an atomic `ArcSwap<PolicySnapshot>`.
pub struct StateStore {
    pub(super) conn: Mutex<Connection>,
    pub snapshot: ArcSwap<PolicySnapshot>,
    config: CoreConfig,
    pub(super) master_key: [u8; 32],
}

impl StateStore {
    pub fn open(config: CoreConfig) -> CsResult<Arc<Self>> {
        std::fs::create_dir_all(&config.data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&config.data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let master_key = load_or_create_master_key(&config.data_dir)?;
        let db_path = config.data_dir.join("state.db");
        let conn = Connection::open(&db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        schema::init_schema(&conn)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
        }

        let initial_snap = schema::load_snapshot_from_conn(&conn, &config, 1)?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            snapshot: ArcSwap::from_pointee(initial_snap),
            config,
            master_key,
        }))
    }

    pub fn config(&self) -> &CoreConfig {
        &self.config
    }

}

impl StateStore {
    pub(super) fn reload_preserving_temp(&self, conn: &Connection) -> CsResult<Arc<PolicySnapshot>> {
        let prev = self.snapshot.load_full();
        let mut next = schema::load_snapshot_from_conn(conn, &self.config, prev.version + 1)?;
        let now = Utc::now();
        next.temp_roots = prev
            .temp_roots
            .iter()
            .filter(|g| g.expires_at > now)
            .cloned()
            .collect();
        let arc = Arc::new(next);
        self.snapshot.store(arc.clone());
        Ok(arc)
    }


    pub fn list_app_permissions(&self) -> Vec<AppPermissionRecord> {
        let snap = self.snapshot.load();
        let now = Utc::now();
        let mut list: Vec<AppPermissionRecord> = snap
            .authorized_apps
            .values()
            .filter(|a| a.expires_at.map(|e| e > now).unwrap_or(true))
            .cloned()
            .collect();
        list.sort_by(|a, b| a.display_name.cmp(&b.display_name));
        list
    }

    pub fn authorized_apps_map(&self) -> HashMap<String, AppPermissionRecord> {
        self.snapshot.load().authorized_apps.clone()
    }
}
