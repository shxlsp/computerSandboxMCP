use crate::error::CsResult;
use crate::snapshot::PolicySnapshot;
use crate::types::{
    AppAccessMode, AppCapabilities, AppPermissionRecord, AppSettings, CallerRecord,
    CoreConfig, GrantLifetime, PermissionMode, ShellMode, ToolDomain,
};
use chrono::{DateTime, Utc};
use rusqlite::Connection;
use std::collections::HashMap;
use std::path::PathBuf;

pub(super) fn init_schema(conn: &Connection) -> CsResult<()> {
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS static_roots (
                path TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS custom_deny_rules (
                kind TEXT NOT NULL CHECK(kind IN ('read', 'write')),
                path TEXT NOT NULL,
                PRIMARY KEY (kind, path)
            );

            CREATE TABLE IF NOT EXISTS custom_deny_apps (
                app_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS app_permissions (
                app_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                team_or_signer TEXT,
                can_observe INTEGER NOT NULL,
                can_input INTEGER NOT NULL,
                can_clipboard INTEGER NOT NULL,
                can_launch INTEGER NOT NULL,
                lifetime TEXT NOT NULL,
                expires_at TEXT,
                created_at TEXT NOT NULL,
                reason TEXT
            );

            CREATE TABLE IF NOT EXISTS callers (
                caller_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                note TEXT,
                profile_id TEXT NOT NULL,
                token_sha256 TEXT NOT NULL,
                token_ciphertext TEXT,
                allowed_domains_json TEXT NOT NULL,
                frozen INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                shell_mode TEXT NOT NULL DEFAULT 'sandboxed',
                created_at TEXT NOT NULL,
                last_seen_at TEXT
            );

            CREATE TABLE IF NOT EXISTS shell_allowlist_rules (
                rule_id TEXT PRIMARY KEY,
                description TEXT NOT NULL,
                caller_ids_json TEXT NOT NULL,
                cwd TEXT NOT NULL,
                program TEXT NOT NULL,
                argv_prefix_json TEXT NOT NULL,
                argv_next_enum_json TEXT NOT NULL,
                allow_extra_args INTEGER NOT NULL DEFAULT 0,
                extra_read_paths_json TEXT NOT NULL,
                allow_keychain_read INTEGER NOT NULL DEFAULT 0,
                network_mode TEXT NOT NULL DEFAULT 'none',
                allowed_domains_json TEXT NOT NULL,
                allow_rfc1918 INTEGER NOT NULL DEFAULT 0,
                approval_mode TEXT NOT NULL DEFAULT 'auto',
                require_clean_git_files_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                lifetime TEXT NOT NULL DEFAULT 'permanent',
                expires_at TEXT,
                reason TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS approval_history (
                approval_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                risk TEXT NOT NULL,
                caller_id TEXT NOT NULL,
                tool TEXT NOT NULL,
                summary TEXT NOT NULL,
                decision TEXT NOT NULL,
                resolved_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                resolved_at TEXT NOT NULL
            );
            "#,
        )?;
        // Idempotent column migrations for existing state.db files.
        let _ = conn.execute("ALTER TABLE callers ADD COLUMN note TEXT", []);
        let _ = conn.execute("ALTER TABLE callers ADD COLUMN token_ciphertext TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE callers ADD COLUMN shell_mode TEXT NOT NULL DEFAULT 'sandboxed'",
            [],
        );
        Ok(())
    }


pub(super) fn load_snapshot_from_conn(
        conn: &Connection,
        config: &CoreConfig,
        version: u64,
    ) -> CsResult<PolicySnapshot> {
        let mut snap = PolicySnapshot::empty(config.clone());
        snap.version = version;

        let mut settings_map: HashMap<String, String> = HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT key, value FROM settings") {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                for row in rows.flatten() {
                    settings_map.insert(row.0, row.1);
                }
            }
        }

        if let Some(m) = settings_map.get("permission_mode") {
            snap.permission_mode = match m.as_str() {
                "strict" => PermissionMode::Strict,
                "relaxed" => PermissionMode::Relaxed,
                _ => PermissionMode::Standard,
            };
        }
        if let Some(p) = settings_map.get("paused") {
            snap.paused = p == "true";
        }
        if let Some(json_s) = settings_map.get("app_settings") {
            if let Ok(parsed) = serde_json::from_str::<AppSettings>(json_s) {
                snap.app_access_mode = parsed.app_access_mode;
                snap.settings = parsed;
            }
        }
        if let Some(am) = settings_map.get("app_access_mode") {
            let mode = match am.as_str() {
                "denylist" => AppAccessMode::Denylist,
                "allow_all" => AppAccessMode::AllowAll,
                _ => AppAccessMode::Allowlist,
            };
            snap.app_access_mode = mode;
            snap.settings.app_access_mode = mode;
        }
        // Apply live timeout/delay/lease/deletion/sandbox overrides to config snapshot.
        snap.config.approval_timeout_secs = snap.settings.approval_timeout_secs.max(5);
        snap.config.approval_timeout_auto_approve = snap.settings.approval_timeout_auto_approve;
        snap.config.deletion_confirm_timeout_secs = snap.settings.deletion_confirm_timeout_secs.max(5);
        snap.config.deletion_mode = snap.settings.deletion_mode;
        snap.config.deletion_timeout_auto_approve = snap.settings.deletion_timeout_auto_approve;
        snap.config.default_delay_secs = snap.settings.default_delay_secs.min(60);
        snap.config.default_lease_minutes = snap.settings.default_lease_minutes.max(1);
        snap.config.default_lease_max_steps = snap.settings.default_lease_max_steps.max(1);
        snap.config.audit_max_file_bytes = snap.settings.audit_max_file_mb.max(1) * 1024 * 1024;
        snap.config.audit_max_files = snap.settings.audit_max_files.max(2);
        snap.config.artifact_max_days = snap.settings.artifact_max_days.max(1);
        snap.config.sandbox_enabled = snap.settings.sandbox_enabled;

        // Static roots
        let mut stmt = conn.prepare("SELECT path FROM static_roots ORDER BY path")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            snap.static_roots.push(PathBuf::from(row?));
        }

        // Custom deny rules
        let mut stmt = conn.prepare("SELECT kind, path FROM custom_deny_rules ORDER BY path")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (kind, path) = row?;
            if kind == "read" {
                snap.custom_deny_read.push(PathBuf::from(path));
            } else {
                snap.custom_deny_write.push(PathBuf::from(path));
            }
        }

        // Custom deny apps
        let mut stmt = conn.prepare("SELECT app_id FROM custom_deny_apps ORDER BY app_id")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for row in rows {
            snap.custom_deny_apps.push(row?);
        }

        // App permissions
        let mut stmt = conn.prepare(
            "SELECT app_id, display_name, team_or_signer, can_observe, can_input, can_clipboard, can_launch, lifetime, expires_at, created_at, reason FROM app_permissions",
        )?;
        let rows = stmt.query_map([], |r| {
            let lifetime_s: String = r.get(7)?;
            let expires_s: Option<String> = r.get(8)?;
            let created_s: String = r.get(9)?;
            Ok(AppPermissionRecord {
                app_id: r.get(0)?,
                display_name: r.get(1)?,
                team_or_signer: r.get(2)?,
                capabilities: AppCapabilities {
                    can_observe: r.get::<_, i64>(3)? != 0,
                    can_input: r.get::<_, i64>(4)? != 0,
                    can_clipboard: r.get::<_, i64>(5)? != 0,
                    can_launch: r.get::<_, i64>(6)? != 0,
                },
                lifetime: if lifetime_s == "temporary_ttl" {
                    GrantLifetime::TemporaryTtl
                } else {
                    GrantLifetime::Permanent
                },
                expires_at: expires_s
                    .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                    .map(|d| d.with_timezone(&Utc)),
                created_at: DateTime::parse_from_rfc3339(&created_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                reason: r.get(10)?,
            })
        })?;
        for row in rows {
            let rec = row?;
            snap.authorized_apps
                .insert(rec.app_id.trim().to_ascii_lowercase(), rec);
        }

        // Callers
        let mut stmt = conn.prepare(
            "SELECT caller_id, name, note, profile_id, token_sha256, token_ciphertext, allowed_domains_json, frozen, revoked, shell_mode, created_at, last_seen_at FROM callers",
        )?;
        let rows = stmt.query_map([], |r| {
            let domains_json: String = r.get(6)?;
            let ct: Option<String> = r.get(5)?;
            let shell_mode_s: String = r.get(9)?;
            let created_s: String = r.get(10)?;
            let seen_s: Option<String> = r.get(11)?;
            let allowed_domains: Vec<ToolDomain> =
                serde_json::from_str(&domains_json).unwrap_or_else(|_| {
                    vec![
                        ToolDomain::Fs,
                        ToolDomain::Cli,
                        ToolDomain::Gui,
                        ToolDomain::Web,
                    ]
                });
            Ok(CallerRecord {
                caller_id: r.get(0)?,
                name: r.get(1)?,
                note: r.get(2)?,
                profile_id: r.get(3)?,
                token_sha256: r.get(4)?,
                has_recoverable_token: ct.as_deref().is_some_and(|s| !s.is_empty()),
                allowed_domains,
                frozen: r.get::<_, i64>(7)? != 0,
                revoked: r.get::<_, i64>(8)? != 0,
                shell_mode: ShellMode::from_db(&shell_mode_s),
                created_at: DateTime::parse_from_rfc3339(&created_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                last_seen_at: seen_s
                    .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                    .map(|d| d.with_timezone(&Utc)),
            })
        })?;
        for row in rows {
            let rec = row?;
            snap.callers.insert(rec.caller_id.clone(), rec);
        }

        // Shell allowlist rules
        snap.shell_allowlist_rules = super::shell_rules::load_shell_rules(conn)?;

        Ok(snap)
    }

