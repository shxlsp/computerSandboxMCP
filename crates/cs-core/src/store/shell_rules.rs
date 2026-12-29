use super::StateStore;
use crate::error::{CsError, CsResult};
use crate::types::{
    GrantLifetime, ShellAllowlistExport, ShellAllowlistRule, ShellApprovalMode, ShellMode,
    ShellNetworkMode,
};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use uuid::Uuid;

impl StateStore {
    pub fn set_caller_shell_mode(&self, caller_id: &str, mode: ShellMode) -> CsResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE callers SET shell_mode = ?1 WHERE caller_id = ?2",
            params![mode.as_str(), caller_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn list_shell_rules(&self) -> Vec<ShellAllowlistRule> {
        let mut list = self.snapshot.load().shell_allowlist_rules.clone();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.rule_id.cmp(&b.rule_id)));
        list
    }

    pub fn upsert_shell_rule(&self, mut rule: ShellAllowlistRule) -> CsResult<ShellAllowlistRule> {
        if rule.rule_id.trim().is_empty() {
            rule.rule_id = format!("sr_{}", &Uuid::new_v4().simple().to_string()[..10]);
        }
        if rule.program.trim().is_empty() {
            return Err(CsError::invalid_args("rule program cannot be empty"));
        }
        if rule.cwd.trim().is_empty() {
            return Err(CsError::invalid_args("rule cwd cannot be empty"));
        }
        let conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        write_rule_row(&conn, &rule)?;
        self.reload_preserving_temp(&conn)?;
        Ok(rule)
    }

    pub fn set_shell_rule_enabled(&self, rule_id: &str, enabled: bool) -> CsResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE shell_allowlist_rules SET enabled = ?1 WHERE rule_id = ?2",
            params![i64::from(enabled), rule_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("shell rule not found: {rule_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn set_all_shell_rules_approval_mode(&self, mode: ShellApprovalMode) -> CsResult<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE shell_allowlist_rules SET approval_mode = ?1",
            params![mode.as_str()],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(changed)
    }

    pub fn delete_shell_rule(&self, rule_id: &str) -> CsResult<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "DELETE FROM shell_allowlist_rules WHERE rule_id = ?1",
            params![rule_id],
        )?;
        self.reload_preserving_temp(&conn)?;
        Ok(changed > 0)
    }

    pub fn export_shell_rules(&self, caller_filter: Option<&str>) -> ShellAllowlistExport {
        let rules = self
            .list_shell_rules()
            .into_iter()
            .filter(|r| match caller_filter {
                None | Some("") | Some("all") => true,
                Some("global") => r.caller_ids.is_empty(),
                Some(cid) => r.caller_ids.is_empty() || r.caller_ids.iter().any(|c| c == cid),
            })
            .collect();
        ShellAllowlistExport { version: 1, rules }
    }

    pub fn import_shell_rules(&self, rules: Vec<ShellAllowlistRule>) -> CsResult<usize> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| CsError::internal("db lock poisoned"))?;
        let tx = conn.transaction()?;
        let mut count = 0usize;
        for mut rule in rules {
            if rule.rule_id.trim().is_empty() {
                rule.rule_id = format!("sr_{}", &Uuid::new_v4().simple().to_string()[..10]);
            }
            if rule.program.trim().is_empty() || rule.cwd.trim().is_empty() {
                return Err(CsError::invalid_args(format!(
                    "rule '{}' must have non-empty program and cwd",
                    rule.rule_id
                )));
            }
            write_rule_row(&tx, &rule)?;
            count += 1;
        }
        tx.commit()?;
        self.reload_preserving_temp(&conn)?;
        Ok(count)
    }
}

fn write_rule_row(conn: &Connection, rule: &ShellAllowlistRule) -> CsResult<()> {
    let lifetime_s = match rule.lifetime {
        GrantLifetime::TemporaryTtl => "temporary_ttl",
        GrantLifetime::Permanent => "permanent",
    };
    conn.execute(
        r#"
        INSERT OR REPLACE INTO shell_allowlist_rules (
            rule_id, description, caller_ids_json, cwd, program,
            argv_prefix_json, argv_next_enum_json, allow_extra_args,
            extra_read_paths_json, allow_keychain_read, network_mode,
            allowed_domains_json, allow_rfc1918, approval_mode,
            require_clean_git_files_json, enabled, lifetime,
            expires_at, reason, created_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5,
            ?6, ?7, ?8,
            ?9, ?10, ?11,
            ?12, ?13, ?14,
            ?15, ?16, ?17,
            ?18, ?19, ?20
        )
        "#,
        params![
            rule.rule_id.trim(),
            rule.description,
            serde_json::to_string(&rule.caller_ids)?,
            rule.cwd.trim(),
            rule.program.trim(),
            serde_json::to_string(&rule.argv_prefix)?,
            serde_json::to_string(&rule.argv_next_enum)?,
            i64::from(rule.allow_extra_args),
            serde_json::to_string(&rule.extra_read_paths)?,
            i64::from(rule.allow_keychain_read),
            rule.network_mode.as_str(),
            serde_json::to_string(&rule.allowed_domains)?,
            i64::from(rule.allow_rfc1918),
            rule.approval_mode.as_str(),
            serde_json::to_string(&rule.require_clean_git_files)?,
            i64::from(rule.enabled),
            lifetime_s,
            rule.expires_at.map(|d| d.to_rfc3339()),
            rule.reason,
            rule.created_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub(super) fn load_shell_rules(conn: &Connection) -> CsResult<Vec<ShellAllowlistRule>> {
    let mut stmt = conn.prepare(
        r#"
        SELECT rule_id, description, caller_ids_json, cwd, program,
               argv_prefix_json, argv_next_enum_json, allow_extra_args,
               extra_read_paths_json, allow_keychain_read, network_mode,
               allowed_domains_json, allow_rfc1918, approval_mode,
               require_clean_git_files_json, enabled, lifetime,
               expires_at, reason, created_at
        FROM shell_allowlist_rules
        ORDER BY created_at, rule_id
        "#,
    )?;
    let rows = stmt.query_map([], |r| {
        let caller_ids_j: String = r.get(2)?;
        let prefix_j: String = r.get(5)?;
        let enum_j: String = r.get(6)?;
        let extra_read_j: String = r.get(8)?;
        let net_s: String = r.get(10)?;
        let domains_j: String = r.get(11)?;
        let approval_s: String = r.get(13)?;
        let git_files_j: String = r.get(14)?;
        let lifetime_s: String = r.get(16)?;
        let expires_s: Option<String> = r.get(17)?;
        let created_s: String = r.get(19)?;
        Ok(ShellAllowlistRule {
            rule_id: r.get(0)?,
            description: r.get(1)?,
            caller_ids: serde_json::from_str(&caller_ids_j).unwrap_or_default(),
            cwd: r.get(3)?,
            program: r.get(4)?,
            argv_prefix: serde_json::from_str(&prefix_j).unwrap_or_default(),
            argv_next_enum: serde_json::from_str(&enum_j).unwrap_or_default(),
            allow_extra_args: r.get::<_, i64>(7)? != 0,
            extra_read_paths: serde_json::from_str(&extra_read_j).unwrap_or_default(),
            allow_keychain_read: r.get::<_, i64>(9)? != 0,
            network_mode: ShellNetworkMode::from_db(&net_s),
            allowed_domains: serde_json::from_str(&domains_j).unwrap_or_default(),
            allow_rfc1918: r.get::<_, i64>(12)? != 0,
            approval_mode: ShellApprovalMode::from_db(&approval_s),
            require_clean_git_files: serde_json::from_str(&git_files_j).unwrap_or_default(),
            enabled: r.get::<_, i64>(15)? != 0,
            lifetime: if lifetime_s == "temporary_ttl" {
                GrantLifetime::TemporaryTtl
            } else {
                GrantLifetime::Permanent
            },
            expires_at: expires_s
                .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                .map(|d| d.with_timezone(&Utc)),
            reason: r.get(18)?,
            created_at: DateTime::parse_from_rfc3339(&created_s)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
