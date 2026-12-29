use super::StateStore;
use crate::crypto::{decrypt_secret, encrypt_secret, generate_bearer_token, hash_token};
use crate::error::{CsError, CsResult};
use crate::types::{
    ApprovalHistoryItem, ApprovalKind, CallerRecord, RiskLevel, ShellMode, ToolDomain,
};
use chrono::{DateTime, Utc};
use rusqlite::params;
use std::sync::Arc;
use uuid::Uuid;

impl StateStore {
    pub fn create_caller(
        &self,
        name: &str,
        profile_id: &str,
        allowed_domains: Vec<ToolDomain>,
    ) -> CsResult<(CallerRecord, String)> {
        self.create_caller_with_note(name, None, profile_id, allowed_domains)
    }

    pub fn create_caller_with_note(
        &self,
        name: &str,
        note: Option<&str>,
        profile_id: &str,
        allowed_domains: Vec<ToolDomain>,
    ) -> CsResult<(CallerRecord, String)> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(CsError::invalid_args("caller name cannot be empty"));
        }
        let clean_note = note
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let slug: String = clean_name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .map(|c| c.to_ascii_lowercase())
            .take(18)
            .collect();
        let prefix = if slug.is_empty() { "agent" } else { slug.as_str() };
        let caller_id = format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..6]);
        let raw_token = generate_bearer_token();
        let token_sha256 = hash_token(&raw_token);
        let token_ct = encrypt_secret(&self.master_key, &raw_token)?;
        let created_at = Utc::now();
        let domains_json = serde_json::to_string(&allowed_domains)?;

        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT INTO callers (caller_id, name, note, profile_id, token_sha256, token_ciphertext, allowed_domains_json, frozen, revoked, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, ?8)",
            params![caller_id, clean_name, clean_note, profile_id, token_sha256, token_ct, domains_json, created_at.to_rfc3339()],
        )?;
        self.reload_preserving_temp(&conn)?;
        let record = CallerRecord {
            caller_id,
            name: clean_name.to_string(),
            note: clean_note,
            profile_id: profile_id.to_string(),
            token_sha256,
            has_recoverable_token: true,
            allowed_domains,
            frozen: false,
            revoked: false,
            shell_mode: ShellMode::Sandboxed,
            created_at,
            last_seen_at: None,
        };
        Ok((record, raw_token))
    }

    pub fn update_caller_meta(&self, caller_id: &str, name: &str, note: Option<String>) -> CsResult<()> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(CsError::invalid_args("caller name cannot be empty"));
        }
        let clean_note = note
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE callers SET name = ?1, note = ?2 WHERE caller_id = ?3",
            params![clean_name, clean_note, caller_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn reveal_caller_token(&self, caller_id: &str) -> CsResult<String> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let ct: Option<String> = conn
            .query_row(
                "SELECT token_ciphertext FROM callers WHERE caller_id = ?1",
                params![caller_id],
                |r| r.get(0),
            )
            .map_err(|_| CsError::not_found(format!("caller not found: {caller_id}")))?;
        let Some(enc) = ct.filter(|s| !s.is_empty()) else {
            return Err(CsError::not_found(
                "this legacy token cannot be revealed; rotate it to enable re-viewing",
            ));
        };
        decrypt_secret(&self.master_key, &enc)
            .ok_or_else(|| CsError::internal("failed to decrypt stored token"))
    }

    pub fn set_caller_frozen(&self, caller_id: &str, frozen: bool) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE callers SET frozen = ?1 WHERE caller_id = ?2",
            params![i64::from(frozen), caller_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn rotate_caller_token(&self, caller_id: &str) -> CsResult<String> {
        let new_token = generate_bearer_token();
        let new_hash = hash_token(&new_token);
        let new_ct = encrypt_secret(&self.master_key, &new_token)?;
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE callers SET token_sha256 = ?1, token_ciphertext = ?2 WHERE caller_id = ?3 AND revoked = 0",
            params![new_hash, new_ct, caller_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("active caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(new_token)
    }

    pub fn revoke_caller(&self, caller_id: &str) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute(
            "UPDATE callers SET revoked = 1, frozen = 1 WHERE caller_id = ?1",
            params![caller_id],
        )?;
        if changed == 0 {
            return Err(CsError::not_found(format!("caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn delete_caller(&self, caller_id: &str) -> CsResult<()> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let changed = conn.execute("DELETE FROM callers WHERE caller_id = ?1", params![caller_id])?;
        if changed == 0 {
            return Err(CsError::not_found(format!("caller not found: {caller_id}")));
        }
        self.reload_preserving_temp(&conn)?;
        Ok(())
    }

    pub fn touch_caller_seen(&self, caller_id: &str) {
        let now = Utc::now();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE callers SET last_seen_at = ?1 WHERE caller_id = ?2",
                params![now.to_rfc3339(), caller_id],
            );
        }
        let prev = self.snapshot.load_full();
        if prev.callers.contains_key(caller_id) {
            let mut next = (*prev).clone();
            if let Some(c) = next.callers.get_mut(caller_id) {
                c.last_seen_at = Some(now);
            }
            next.version += 1;
            self.snapshot.store(Arc::new(next));
        }
    }

    pub fn record_approval_history(&self, item: &ApprovalHistoryItem) -> CsResult<()> {
        let kind_s = serde_json::to_string(&item.kind)?.trim_matches('"').to_string();
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        conn.execute(
            "INSERT OR REPLACE INTO approval_history (approval_id, kind, risk, caller_id, tool, summary, decision, resolved_by, created_at, resolved_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                item.approval_id,
                kind_s,
                item.risk.as_str(),
                item.caller_id,
                item.tool,
                item.summary,
                item.decision,
                item.resolved_by,
                item.created_at.to_rfc3339(),
                item.resolved_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_approval_history(&self, limit: usize, offset: usize) -> CsResult<Vec<ApprovalHistoryItem>> {
        let conn = self.conn.lock().map_err(|_| CsError::internal("db lock poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT approval_id, kind, risk, caller_id, tool, summary, decision, resolved_by, created_at, resolved_at FROM approval_history ORDER BY resolved_at DESC LIMIT ?1 OFFSET ?2",
        )?;
        let rows = stmt.query_map(params![limit as i64, offset as i64], |r| {
            let kind_s: String = r.get(1)?;
            let risk_s: String = r.get(2)?;
            let created_s: String = r.get(8)?;
            let resolved_s: String = r.get(9)?;
            let kind: ApprovalKind = serde_json::from_str(&format!("\"{kind_s}\""))
                .unwrap_or(ApprovalKind::GuiAction);
            let risk = match risk_s.as_str() {
                "L0" => RiskLevel::L0,
                "L1" => RiskLevel::L1,
                "L2" => RiskLevel::L2,
                "L4" => RiskLevel::L4,
                _ => RiskLevel::L3,
            };
            Ok(ApprovalHistoryItem {
                approval_id: r.get(0)?,
                kind,
                risk,
                caller_id: r.get(3)?,
                tool: r.get(4)?,
                summary: r.get(5)?,
                decision: r.get(6)?,
                resolved_by: r.get(7)?,
                created_at: DateTime::parse_from_rfc3339(&created_s)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                resolved_at: DateTime::parse_from_rfc3339(&resolved_s)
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

    pub fn list_callers(&self) -> Vec<CallerRecord> {
        let mut list: Vec<CallerRecord> = self
            .snapshot
            .load()
            .callers
            .values()
            .cloned()
            .collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        list
    }

}
