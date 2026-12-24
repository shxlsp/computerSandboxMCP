use chrono::{DateTime, Duration, Utc};
use cs_core::{
    ApprovalDecision, ApprovalHistoryItem, ApprovalItem, ApprovalKind, CsError, CsResult,
    ErrorCode, HudState, PermissionMode, RiskLevel, SessionLease,
};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Gate action decided by the Policy Engine before running a tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateAction {
    AutoAllow { gate: String },
    AllowByLease { lease_id: String, step: u32, max_steps: u32 },
    RequireApproval { allow_lease: bool },
    NotifyAndDelay { delay_secs: u64 },
    HardDeny { reason: String },
}

/// Pure risk × permission-mode matrix matching docs/02-security-and-audit.md.
pub fn decide_gate(
    mode: PermissionMode,
    risk: RiskLevel,
    is_gui_write: bool,
    delay_secs: u64,
    active_lease: Option<(String, u32, u32)>,
) -> GateAction {
    if risk == RiskLevel::L4 {
        return GateAction::HardDeny {
            reason: "blocked by L4 hard-deny policy".to_string(),
        };
    }
    if risk == RiskLevel::L3 {
        // Destructive & escalation operations ALWAYS require explicit local confirm.
        return GateAction::RequireApproval { allow_lease: false };
    }
    if is_gui_write {
        if let Some((lease_id, step, max_steps)) = active_lease {
            return GateAction::AllowByLease {
                lease_id,
                step,
                max_steps,
            };
        }
    }
    match (mode, risk) {
        (PermissionMode::Strict, _) => GateAction::RequireApproval {
            allow_lease: is_gui_write,
        },
        (PermissionMode::Standard, RiskLevel::L0) => GateAction::AutoAllow {
            gate: "mode:standard:L0".into(),
        },
        (PermissionMode::Standard, RiskLevel::L1) => {
            if delay_secs > 0 {
                GateAction::NotifyAndDelay { delay_secs }
            } else {
                GateAction::AutoAllow {
                    gate: "mode:standard:L1".into(),
                }
            }
        }
        (PermissionMode::Standard, RiskLevel::L2) => GateAction::RequireApproval {
            allow_lease: is_gui_write,
        },
        (PermissionMode::Relaxed, RiskLevel::L0 | RiskLevel::L1) => GateAction::AutoAllow {
            gate: "mode:relaxed".into(),
        },
        (PermissionMode::Relaxed, RiskLevel::L2) => GateAction::NotifyAndDelay { delay_secs },
        _ => GateAction::RequireApproval {
            allow_lease: is_gui_write,
        },
    }
}

/// Manages Scoped Session Leases strictly bound to `(caller_id, app_id)`.
#[derive(Default)]
pub struct LeaseManager {
    leases: Mutex<HashMap<String, SessionLease>>,
}

impl LeaseManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn grant(
        &self,
        caller_id: &str,
        app_id: &str,
        minutes: u64,
        max_steps: u32,
    ) -> SessionLease {
        let now = Utc::now();
        let lease = SessionLease {
            lease_id: format!("ls_{}", &Uuid::new_v4().simple().to_string()[..8]),
            caller_id: caller_id.to_string(),
            app_id: app_id.trim().to_ascii_lowercase(),
            remaining_steps: max_steps.max(1),
            max_steps: max_steps.max(1),
            created_at: now,
            expires_at: now + Duration::minutes(minutes.max(1) as i64),
        };
        if let Ok(mut map) = self.leases.lock() {
            // Only keep one active lease per (caller, app).
            map.retain(|_, v| !(v.caller_id == lease.caller_id && v.app_id == lease.app_id));
            map.insert(lease.lease_id.clone(), lease.clone());
        }
        lease
    }

    /// Consume 1 step from a matching active lease. Automatically expires exhausted leases.
    pub fn consume(&self, caller_id: &str, app_id: &str) -> Option<(String, u32, u32)> {
        let target = app_id.trim().to_ascii_lowercase();
        let now = Utc::now();
        let mut map = self.leases.lock().ok()?;
        map.retain(|_, v| v.expires_at > now && v.remaining_steps > 0);
        let entry = map
            .values_mut()
            .find(|v| v.caller_id == caller_id && v.app_id == target)?;
        entry.remaining_steps -= 1;
        let used = entry.max_steps - entry.remaining_steps;
        let out = (entry.lease_id.clone(), used, entry.max_steps);
        let id_to_drop = (entry.remaining_steps == 0).then(|| entry.lease_id.clone());
        if let Some(id) = id_to_drop {
            map.remove(&id);
        }
        Some(out)
    }

    pub fn list_active(&self) -> Vec<SessionLease> {
        let now = Utc::now();
        let Ok(mut map) = self.leases.lock() else {
            return Vec::new();
        };
        map.retain(|_, v| v.expires_at > now && v.remaining_steps > 0);
        map.values().cloned().collect()
    }

    pub fn revoke_by_id(&self, lease_id: &str) -> bool {
        self.leases
            .lock()
            .ok()
            .and_then(|mut m| m.remove(lease_id))
            .is_some()
    }

    pub fn revoke_for_app(&self, app_id: &str) -> usize {
        let target = app_id.trim().to_ascii_lowercase();
        let Ok(mut map) = self.leases.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, v| v.app_id != target);
        before - map.len()
    }

    pub fn revoke_for_caller(&self, caller_id: &str) -> usize {
        let Ok(mut map) = self.leases.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, v| v.caller_id != caller_id);
        before - map.len()
    }

    pub fn revoke_all(&self) -> usize {
        let Ok(mut map) = self.leases.lock() else {
            return 0;
        };
        let n = map.len();
        map.clear();
        n
    }

    pub fn current_hud_state(&self, emergency: bool) -> HudState {
        let active = self.list_active();
        if let Some(first) = active.first() {
            HudState {
                active: true,
                caller: Some(first.caller_id.clone()),
                app_name: Some(first.app_id.clone()),
                app_id: Some(first.app_id.clone()),
                step: first.max_steps - first.remaining_steps,
                max_steps: first.max_steps,
                action_text: Some("活跃租约".into()),
                lease_id: Some(first.lease_id.clone()),
                emergency,
            }
        } else {
            HudState {
                active: emergency,
                caller: None,
                app_name: None,
                app_id: None,
                step: 0,
                max_steps: 0,
                action_text: emergency.then(|| "已触发全局急停".into()),
                lease_id: None,
                emergency,
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApprovalResolution {
    pub decision: ApprovalDecision,
    pub lease_minutes: Option<u64>,
    pub lease_max_steps: Option<u32>,
    pub ttl_seconds: Option<u64>,
    pub resolved_by: String,
    pub input_verified_physical: bool,
}

struct PendingEntry {
    item: ApprovalItem,
    tx: oneshot::Sender<ApprovalResolution>,
}

/// In-memory approval queue coordinating Core tool execution with UI / `cs-ctl`.
#[derive(Default)]
pub struct ApprovalBroker {
    pending: Mutex<HashMap<String, PendingEntry>>,
}

impl ApprovalBroker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        kind: ApprovalKind,
        risk: RiskLevel,
        caller_id: String,
        tool: String,
        summary: String,
        detail_lines: Vec<String>,
        diff_preview: Option<String>,
        target_app_id: Option<String>,
        target_app_name: Option<String>,
        target_path: Option<String>,
        window_title: Option<String>,
        args_sanitized: serde_json::Value,
        allow_lease: bool,
        timeout_secs: u64,
    ) -> (ApprovalItem, oneshot::Receiver<ApprovalResolution>) {
        let now = Utc::now();
        let approval_id = format!("ap_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let item = ApprovalItem {
            approval_id: approval_id.clone(),
            kind,
            risk,
            caller_id,
            tool,
            summary,
            detail_lines,
            diff_preview,
            target_app_id,
            target_app_name,
            target_path,
            window_title,
            args_sanitized,
            allow_lease,
            created_at: now,
            expires_at: now + Duration::seconds(timeout_secs.max(5) as i64),
        };
        let (tx, rx) = oneshot::channel();
        if let Ok(mut map) = self.pending.lock() {
            map.insert(
                approval_id,
                PendingEntry {
                    item: item.clone(),
                    tx,
                },
            );
        }
        (item, rx)
    }

    pub fn list_pending(&self) -> Vec<ApprovalItem> {
        let now = Utc::now();
        let Ok(mut map) = self.pending.lock() else {
            return Vec::new();
        };
        map.retain(|_, v| v.item.expires_at > now);
        let mut out: Vec<ApprovalItem> = map.values().map(|v| v.item.clone()).collect();
        // L3 destructive approvals float to the top.
        out.sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| a.created_at.cmp(&b.created_at)));
        out
    }

    pub fn resolve(
        &self,
        approval_id: &str,
        res: ApprovalResolution,
    ) -> CsResult<ApprovalHistoryItem> {
        let entry = self
            .pending
            .lock()
            .map_err(|_| CsError::internal("approval lock poisoned"))?
            .remove(approval_id)
            .ok_or_else(|| CsError::not_found(format!("pending approval not found: {approval_id}")))?;
        let now: DateTime<Utc> = Utc::now();
        let dec_str = serde_json::to_string(&res.decision)?
            .trim_matches('"')
            .to_string();
        let hist = ApprovalHistoryItem {
            approval_id: entry.item.approval_id,
            kind: entry.item.kind,
            risk: entry.item.risk,
            caller_id: entry.item.caller_id,
            tool: entry.item.tool,
            summary: entry.item.summary,
            decision: dec_str,
            resolved_by: res.resolved_by.clone(),
            created_at: entry.item.created_at,
            resolved_at: now,
        };
        let _ = entry.tx.send(res);
        Ok(hist)
    }

    pub fn deny_all(&self, reason: &str) -> Vec<String> {
        let Ok(mut map) = self.pending.lock() else {
            return Vec::new();
        };
        let mut ids = Vec::with_capacity(map.len());
        for (id, entry) in map.drain() {
            let _ = entry.tx.send(ApprovalResolution {
                decision: ApprovalDecision::Deny,
                lease_minutes: None,
                lease_max_steps: None,
                ttl_seconds: None,
                resolved_by: reason.to_string(),
                input_verified_physical: true,
            });
            ids.push(id);
        }
        ids
    }

    pub fn remove_expired(&self, approval_id: &str) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(approval_id);
        }
    }

    pub async fn wait_with_timeout(
        &self,
        approval_id: &str,
        rx: oneshot::Receiver<ApprovalResolution>,
        timeout_secs: u64,
    ) -> CsResult<ApprovalResolution> {
        match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs.max(5)), rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => {
                self.remove_expired(approval_id);
                Err(CsError::new(
                    ErrorCode::ApprovalDenied,
                    "approval channel closed",
                ))
            }
            Err(_) => {
                self.remove_expired(approval_id);
                Err(CsError::new(
                    ErrorCode::ApprovalTimeout,
                    format!("approval timed out after {timeout_secs}s"),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_binds_to_caller_and_app_and_exhausts() {
        let lm = LeaseManager::new();
        let lease = lm.grant("muse", "com.tencent.xinWeChat", 5, 2);
        assert_eq!(lease.remaining_steps, 2);
        assert!(lm.consume("other-agent", "com.tencent.xinWeChat").is_none());
        assert!(lm.consume("muse", "com.google.Chrome").is_none());

        let (id1, step1, max1) = lm.consume("muse", "com.tencent.xinWeChat").unwrap();
        assert_eq!(id1, lease.lease_id);
        assert_eq!((step1, max1), (1, 2));

        let (_, step2, max2) = lm.consume("muse", "com.tencent.xinWeChat").unwrap();
        assert_eq!((step2, max2), (2, 2));
        // Exhausted after 2 steps.
        assert!(lm.consume("muse", "com.tencent.xinWeChat").is_none());
    }

    #[test]
    fn gate_matrix_enforces_l3_always_confirm_and_l4_hard_deny() {
        assert_eq!(
            decide_gate(PermissionMode::Relaxed, RiskLevel::L4, true, 5, Some(("ls_1".into(), 1, 20))),
            GateAction::HardDeny {
                reason: "blocked by L4 hard-deny policy".into()
            }
        );
        assert_eq!(
            decide_gate(PermissionMode::Relaxed, RiskLevel::L3, false, 5, None),
            GateAction::RequireApproval { allow_lease: false }
        );
        assert_eq!(
            decide_gate(PermissionMode::Standard, RiskLevel::L2, true, 5, Some(("ls_1".into(), 2, 20))),
            GateAction::AllowByLease {
                lease_id: "ls_1".into(),
                step: 2,
                max_steps: 20
            }
        );
    }
}
