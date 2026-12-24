use super::{sanitize_audit_args, SandboxService};
use chrono::Utc;
use cs_core::{
    ApprovalDecision, ApprovalHistoryItem, ApprovalItem, ApprovalKind, CallerRecord,
    CoreEvent, CsError, CsResult, RiskLevel,
};
use cs_policy::{decide_gate, ApprovalResolution, GateAction};
use serde_json::Value;

impl SandboxService {
    pub(super) async fn wait_approval_and_notify(
        &self,
        item: &ApprovalItem,
        rx: tokio::sync::oneshot::Receiver<ApprovalResolution>,
        timeout_secs: u64,
        auto_approve_on_timeout: bool,
    ) -> CsResult<ApprovalResolution> {
        let approval_id = &item.approval_id;
        let res = self
            .approvals
            .wait_with_timeout(approval_id, rx, timeout_secs)
            .await;
        match res {
            Ok(r) => Ok(r),
            Err(e)
                if matches!(e.code, cs_core::ErrorCode::ApprovalTimeout)
                    && auto_approve_on_timeout =>
            {
                let hist = ApprovalHistoryItem {
                    approval_id: item.approval_id.clone(),
                    kind: item.kind,
                    risk: item.risk,
                    caller_id: item.caller_id.clone(),
                    tool: item.tool.clone(),
                    summary: item.summary.clone(),
                    decision: "allow_once".into(),
                    resolved_by: "timeout".into(),
                    created_at: item.created_at,
                    resolved_at: Utc::now(),
                };
                let _ = self.store.record_approval_history(&hist);
                self.emit(CoreEvent::ApprovalResolved {
                    approval_id: approval_id.to_string(),
                    decision: "allow_once".into(),
                    resolved_by: "timeout".into(),
                });
                Ok(ApprovalResolution {
                    decision: ApprovalDecision::AllowOnce,
                    lease_minutes: None,
                    lease_max_steps: None,
                    ttl_seconds: None,
                    resolved_by: "timeout".into(),
                    input_verified_physical: false,
                })
            }
            Err(e) => {
                let resolved_by = if matches!(e.code, cs_core::ErrorCode::ApprovalTimeout) {
                    "timeout"
                } else {
                    "channel_closed"
                };
                let hist = ApprovalHistoryItem {
                    approval_id: item.approval_id.clone(),
                    kind: item.kind,
                    risk: item.risk,
                    caller_id: item.caller_id.clone(),
                    tool: item.tool.clone(),
                    summary: item.summary.clone(),
                    decision: "deny".into(),
                    resolved_by: resolved_by.into(),
                    created_at: item.created_at,
                    resolved_at: Utc::now(),
                };
                let _ = self.store.record_approval_history(&hist);
                self.emit(CoreEvent::ApprovalResolved {
                    approval_id: approval_id.to_string(),
                    decision: "deny".into(),
                    resolved_by: resolved_by.into(),
                });
                Err(e)
            }
        }
    }


    pub(super) async fn enforce_gate(
        &self,
        caller: &CallerRecord,
        kind: ApprovalKind,
        risk: RiskLevel,
        tool: &str,
        summary: String,
        detail_lines: Vec<String>,
        diff_preview: Option<String>,
        target_app_id: Option<String>,
        target_app_name: Option<String>,
        target_path: Option<String>,
        args: &Value,
        is_gui_write: bool,
        auto_approve_on_timeout_override: Option<bool>,
    ) -> Result<Option<String>, CsError> {
        let snap = self.store.snapshot.load();
        let lease_hit = if is_gui_write {
            target_app_id
                .as_deref()
                .and_then(|aid| self.leases.consume(&caller.caller_id, aid))
        } else {
            None
        };
        let action = decide_gate(
            snap.permission_mode,
            risk,
            is_gui_write,
            snap.config.default_delay_secs,
            lease_hit,
        );
        match action {
            GateAction::HardDeny { reason } => Err(CsError::hard_deny(reason)),
            GateAction::AutoAllow { gate } => Ok(Some(gate)),
            GateAction::AllowByLease {
                lease_id,
                step,
                max_steps,
            } => {
                self.emit(CoreEvent::HudStateChanged(cs_core::HudState {
                    active: true,
                    caller: Some(caller.caller_id.clone()),
                    app_name: target_app_name.or_else(|| target_app_id.clone()),
                    app_id: target_app_id,
                    step,
                    max_steps,
                    action_text: Some(summary),
                    lease_id: Some(lease_id.clone()),
                    emergency: false,
                }));
                Ok(Some(format!("lease:{lease_id}")))
            }
            GateAction::NotifyAndDelay { delay_secs } => {
                let deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(delay_secs.min(10));
                while tokio::time::Instant::now() < deadline {
                    if self.actuator.is_emergency_stopped() {
                        return Err(CsError::emergency("emergency stop triggered during delay window"));
                    }
                    if self.store.snapshot.load().paused {
                        return Err(CsError::hard_deny("paused by user during delay window"));
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Ok(Some(format!("delay:{delay_secs}s")))
            }
            GateAction::RequireApproval { allow_lease } => {
                let timeout = if matches!(kind, ApprovalKind::FsDelete) {
                    snap.config.deletion_confirm_timeout_secs
                } else {
                    snap.config.approval_timeout_secs
                };
                let auto_approve_on_timeout = auto_approve_on_timeout_override
                    .unwrap_or(snap.config.approval_timeout_auto_approve);
                let (item, rx) = self.approvals.create(
                    kind,
                    risk,
                    caller.caller_id.clone(),
                    tool.to_string(),
                    summary,
                    detail_lines,
                    diff_preview,
                    target_app_id.clone(),
                    target_app_name.clone(),
                    target_path,
                    None,
                    sanitize_audit_args(tool, args),
                    allow_lease,
                    timeout,
                );
                self.emit(CoreEvent::ApprovalCreated(item.clone()));
                let res = self
                    .wait_approval_and_notify(&item, rx, timeout, auto_approve_on_timeout)
                    .await?;
                match res.decision {
                    ApprovalDecision::AllowOnce | ApprovalDecision::ApproveTtl => {
                        Ok(Some(format!("approved:{}", res.resolved_by)))
                    }
                    ApprovalDecision::AllowLease => {
                        if let Some(app_id) = target_app_id {
                            let mins = res.lease_minutes.unwrap_or(snap.config.default_lease_minutes);
                            let steps = res.lease_max_steps.unwrap_or(snap.config.default_lease_max_steps);
                            let lease = self.leases.grant(&caller.caller_id, &app_id, mins, steps);
                            self.emit(CoreEvent::HudStateChanged(self.leases.current_hud_state(false)));
                            return Ok(Some(format!("lease_granted:{}", lease.lease_id)));
                        }
                        Ok(Some(format!("approved:{}", res.resolved_by)))
                    }
                    ApprovalDecision::Deny => Err(CsError::new(
                        cs_core::ErrorCode::ApprovalDenied,
                        "operation denied locally by user",
                    )),
                }
            }
        }
    }

}
