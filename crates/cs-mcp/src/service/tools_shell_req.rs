use super::{req_str, AccessRequestState, SandboxService, ToolDispatchResult};
use chrono::{Duration, Utc};
use cs_core::{
    ApprovalDecision, ApprovalKind, CallerRecord, CoreEvent, CsError, GrantLifetime,
    PolicySnapshot, RiskLevel, ShellAllowlistRule, ShellApprovalMode, ShellMode, ShellNetworkMode,
};
use cs_policy::validate_allowlist_request;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

impl SandboxService {
    pub(super) fn handle_shell_list_allowlist(
        &self,
        caller: &CallerRecord,
        effective_mode: ShellMode,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        let rules: Vec<&ShellAllowlistRule> =
            snap.active_shell_rules_for_caller(&caller.caller_id);
        let text = serde_json::to_string(&json!({
            "shell_mode": effective_mode.as_str(),
            "rules": rules
        }))
        .unwrap_or_default();
        Ok((
            RiskLevel::L0,
            Some("readonly".into()),
            json!({ "shell_mode": effective_mode.as_str() }),
            vec![json!({ "type": "text", "text": text })],
            None,
        ))
    }

    pub(super) fn handle_shell_get_allowlist_request(&self, args: &Value) -> ToolDispatchResult {
        let rid = req_str(args, "request_id").map_err(|e| (RiskLevel::L0, e))?;
        let st = self
            .access_requests
            .lock()
            .unwrap()
            .get(rid)
            .cloned()
            .ok_or_else(|| {
                (
                    RiskLevel::L0,
                    CsError::not_found(format!("unknown request_id: {rid}")),
                )
            })?;
        let rule_id = (st.status == "approved")
            .then(|| st.detail.clone())
            .flatten();
        let text = serde_json::to_string(&json!({
            "request_id": rid,
            "status": st.status,
            "rule_id": rule_id,
            "detail": st.detail,
            "expires_at": st.expires_at
        }))
        .unwrap_or_default();
        Ok((
            RiskLevel::L0,
            Some("readonly".into()),
            json!({ "request_id": rid }),
            vec![json!({ "type": "text", "text": text })],
            None,
        ))
    }

    pub(super) async fn handle_shell_request_allowlist(
        self: &Arc<Self>,
        caller: &CallerRecord,
        effective_mode: ShellMode,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        if effective_mode == ShellMode::TrustedHost {
            return Err((
                RiskLevel::L0,
                CsError::invalid_args(
                    "caller is already in trusted_host mode; allowlist rules are unnecessary",
                ),
            ));
        }
        let reason = req_str(args, "reason").map_err(|e| (RiskLevel::L3, e))?;
        let cwd = req_str(args, "cwd").map_err(|e| (RiskLevel::L3, e))?;
        let program = req_str(args, "program").map_err(|e| (RiskLevel::L3, e))?;
        let description = args
            .get("description")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(reason)
            .to_string();
        let mut argv_prefix: Vec<String> = args
            .get("argv_prefix")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        if let Some(first) = argv_prefix.first() {
            let p_trim = program.trim();
            let dup = first == p_trim
                || (!p_trim.contains('/')
                    && !p_trim.contains('\\')
                    && std::path::Path::new(first)
                        .file_name()
                        .and_then(|s| s.to_str())
                        == Some(p_trim));
            if dup {
                argv_prefix.remove(0);
            }
        }
        let argv_next_enum: Vec<String> = args
            .get("argv_next_enum")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let allow_extra_args = args
            .get("allow_extra_args")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let extra_read_paths: Vec<String> = args
            .get("extra_read_paths")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let allow_keychain_read = args
            .get("allow_keychain_read")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let network_mode = args
            .get("network_mode")
            .and_then(|v| v.as_str())
            .map(ShellNetworkMode::from_db)
            .unwrap_or(ShellNetworkMode::None);
        let allowed_domains: Vec<String> = args
            .get("allowed_domains")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let allow_rfc1918 = args
            .get("allow_rfc1918")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let require_clean_git_files: Vec<String> = args
            .get("require_clean_git_files")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let req_permanent = args
            .get("permanent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let ttl = args
            .get("ttl_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(7200)
            .clamp(60, 86400 * 7);

        validate_allowlist_request(
            &snap.config.data_dir,
            program,
            cwd,
            &argv_prefix,
            &argv_next_enum,
            &extra_read_paths,
            reason,
        )
        .map_err(|e| (RiskLevel::L4, e))?;

        let rid = format!("sr_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let candidate = ShellAllowlistRule {
            rule_id: rid.clone(),
            description: description.clone(),
            // Security invariant: MCP-requested rules always bind to the requesting caller; default approval_mode is auto.
            caller_ids: vec![caller.caller_id.clone()],
            cwd: cwd.to_string(),
            program: program.to_string(),
            argv_prefix: argv_prefix.clone(),
            argv_next_enum: argv_next_enum.clone(),
            allow_extra_args,
            extra_read_paths: extra_read_paths.clone(),
            allow_keychain_read,
            network_mode,
            allowed_domains: allowed_domains.clone(),
            allow_rfc1918,
            approval_mode: ShellApprovalMode::Auto,
            require_clean_git_files: require_clean_git_files.clone(),
            enabled: true,
            lifetime: if req_permanent {
                GrantLifetime::Permanent
            } else {
                GrantLifetime::TemporaryTtl
            },
            expires_at: None,
            reason: Some(reason.to_string()),
            created_at: Utc::now(),
        };

        self.access_requests.lock().unwrap().insert(
            rid.clone(),
            AccessRequestState {
                status: "pending".into(),
                detail: None,
                expires_at: None,
            },
        );

        let mut details = vec![
            format!("Reason: {reason}"),
            format!("Command: {program} {}", argv_prefix.join(" ")),
            format!("Network: {}", network_mode.as_str()),
            "Approval mode: auto (exec runs without re-prompt; audited)".to_string(),
            "Timeout policy: auto-deny".to_string(),
        ];
        if !argv_next_enum.is_empty() {
            details.push(format!("Allowed subcommands: {}", argv_next_enum.join(", ")));
        }
        if !extra_read_paths.is_empty() {
            details.push(format!("Extra read-only: {}", extra_read_paths.join(", ")));
        }
        if allow_keychain_read {
            details.push("Warning: read-only Keychain access enabled".to_string());
        }
        if !allowed_domains.is_empty() {
            details.push(format!("Domains: {}", allowed_domains.join(", ")));
        }
        if allow_rfc1918 {
            details.push(
                "Warning: RFC1918 LAN access enabled (loopback/Tailnet still blocked)".to_string(),
            );
        }
        if !require_clean_git_files.is_empty() {
            details.push(format!(
                "Clean git files: {}",
                require_clean_git_files.join(", ")
            ));
        }
        details.push(if req_permanent {
            "Requested lifetime: permanent".to_string()
        } else {
            format!("Requested TTL: {ttl}s")
        });

        let timeout = snap.config.approval_timeout_secs;
        let (item, rx) = self.approvals.create(
            ApprovalKind::ShellAllowlist,
            RiskLevel::L3,
            caller.caller_id.clone(),
            "shell_request_allowlist".into(),
            format!("Shell allowlist: {description}"),
            details,
            None,
            None,
            None,
            Some(cwd.to_string()),
            None,
            json!({
                "rule_id": rid,
                "cwd": cwd,
                "program": program,
                "argv_prefix": argv_prefix,
                "network_mode": network_mode.as_str(),
                "allow_keychain_read": allow_keychain_read,
                "permanent": req_permanent,
                "timeoutAutoDeny": true
            }),
            false,
            timeout,
        );
        self.emit(CoreEvent::ApprovalCreated(item.clone()));

        let svc = Arc::clone(self);
        let rid_bg = rid.clone();
        tokio::spawn(async move {
            // Security invariant: shell_request_allowlist MUST auto-deny on timeout.
            let res = svc.wait_approval_and_notify(&item, rx, timeout, false).await;
            let mut map = svc.access_requests.lock().unwrap();
            match res {
                Ok(r)
                    if matches!(
                        r.decision,
                        ApprovalDecision::ApproveTtl | ApprovalDecision::AllowOnce
                    ) =>
                {
                    let is_permanent =
                        r.ttl_seconds == Some(0) || (r.ttl_seconds.is_none() && req_permanent);
                    let mut rule = candidate;
                    if is_permanent {
                        rule.lifetime = GrantLifetime::Permanent;
                        rule.expires_at = None;
                    } else {
                        let chosen_ttl = r.ttl_seconds.unwrap_or(ttl).clamp(60, 86400 * 7);
                        rule.lifetime = GrantLifetime::TemporaryTtl;
                        rule.expires_at = Some(Utc::now() + Duration::seconds(chosen_ttl as i64));
                    }
                    let exp_str = rule.expires_at.map(|t| t.to_rfc3339());
                    match svc.store.upsert_shell_rule(rule) {
                        Ok(saved) => {
                            map.insert(
                                rid_bg,
                                AccessRequestState {
                                    status: "approved".into(),
                                    detail: Some(saved.rule_id),
                                    expires_at: exp_str,
                                },
                            );
                        }
                        Err(e) => {
                            map.insert(
                                rid_bg,
                                AccessRequestState {
                                    status: "denied".into(),
                                    detail: Some(e.message),
                                    expires_at: None,
                                },
                            );
                        }
                    }
                }
                Ok(_) => {
                    map.insert(
                        rid_bg,
                        AccessRequestState {
                            status: "denied".into(),
                            detail: Some("denied locally".into()),
                            expires_at: None,
                        },
                    );
                }
                Err(e) => {
                    map.insert(
                        rid_bg,
                        AccessRequestState {
                            status: "denied".into(),
                            detail: Some(e.message),
                            expires_at: None,
                        },
                    );
                }
            }
        });

        let text = serde_json::to_string(&json!({ "request_id": rid, "status": "pending" }))
            .unwrap_or_default();
        Ok((
            RiskLevel::L3,
            Some("pending".into()),
            json!({ "request_id": rid, "cwd": cwd, "program": program }),
            vec![json!({ "type": "text", "text": text })],
            None,
        ))
    }
}
