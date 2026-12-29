use super::{SandboxService, ToolDispatchResult};
use cs_core::{
    expand_tilde, ApprovalDecision, ApprovalKind, CallerRecord, CoreEvent, CsError, ErrorCode,
    PolicySnapshot, RiskLevel, SandboxTier, ShellAllowlistRule, ShellApprovalMode, ShellMode,
};
use cs_policy::{analyze_shell_command, match_shell_allowlist, references_data_dir};
use cs_sandbox::{run_sandboxed_shell, run_shell_with_options, ShellExecOptions};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

impl SandboxService {
    pub(super) async fn dispatch_shell(
        self: &Arc<Self>,
        caller: &CallerRecord,
        tool: &str,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        let effective_mode = snap
            .callers
            .get(&caller.caller_id)
            .map(|c| c.shell_mode)
            .unwrap_or(caller.shell_mode);

        match tool {
            "shell_list_allowlist" => self.handle_shell_list_allowlist(caller, effective_mode, snap),
            "shell_get_allowlist_request" => self.handle_shell_get_allowlist_request(args),
            "shell_request_allowlist" => {
                self.handle_shell_request_allowlist(caller, effective_mode, args, snap)
                    .await
            }
            "shell_exec" => self.handle_shell_exec(caller, effective_mode, args, snap).await,
            _ => unreachable!(),
        }
    }

    async fn handle_shell_exec(
        self: &Arc<Self>,
        caller: &CallerRecord,
        effective_mode: ShellMode,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        let text_out = |v: Value| {
            vec![json!({ "type": "text", "text": serde_json::to_string(&v).unwrap_or_default() })]
        };
        let argv: Option<Vec<String>> = args
            .get("argv")
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        let cmd_str = args.get("command").and_then(|v| v.as_str());
        let cwd = args.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from);
        let timeout = args
            .get("timeout_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);
        let display_cmd = cmd_str
            .map(ToString::to_string)
            .unwrap_or_else(|| argv.as_deref().unwrap_or(&[]).join(" "));

        // Branch A: trusted_host mode (full local access, keeping self-protection + L4 confirm + audit + cancel).
        if effective_mode == ShellMode::TrustedHost {
            if references_data_dir(snap, argv.as_deref(), cmd_str) {
                return Err((
                    RiskLevel::L4,
                    CsError::self_protected(
                        "command references protected ComputerSandboxMCP data_dir",
                    ),
                ));
            }
            let verdict = analyze_shell_command(argv.as_deref(), cmd_str);
            let mut gate = Some("trusted_host".to_string());
            let mut audit_risk = verdict.risk;
            if verdict.risk == RiskLevel::L4 || verdict.denied {
                audit_risk = RiskLevel::L4;
                let mut details = verdict.reasons.clone();
                details.push("trusted_host L4 command requires local physical confirmation".into());
                details.push("Timeout policy: auto-deny".into());
                let ap_timeout = snap.config.approval_timeout_secs;
                let (item, rx) = self.approvals.create(
                    ApprovalKind::ShellExec,
                    RiskLevel::L4,
                    caller.caller_id.clone(),
                    "shell_exec".into(),
                    format!("[trusted_host L4] {display_cmd}"),
                    details,
                    None,
                    None,
                    None,
                    cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
                    None,
                    json!({ "command": display_cmd, "timeoutAutoDeny": true, "trustedHost": true }),
                    false,
                    ap_timeout,
                );
                self.emit(CoreEvent::ApprovalCreated(item.clone()));
                // Security invariant: catastrophic L4 approval MUST auto-deny on timeout.
                let res = self
                    .wait_approval_and_notify(&item, rx, ap_timeout, false)
                    .await
                    .map_err(|e| (RiskLevel::L4, e))?;
                if res.decision == ApprovalDecision::Deny {
                    return Err((
                        RiskLevel::L4,
                        CsError::new(ErrorCode::ApprovalDenied, "L4 command denied locally"),
                    ));
                }
                gate = Some(format!("trusted_host_l4_approved:{}", res.resolved_by));
            }
            let cancel_key = format!("cli:{}:{}", caller.caller_id, Uuid::new_v4().simple());
            let cancel = self.register_cancel(cancel_key.clone());
            let opts = ShellExecOptions {
                tier: SandboxTier::NetworkWrite,
                tier_label: Some("host-trusted".into()),
                trusted_host: true,
                allow_cwd_outside_roots: true,
                timeout_secs: timeout,
                ..Default::default()
            };
            let res = run_shell_with_options(snap, argv.as_deref(), cmd_str, cwd, opts, cancel).await;
            self.unregister_cancel(&cancel_key);
            let out = res.map_err(|e| (audit_risk, e))?;
            return Ok((
                audit_risk,
                gate,
                json!({ "sandbox_tier": out.sandbox_tier, "profile_sha256": out.profile_sha256 }),
                text_out(serde_json::to_value(out).unwrap_or_default()),
                None,
            ));
        }

        // Branch B: sandboxed mode — check allowlist first.
        if let Some((rule, norm)) =
            match_shell_allowlist(snap, &caller.caller_id, argv.as_deref(), cmd_str, cwd.as_deref())
        {
            if !rule.require_clean_git_files.is_empty() {
                check_clean_git_files(&norm.cwd, &rule.require_clean_git_files)
                    .await
                    .map_err(|e| (RiskLevel::L3, e))?;
            }
            let lease_key = format!("shell_rule:{}", rule.rule_id);
            let gate = match rule.approval_mode {
                ShellApprovalMode::Auto => Some(format!("allowlist_auto:{}", rule.rule_id)),
                ShellApprovalMode::L3WithLease => {
                    if let Some((lid, _, _)) = self.leases.consume(&caller.caller_id, &lease_key) {
                        Some(format!("allowlist_lease:{lid}"))
                    } else {
                        self.confirm_allowlist_exec(caller, rule, &display_cmd, &norm.cwd, true, snap)
                            .await
                            .map_err(|e| (RiskLevel::L3, e))?
                    }
                }
                ShellApprovalMode::L3EachTime => self
                    .confirm_allowlist_exec(caller, rule, &display_cmd, &norm.cwd, false, snap)
                    .await
                    .map_err(|e| (RiskLevel::L3, e))?,
            };
            let full_argv = norm.full_argv();
            let extra_read: Vec<PathBuf> = rule
                .extra_read_paths
                .iter()
                .map(|p| {
                    let e = expand_tilde(p);
                    e.canonicalize().unwrap_or(e)
                })
                .collect();
            let cancel_key = format!("cli:{}:{}", caller.caller_id, Uuid::new_v4().simple());
            let cancel = self.register_cancel(cancel_key.clone());
            let opts = ShellExecOptions {
                tier: SandboxTier::WorkspaceWrite,
                tier_label: Some(format!("allowlist:{}", rule.rule_id)),
                trusted_host: false,
                allow_cwd_outside_roots: true,
                extra_read_paths: extra_read,
                allow_keychain_read: rule.allow_keychain_read,
                network_mode: Some(rule.network_mode),
                allowed_domains: rule.allowed_domains.clone(),
                allow_rfc1918: rule.allow_rfc1918,
                deny_gateway_port: Some(snap.config.port),
                timeout_secs: timeout,
            };
            let res = run_shell_with_options(
                snap,
                Some(&full_argv),
                None,
                Some(norm.cwd),
                opts,
                cancel,
            )
            .await;
            self.unregister_cancel(&cancel_key);
            let out = res.map_err(|e| (RiskLevel::L3, e))?;
            return Ok((
                RiskLevel::L3,
                gate,
                json!({
                    "sandbox_tier": out.sandbox_tier,
                    "profile_sha256": out.profile_sha256,
                    "rule_id": rule.rule_id
                }),
                text_out(serde_json::to_value(out).unwrap_or_default()),
                None,
            ));
        }

        // Default fallback: strict Seatbelt + AST L0-L4.
        let verdict = analyze_shell_command(argv.as_deref(), cmd_str);
        if verdict.denied {
            return Err((RiskLevel::L4, CsError::hard_deny(verdict.reasons.join("; "))));
        }
        let gate = self
            .enforce_gate(
                caller,
                ApprovalKind::ShellExec,
                verdict.risk,
                "shell_exec",
                format!("[{}] {}", verdict.tier.as_str(), display_cmd),
                verdict.reasons,
                None,
                None,
                None,
                cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
                args,
                false,
                None,
            )
            .await
            .map_err(|e| (verdict.risk, e))?;
        let req_tier: Option<SandboxTier> =
            args.get("tier").and_then(|v| v.as_str()).and_then(|s| match s {
                "readonly" => Some(SandboxTier::Readonly),
                "workspace_write" => Some(SandboxTier::WorkspaceWrite),
                "network_write" => Some(SandboxTier::NetworkWrite),
                _ => None,
            });
        let effective_tier = match req_tier {
            Some(SandboxTier::Readonly) => SandboxTier::Readonly,
            Some(SandboxTier::WorkspaceWrite) if verdict.tier == SandboxTier::NetworkWrite => {
                SandboxTier::WorkspaceWrite
            }
            _ => verdict.tier,
        };
        let cancel_key = format!("cli:{}:{}", caller.caller_id, Uuid::new_v4().simple());
        let cancel = self.register_cancel(cancel_key.clone());
        let res = run_sandboxed_shell(
            snap,
            argv.as_deref(),
            cmd_str,
            cwd,
            effective_tier,
            timeout,
            cancel,
        )
        .await;
        self.unregister_cancel(&cancel_key);
        let out = res.map_err(|e| (verdict.risk, e))?;
        Ok((
            verdict.risk,
            gate,
            json!({ "sandbox_tier": out.sandbox_tier, "profile_sha256": out.profile_sha256 }),
            text_out(serde_json::to_value(out).unwrap_or_default()),
            None,
        ))
    }

    async fn confirm_allowlist_exec(
        &self,
        caller: &CallerRecord,
        rule: &ShellAllowlistRule,
        display_cmd: &str,
        cwd: &Path,
        allow_lease: bool,
        snap: &PolicySnapshot,
    ) -> Result<Option<String>, CsError> {
        let mut details = vec![
            format!("Rule: {} ({})", rule.rule_id, rule.description),
            format!("Network: {}", rule.network_mode.as_str()),
            "Timeout policy: auto-deny".to_string(),
        ];
        if rule.allow_keychain_read {
            details.push("Read-only Keychain access enabled".to_string());
        }
        if !rule.extra_read_paths.is_empty() {
            details.push(format!("Extra read-only: {}", rule.extra_read_paths.join(", ")));
        }
        let ap_timeout = snap.config.approval_timeout_secs;
        let (item, rx) = self.approvals.create(
            ApprovalKind::ShellExec,
            RiskLevel::L3,
            caller.caller_id.clone(),
            "shell_exec".into(),
            format!("[allowlist:{}] {display_cmd}", rule.rule_id),
            details,
            None,
            None,
            None,
            Some(cwd.to_string_lossy().into_owned()),
            None,
            json!({ "rule_id": rule.rule_id, "command": display_cmd, "timeoutAutoDeny": true }),
            allow_lease,
            ap_timeout,
        );
        self.emit(CoreEvent::ApprovalCreated(item.clone()));
        // Security invariant: allowlist l3_each_time & l3_with_lease MUST auto-deny on timeout.
        let res = self
            .wait_approval_and_notify(&item, rx, ap_timeout, false)
            .await?;
        match res.decision {
            ApprovalDecision::AllowOnce | ApprovalDecision::ApproveTtl => {
                Ok(Some(format!("allowlist_approved:{}", res.resolved_by)))
            }
            ApprovalDecision::AllowLease => {
                let mins = res.lease_minutes.unwrap_or(snap.config.default_lease_minutes);
                let steps = res.lease_max_steps.unwrap_or(snap.config.default_lease_max_steps);
                let lease = self.leases.grant(
                    &caller.caller_id,
                    &format!("shell_rule:{}", rule.rule_id),
                    mins,
                    steps,
                );
                self.emit(CoreEvent::HudStateChanged(self.leases.current_hud_state(false)));
                Ok(Some(format!("allowlist_lease_granted:{}", lease.lease_id)))
            }
            ApprovalDecision::Deny => Err(CsError::new(
                ErrorCode::ApprovalDenied,
                "allowlist execution denied locally by user",
            )),
        }
    }
}

async fn check_clean_git_files(cwd: &Path, files: &[String]) -> Result<(), CsError> {
    let mut cmd = tokio::process::Command::new("git");
    cmd.arg("-C").arg(cwd).arg("status").arg("--porcelain").arg("--");
    for f in files {
        cmd.arg(f);
    }
    let out = cmd.output().await.map_err(|e| {
        CsError::hard_deny(format!("require_clean_git_files failed to run git: {e}"))
    })?;
    if !out.status.success() {
        return Err(CsError::hard_deny(format!(
            "require_clean_git_files git status failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !stdout.trim().is_empty() {
        return Err(CsError::hard_deny(format!(
            "require_clean_git_files rejected dirty files: {}",
            stdout.trim()
        )));
    }
    Ok(())
}
