use super::{req_str, AccessRequestState, SandboxService, ToolDispatchResult};
use chrono::{Duration, Utc};
use cs_core::{
    ApprovalDecision, ApprovalKind, CallerRecord, CoreEvent, CsError, DeletionMode,
    PolicySnapshot, RiskLevel, TempRootGrant,
};
use cs_policy::analyze_shell_command;
use cs_sandbox::{
    apply_edits_preview, atomic_write, build_simple_diff, fs_glob, fs_grep, fs_list, fs_read,
    move_to_trash, permanent_delete, resolve_and_validate_read, resolve_and_validate_write,
    run_sandboxed_shell, validate_access_request_path, TextEdit,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

impl SandboxService {
    pub(super) async fn dispatch_fs_or_shell(
        self: &Arc<Self>,
        caller: &CallerRecord,
        tool: &str,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        let text_out = |v: Value| vec![json!({ "type": "text", "text": serde_json::to_string(&v).unwrap_or_default() })];
        match tool {
            "fs_list" => {
                let path = req_str(args, "path").map_err(|e| (RiskLevel::L0, e))?;
                let depth = args.get("depth").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                let out = fs_list(snap, path, depth, limit).map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "path": path }), text_out(out), None))
            }
            "fs_glob" => {
                let pattern = req_str(args, "pattern").map_err(|e| (RiskLevel::L0, e))?;
                let cwd = args.get("cwd").and_then(|v| v.as_str());
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200) as usize;
                let out = fs_glob(snap, pattern, cwd, limit).map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "pattern": pattern }), text_out(out), None))
            }
            "fs_grep" => {
                let pattern = req_str(args, "pattern").map_err(|e| (RiskLevel::L0, e))?;
                let path = req_str(args, "path").map_err(|e| (RiskLevel::L0, e))?;
                let include = args.get("include").and_then(|v| v.as_str());
                let max_m = args.get("max_matches").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
                let out = fs_grep(snap, pattern, path, include, max_m).map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "path": path }), text_out(out), None))
            }
            "fs_read" => {
                let path = req_str(args, "path").map_err(|e| (RiskLevel::L0, e))?;
                let start_line = args.get("start_line").and_then(|v| v.as_u64()).map(|x| x as usize);
                let end_line = args.get("end_line").and_then(|v| v.as_u64()).map(|x| x as usize);
                let max_bytes = args.get("max_bytes").and_then(|v| v.as_u64()).unwrap_or(65536) as usize;
                let out = fs_read(snap, path, start_line, end_line, max_bytes).map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "path": path }), text_out(out), None))
            }
            "fs_edit" => {
                let path = req_str(args, "path").map_err(|e| (RiskLevel::L1, e))?;
                let target = resolve_and_validate_read(snap, path, None).map_err(|e| (RiskLevel::L4, e))?;
                resolve_and_validate_write(snap, path, None).map_err(|e| (RiskLevel::L4, e))?;
                let edits: Vec<TextEdit> = serde_json::from_value(
                    args.get("edits").cloned().unwrap_or(json!([])),
                )
                .map_err(|e| (RiskLevel::L1, CsError::invalid_args(e.to_string())))?;
                let dry_run = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false);
                let old_content = std::fs::read_to_string(&target).map_err(|e| (RiskLevel::L1, e.into()))?;
                let updated = apply_edits_preview(&old_content, &edits).map_err(|e| (RiskLevel::L1, e))?;
                let diff = build_simple_diff(&target, &old_content, &updated);
                if dry_run {
                    return Ok((RiskLevel::L0, Some("dry_run".into()), json!({ "path": target }), text_out(json!({ "diff": diff, "applied": false })), None));
                }
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::FsEdit,
                        RiskLevel::L1,
                        tool,
                        format!("Edit {}", target.display()),
                        vec![],
                        Some(diff.clone()),
                        None,
                        None,
                        Some(target.to_string_lossy().into_owned()),
                        args,
                        false,
                        None,
                    )
                    .await
                    .map_err(|e| (RiskLevel::L1, e))?;
                atomic_write(&target, &updated, false).map_err(|e| (RiskLevel::L1, e))?;
                Ok((RiskLevel::L1, gate, json!({ "path": target }), text_out(json!({ "applied": true, "diff": diff })), None))
            }
            "fs_write" => {
                let path = req_str(args, "path").map_err(|e| (RiskLevel::L1, e))?;
                let content = req_str(args, "content").map_err(|e| (RiskLevel::L1, e))?;
                let create_dirs = args.get("create_dirs").and_then(|v| v.as_bool()).unwrap_or(false);
                let overwrite = args.get("overwrite").and_then(|v| v.as_bool()).unwrap_or(false);
                let target = resolve_and_validate_write(snap, path, None).map_err(|e| (RiskLevel::L4, e))?;
                let exists = target.exists();
                if exists && !overwrite {
                    return Err((RiskLevel::L3, CsError::invalid_args("file exists; pass overwrite=true to replace (old version moves to Trash)")));
                }
                let risk = if exists { RiskLevel::L3 } else { RiskLevel::L1 };
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::FsWrite,
                        risk,
                        tool,
                        format!("{} {}", if exists { "Overwrite" } else { "Write" }, target.display()),
                        if exists { vec!["Existing file will be moved to Trash first".into()] } else { vec![] },
                        None,
                        None,
                        None,
                        Some(target.to_string_lossy().into_owned()),
                        args,
                        false,
                        None,
                    )
                    .await
                    .map_err(|e| (risk, e))?;
                let mut trash_info = Value::Null;
                if exists {
                    let recs = move_to_trash(&snap.config.trash_dir, std::slice::from_ref(&target))
                        .map_err(|e| (risk, e))?;
                    trash_info = serde_json::to_value(recs).unwrap_or(Value::Null);
                }
                atomic_write(&target, content, create_dirs).map_err(|e| (risk, e))?;
                Ok((risk, gate, json!({ "path": target }), text_out(json!({ "bytes": content.len(), "trash_backup": trash_info })), None))
            }
            "fs_delete" => {
                let raw_paths: Vec<String> = serde_json::from_value(
                    args.get("paths").cloned().unwrap_or(json!([])),
                )
                .map_err(|e| (RiskLevel::L3, CsError::invalid_args(e.to_string())))?;
                if raw_paths.is_empty() {
                    return Err((RiskLevel::L3, CsError::invalid_args("paths cannot be empty")));
                }
                let effective_roots = snap.effective_roots();
                let mut resolved = Vec::new();
                let mut total_files = 0usize;
                let mut total_bytes = 0u64;
                for rp in &raw_paths {
                    let p = resolve_and_validate_write(snap, rp, None).map_err(|e| (RiskLevel::L4, e))?;
                    if !p.exists() {
                        return Err((RiskLevel::L3, CsError::not_found(format!("target missing: {}", p.display()))));
                    }
                    if effective_roots.iter().any(|r| r == &p) {
                        return Err((RiskLevel::L4, CsError::hard_deny(format!("cannot delete workspace root itself: {}", p.display()))));
                    }
                    let (f_cnt, b_cnt) = cs_sandbox::measure_path(&p);
                    total_files = total_files.saturating_add(f_cnt);
                    total_bytes = total_bytes.saturating_add(b_cnt);
                    resolved.push(p);
                }
                if total_files > snap.config.delete_max_files {
                    return Err((RiskLevel::L4, CsError::hard_deny(format!("delete batch exceeds max_files ({total_files} > {})", snap.config.delete_max_files))));
                }
                if total_bytes > snap.config.delete_max_bytes {
                    return Err((RiskLevel::L4, CsError::hard_deny(format!("delete batch exceeds max_bytes ({total_bytes} > {})", snap.config.delete_max_bytes))));
                }
                let deletion_mode = snap.config.deletion_mode;
                let is_permanent = deletion_mode == DeletionMode::Permanent;
                let auto_approve_on_timeout = if is_permanent {
                    false
                } else {
                    snap.config.deletion_timeout_auto_approve
                };
                let (summary, detail): (String, Vec<String>) = if is_permanent {
                    (
                        format!("Permanently delete {} item(s)", resolved.len()),
                        std::iter::once("Warning: permanent deletion cannot be undone".to_string())
                            .chain(std::iter::once(format!(
                                "Total: {total_files} file(s), {total_bytes} byte(s)"
                            )))
                            .chain(
                                resolved
                                    .iter()
                                    .take(10)
                                    .map(|p| format!("Permanent delete: {}", p.display())),
                            )
                            .collect(),
                    )
                } else {
                    (
                        format!("Move {} item(s) to Trash", resolved.len()),
                        std::iter::once(format!(
                            "Total: {total_files} file(s), {total_bytes} byte(s)"
                        ))
                        .chain(
                            resolved
                                .iter()
                                .take(10)
                                .map(|p| format!("Trash: {}", p.display())),
                        )
                        .collect(),
                    )
                };
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::FsDelete,
                        RiskLevel::L3,
                        tool,
                        summary,
                        detail,
                        None,
                        None,
                        None,
                        None,
                        args,
                        false,
                        Some(auto_approve_on_timeout),
                    )
                    .await
                    .map_err(|e| (RiskLevel::L3, e))?;
                if is_permanent && gate.as_deref() == Some("approved:timeout") {
                    return Err((
                        RiskLevel::L3,
                        CsError::new(
                            cs_core::ErrorCode::ApprovalTimeout,
                            "permanent delete cannot auto-approve on timeout",
                        ),
                    ));
                }
                if is_permanent {
                    let recs =
                        permanent_delete(&resolved).map_err(|e| (RiskLevel::L3, e))?;
                    Ok((
                        RiskLevel::L3,
                        gate,
                        json!({ "count": recs.len(), "mode": "permanent" }),
                        text_out(json!({ "permanently_deleted": recs })),
                        None,
                    ))
                } else {
                    let recs = move_to_trash(&snap.config.trash_dir, &resolved)
                        .map_err(|e| (RiskLevel::L3, e))?;
                    Ok((
                        RiskLevel::L3,
                        gate,
                        json!({ "count": recs.len(), "mode": "trash" }),
                        text_out(json!({ "moved_to_trash": recs })),
                        None,
                    ))
                }
            }
            "workspace_list_roots" => {
                let state = self.list_workspace_roots();
                Ok((RiskLevel::L0, Some("readonly".into()), json!({}), text_out(serde_json::to_value(state).unwrap_or_default()), None))
            }
            "workspace_request_access" => {
                let raw_path = req_str(args, "path").map_err(|e| (RiskLevel::L3, e))?;
                let reason = req_str(args, "reason").map_err(|e| (RiskLevel::L3, e))?;
                let req_permanent = args.get("permanent").and_then(|v| v.as_bool()).unwrap_or(false);
                let ttl = args.get("ttl_seconds").and_then(|v| v.as_u64()).unwrap_or(86400).clamp(60, 86400 * 7);
                let target = validate_access_request_path(snap, raw_path).map_err(|e| (RiskLevel::L4, e))?;
                let rid = format!("wr_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let svc = Arc::clone(self);
                let caller_id = caller.caller_id.clone();
                let reason_s = reason.to_string();
                let rid_bg = rid.clone();
                let target_bg = target.clone();
                self.access_requests.lock().unwrap().insert(rid.clone(), AccessRequestState { status: "pending".into(), detail: None, expires_at: None });
                let summary = if req_permanent {
                    format!("Grant permanent root {}", target_bg.display())
                } else {
                    format!("Grant temp root {}", target_bg.display())
                };
                let lifetime_line = if req_permanent {
                    "Requested lifetime: permanent (standing root)".to_string()
                } else {
                    format!("Requested TTL: {ttl}s")
                };
                let (item, rx) = self.approvals.create(
                    ApprovalKind::WorkspaceAccess,
                    RiskLevel::L3,
                    caller_id.clone(),
                    "workspace_request_access".into(),
                    summary,
                    vec![format!("Reason: {reason_s}"), lifetime_line],
                    None,
                    None,
                    None,
                    Some(target_bg.to_string_lossy().into_owned()),
                    None,
                    json!({ "path": target_bg, "reason": reason_s, "ttl_seconds": ttl, "permanent": req_permanent }),
                    false,
                    snap.config.approval_timeout_secs,
                );
                let timeout = snap.config.approval_timeout_secs;
                let auto_approve = snap.config.approval_timeout_auto_approve;
                self.emit(CoreEvent::ApprovalCreated(item.clone()));
                tokio::spawn(async move {
                    let res = svc
                        .wait_approval_and_notify(&item, rx, timeout, auto_approve)
                        .await;
                    let mut map = svc.access_requests.lock().unwrap();
                    match res {
                        Ok(r) if matches!(r.decision, ApprovalDecision::ApproveTtl | ApprovalDecision::AllowOnce) => {
                            let is_permanent = r.ttl_seconds == Some(0) || (r.ttl_seconds.is_none() && req_permanent);
                            if is_permanent {
                                match svc.store.add_static_root(&target_bg) {
                                    Ok(_) => {
                                        map.insert(rid_bg, AccessRequestState { status: "approved".into(), detail: Some("permanent".into()), expires_at: None });
                                    }
                                    Err(e) => {
                                        map.insert(rid_bg, AccessRequestState { status: "denied".into(), detail: Some(e.message), expires_at: None });
                                    }
                                }
                            } else {
                                let chosen_ttl = r.ttl_seconds.unwrap_or(ttl).clamp(60, 86400 * 7);
                                let exp = Utc::now() + Duration::seconds(chosen_ttl as i64);
                                svc.store.add_temp_root(TempRootGrant {
                                    request_id: rid_bg.clone(),
                                    path: target_bg,
                                    reason: reason_s,
                                    caller_id,
                                    granted_at: Utc::now(),
                                    expires_at: exp,
                                });
                                map.insert(rid_bg, AccessRequestState { status: "approved".into(), detail: None, expires_at: Some(exp.to_rfc3339()) });
                            }
                        }
                        Ok(_) => {
                            map.insert(rid_bg, AccessRequestState { status: "denied".into(), detail: Some("denied locally".into()), expires_at: None });
                        }
                        Err(e) => {
                            map.insert(rid_bg, AccessRequestState { status: "denied".into(), detail: Some(e.message), expires_at: None });
                        }
                    }
                });
                Ok((RiskLevel::L3, Some("pending".into()), json!({ "path": target }), text_out(json!({ "request_id": rid, "status": "pending" })), None))
            }
            "workspace_get_access_request" | "app_get_access_request" => {
                let rid = req_str(args, "request_id").map_err(|e| (RiskLevel::L0, e))?;
                let st = self.access_requests.lock().unwrap().get(rid).cloned()
                    .ok_or_else(|| (RiskLevel::L0, CsError::not_found(format!("unknown request_id: {rid}"))))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "request_id": rid }), text_out(json!({ "request_id": rid, "status": st.status, "detail": st.detail, "expires_at": st.expires_at })), None))
            }
            "shell_exec" => {
                let argv: Option<Vec<String>> = args.get("argv").and_then(|v| serde_json::from_value(v.clone()).ok());
                let cmd_str = args.get("command").and_then(|v| v.as_str());
                let cwd = args.get("cwd").and_then(|v| v.as_str()).map(PathBuf::from);
                let timeout = args.get("timeout_seconds").and_then(|v| v.as_u64()).unwrap_or(60);
                let verdict = analyze_shell_command(argv.as_deref(), cmd_str);
                if verdict.denied {
                    return Err((RiskLevel::L4, CsError::hard_deny(verdict.reasons.join("; "))));
                }
                let display_cmd = cmd_str
                    .map(ToString::to_string)
                    .unwrap_or_else(|| argv.as_deref().unwrap_or(&[]).join(" "));
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::ShellExec,
                        verdict.risk,
                        tool,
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
                let req_tier: Option<cs_core::SandboxTier> = args
                    .get("tier")
                    .and_then(|v| v.as_str())
                    .and_then(|s| match s {
                        "readonly" => Some(cs_core::SandboxTier::Readonly),
                        "workspace_write" => Some(cs_core::SandboxTier::WorkspaceWrite),
                        "network_write" => Some(cs_core::SandboxTier::NetworkWrite),
                        _ => None,
                    });
                // Caller may only narrow the sandbox tier (never escalate beyond AST verdict).
                let effective_tier = match req_tier {
                    Some(cs_core::SandboxTier::Readonly) => cs_core::SandboxTier::Readonly,
                    Some(cs_core::SandboxTier::WorkspaceWrite) if verdict.tier == cs_core::SandboxTier::NetworkWrite => {
                        cs_core::SandboxTier::WorkspaceWrite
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
                Ok((verdict.risk, gate, json!({ "sandbox_tier": out.sandbox_tier, "profile_sha256": out.profile_sha256 }), text_out(serde_json::to_value(out).unwrap_or_default()), None))
            }
            _ => unreachable!(),
        }
    }
}
