use super::{req_str, AccessRequestState, SandboxService, ToolDispatchResult};
use base64::Engine as _;
use chrono::{Duration, Utc};
use cs_audit::ClickOverlay;
use cs_core::{
    is_builtin_deny_app, AppCapabilities, AppPermissionRecord, ApprovalDecision, ApprovalKind,
    CallerRecord, CoreEvent, CsError, GrantLifetime, PolicySnapshot, RiskLevel,
};
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

impl SandboxService {
    async fn resolve_gui_target(
        &self,
        snap: &PolicySnapshot,
        requested_app_id: Option<&str>,
        capability: &str,
    ) -> Result<cs_actuator::AppIdentity, (RiskLevel, CsError)> {
        let self_pid = std::process::id() as i32;
        if let Some(req_id) = requested_app_id.map(str::trim).filter(|s| !s.is_empty()) {
            let disp_name = snap
                .find_app_permission(req_id)
                .map(|p| p.display_name.clone())
                .unwrap_or_else(|| req_id.to_string());
            if is_builtin_deny_app(req_id, &disp_name) {
                return Err((
                    RiskLevel::L4,
                    CsError::hard_deny(format!("app '{disp_name}' ({req_id}) is hard denied")),
                ));
            }
            // Verify capability BEFORE attempting to focus (unauthorized apps are never activated).
            snap.check_app_capability(req_id, &disp_name, capability)
                .map_err(|e| (RiskLevel::L2, e))?;

            let matches = |a: &cs_actuator::AppIdentity| {
                a.app_id.eq_ignore_ascii_case(req_id) || a.display_name.eq_ignore_ascii_case(req_id)
            };
            let need_activate = self
                .actuator
                .frontmost_app()
                .map(|a| !matches(&a))
                .unwrap_or(true);
            if need_activate {
                let _ = self
                    .actuator
                    .activate_app(req_id, 1500)
                    .await
                    .map_err(|e| (RiskLevel::L2, e))?;
            }
            let fg = self
                .actuator
                .frontmost_app()
                .ok_or_else(|| (RiskLevel::L2, CsError::internal("no frontmost app")))?;
            cs_actuator::ensure_not_self_or_denied(&fg).map_err(|e| (RiskLevel::L4, e))?;
            if !matches(&fg) {
                return Err((
                    RiskLevel::L4,
                    CsError::hard_deny(format!(
                        "foreground app '{}' ({}) does not match expected '{req_id}' after activation",
                        fg.display_name, fg.app_id
                    )),
                ));
            }
            snap.check_app_capability(&fg.app_id, &fg.display_name, capability)
                .map_err(|e| (RiskLevel::L2, e))?;
            Ok(fg)
        } else {
            let fg = self
                .actuator
                .frontmost_app()
                .ok_or_else(|| (RiskLevel::L2, CsError::internal("no frontmost app")))?;
            if fg.pid == self_pid {
                return Err((
                    RiskLevel::L4,
                    CsError::self_protected(
                        "ComputerSandboxMCP is currently the foreground window (cannot control self); call gui_open_app or pass expected_app_id/app_id for an authorized app to focus it first",
                    ),
                ));
            }
            cs_actuator::ensure_not_self_or_denied(&fg).map_err(|e| (RiskLevel::L4, e))?;
            snap.check_app_capability(&fg.app_id, &fg.display_name, capability)
                .map_err(|e| (RiskLevel::L2, e))?;
            Ok(fg)
        }
    }

    async fn restore_focus_after_gate(
        &self,
        expected: &cs_actuator::AppIdentity,
    ) -> Result<(), (RiskLevel, CsError)> {
        let matches = |a: &cs_actuator::AppIdentity| {
            a.app_id.eq_ignore_ascii_case(&expected.app_id)
                || a.display_name.eq_ignore_ascii_case(&expected.display_name)
        };
        if self.actuator.frontmost_app().is_some_and(|a| matches(&a)) {
            return Ok(());
        }
        let _ = self
            .actuator
            .activate_app(&expected.app_id, 1200)
            .await
            .map_err(|e| (RiskLevel::L2, e))?;
        let fg = self
            .actuator
            .frontmost_app()
            .ok_or_else(|| (RiskLevel::L2, CsError::internal("no frontmost app")))?;
        cs_actuator::ensure_not_self_or_denied(&fg).map_err(|e| (RiskLevel::L4, e))?;
        if !matches(&fg) {
            return Err((
                RiskLevel::L4,
                CsError::hard_deny(format!(
                    "failed to restore focus to '{}' ({}) after approval; foreground is '{}' ({})",
                    expected.display_name, expected.app_id, fg.display_name, fg.app_id
                )),
            ));
        }
        Ok(())
    }

    pub(super) async fn dispatch_gui_or_web(
        self: &Arc<Self>,
        caller: &CallerRecord,
        tool: &str,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        let text_out = |v: Value| vec![json!({ "type": "text", "text": serde_json::to_string(&v).unwrap_or_default() })];
        match tool {
            "gui_ui_tree" => {
                let max_nodes = args.get("max_nodes").and_then(|v| v.as_u64()).unwrap_or(60) as usize;
                let req_app = args
                    .get("expected_app_id")
                    .or_else(|| args.get("app_id"))
                    .and_then(|v| v.as_str());
                let fg = self.resolve_gui_target(snap, req_app, "observe").await?;
                let tree = self.actuator.capture_ui_tree(max_nodes).await.map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("app_authorized:observe".into()), json!({ "app_id": fg.app_id }), text_out(tree), None))
            }
            "gui_screenshot" => {
                let display_idx = args.get("display_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                let fg = self.actuator.frontmost_app();
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::GuiAction,
                        RiskLevel::L2,
                        tool,
                        "Capture screen (self excluded/redacted)".into(),
                        vec![],
                        None,
                        fg.as_ref().map(|a| a.app_id.clone()),
                        fg.as_ref().map(|a| a.display_name.clone()),
                        None,
                        args,
                        false,
                        None,
                    )
                    .await
                    .map_err(|e| (RiskLevel::L2, e))?;
                let shot = self.actuator.screenshot(display_idx).await.map_err(|e| (RiskLevel::L2, e))?;
                let art_id = format!("art_{}", &Uuid::new_v4().simple().to_string()[..12]);
                let _ = self.artifacts.save_jpeg(&art_id, &shot.jpeg_bytes, None);
                let b64 = base64::engine::general_purpose::STANDARD.encode(&shot.jpeg_bytes);
                let content = vec![
                    json!({ "type": "text", "text": serde_json::to_string(&shot.metadata).unwrap_or_default() }),
                    json!({ "type": "image", "data": b64, "mimeType": "image/jpeg" }),
                ];
                Ok((RiskLevel::L2, gate, shot.metadata, content, Some(art_id)))
            }
            "gui_mouse" => {
                let action = req_str(args, "action").map_err(|e| (RiskLevel::L2, e))?;
                let x = args.get("x").and_then(|v| v.as_f64()).unwrap_or(500.0);
                let y = args.get("y").and_then(|v| v.as_f64()).unwrap_or(500.0);
                let to_x = args.get("to_x").and_then(|v| v.as_f64());
                let to_y = args.get("to_y").and_then(|v| v.as_f64());
                let delta = args.get("delta").and_then(|v| v.as_i64()).unwrap_or(3) as i32;
                let display_idx = args.get("display_index").and_then(|v| v.as_u64()).unwrap_or(0) as usize;

                let req_app = args
                    .get("expected_app_id")
                    .or_else(|| args.get("app_id"))
                    .and_then(|v| v.as_str());
                let fg = self.resolve_gui_target(snap, req_app, "input").await?;
                let gate = self
                    .enforce_gate(
                        caller,
                        ApprovalKind::GuiAction,
                        RiskLevel::L2,
                        tool,
                        format!("Mouse {action} ({x:.0}, {y:.0}) on {}", fg.display_name),
                        vec![],
                        None,
                        Some(fg.app_id.clone()),
                        Some(fg.display_name.clone()),
                        None,
                        args,
                        true,
                        None,
                    )
                    .await
                    .map_err(|e| (RiskLevel::L2, e))?;
                self.restore_focus_after_gate(&fg).await?;

                let cancel_key = format!("gui:{}:{}", fg.app_id, Uuid::new_v4().simple());
                let _tok = self.register_cancel(cancel_key.clone());
                let res = self.actuator.mouse(action, x, y, to_x, to_y, delta, display_idx).await;
                self.unregister_cancel(&cancel_key);
                let out = res.map_err(|e| (RiskLevel::L4, e))?;

                // Best-effort visual forensic artifact with click overlay.
                let art_id = format!("art_{}", &Uuid::new_v4().simple().to_string()[..12]);
                if let Ok(shot) = self.actuator.screenshot(display_idx).await {
                    let _ = self.artifacts.save_jpeg(
                        &art_id,
                        &shot.jpeg_bytes,
                        Some(ClickOverlay { x, y, to_x, to_y, action: action.to_string() }),
                    );
                }
                Ok((RiskLevel::L2, gate, json!({ "app_id": fg.app_id, "app_name": fg.display_name }), text_out(out), Some(art_id)))
            }
            "gui_keyboard" => {
                let action = req_str(args, "action").map_err(|e| (RiskLevel::L2, e))?;
                let req_app = args
                    .get("expected_app_id")
                    .or_else(|| args.get("app_id"))
                    .and_then(|v| v.as_str());
                let fg = self.resolve_gui_target(snap, req_app, "input").await?;
                if action == "hotkey" {
                    let keys: Vec<String> = serde_json::from_value(args.get("keys").cloned().unwrap_or(json!([])))
                        .map_err(|e| (RiskLevel::L2, CsError::invalid_args(e.to_string())))?;
                    if cs_actuator::is_escape_hotkey(&keys) {
                        return Err((RiskLevel::L4, CsError::hard_deny(format!("escape hotkey {:?} hard denied", keys))));
                    }
                    let gate = self
                        .enforce_gate(caller, ApprovalKind::GuiAction, RiskLevel::L2, tool, format!("Hotkey {:?} on {}", keys, fg.display_name), vec![], None, Some(fg.app_id.clone()), Some(fg.display_name.clone()), None, args, true, None)
                        .await
                        .map_err(|e| (RiskLevel::L2, e))?;
                    self.restore_focus_after_gate(&fg).await?;
                    let out = self.actuator.keyboard_hotkey(keys).await.map_err(|e| (RiskLevel::L2, e))?;
                    Ok((RiskLevel::L2, gate, json!({ "app_id": fg.app_id }), text_out(out), None))
                } else {
                    let text = req_str(args, "text").map_err(|e| (RiskLevel::L2, e))?;
                    let gate = self
                        .enforce_gate(caller, ApprovalKind::GuiAction, RiskLevel::L2, tool, format!("Type {} chars on {}", text.chars().count(), fg.display_name), vec![], None, Some(fg.app_id.clone()), Some(fg.display_name.clone()), None, args, true, None)
                        .await
                        .map_err(|e| (RiskLevel::L2, e))?;
                    self.restore_focus_after_gate(&fg).await?;
                    let out = self.actuator.keyboard_type(text).await.map_err(|e| (RiskLevel::L2, e))?;
                    Ok((RiskLevel::L2, gate, json!({ "app_id": fg.app_id }), text_out(out), None))
                }
            }
            "gui_clipboard" => {
                let action = req_str(args, "action").map_err(|e| (RiskLevel::L2, e))?;
                let gate = self
                    .enforce_gate(caller, ApprovalKind::Clipboard, RiskLevel::L2, tool, format!("Clipboard {action}"), vec![], None, None, None, None, args, false, None)
                    .await
                    .map_err(|e| (RiskLevel::L2, e))?;
                if action == "read" {
                    let txt = self.actuator.clipboard_read().await.map_err(|e| (RiskLevel::L2, e))?;
                    Ok((RiskLevel::L2, gate, json!({ "action": "read" }), text_out(json!({ "text": txt })), None))
                } else {
                    let txt = req_str(args, "text").map_err(|e| (RiskLevel::L2, e))?;
                    self.actuator.clipboard_write(txt).await.map_err(|e| (RiskLevel::L2, e))?;
                    Ok((RiskLevel::L2, gate, json!({ "action": "write" }), text_out(json!({ "ok": true, "chars": txt.chars().count() })), None))
                }
            }
            "gui_open_app" => {
                let app_id = req_str(args, "app_id").map_err(|e| (RiskLevel::L2, e))?;
                let url = args
                    .get("url")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let Some(u) = url {
                    if !u.starts_with("http://") && !u.starts_with("https://") {
                        return Err((
                            RiskLevel::L2,
                            CsError::invalid_args("url must start with http:// or https://"),
                        ));
                    }
                }
                if is_builtin_deny_app(app_id, app_id) {
                    return Err((RiskLevel::L4, CsError::hard_deny(format!("app '{app_id}' is hard denied"))));
                }
                let launch_name = snap
                    .find_app_permission(app_id)
                    .map(|p| p.display_name.clone())
                    .unwrap_or_else(|| app_id.to_string());
                snap.check_app_capability(app_id, &launch_name, "launch")
                    .map_err(|e| (RiskLevel::L2, e))?;
                let summary = match url {
                    Some(u) => format!("Open app {launch_name} ({u})"),
                    None => format!("Open app {launch_name}"),
                };
                let gate = self
                    .enforce_gate(caller, ApprovalKind::GuiAction, RiskLevel::L2, tool, summary, vec![], None, Some(app_id.to_string()), Some(launch_name.clone()), None, args, false, None)
                    .await
                    .map_err(|e| (RiskLevel::L2, e))?;
                let out = self.actuator.open_app(app_id, url).await.map_err(|e| (RiskLevel::L2, e))?;
                let target = match url {
                    Some(u) => json!({ "app_id": app_id, "url": u }),
                    None => json!({ "app_id": app_id }),
                };
                Ok((RiskLevel::L2, gate, target, text_out(out), None))
            }
            "app_list_authorized" => {
                let list = self.store.list_app_permissions();
                Ok((RiskLevel::L0, Some("readonly".into()), json!({}), text_out(serde_json::to_value(list).unwrap_or_default()), None))
            }
            "app_request_access" => {
                let app_id = req_str(args, "app_id").map_err(|e| (RiskLevel::L3, e))?;
                let reason = req_str(args, "reason").map_err(|e| (RiskLevel::L3, e))?;
                let caps_list: Vec<String> = serde_json::from_value(args.get("capabilities").cloned().unwrap_or(json!([])))
                    .map_err(|e| (RiskLevel::L3, CsError::invalid_args(e.to_string())))?;
                let req_permanent = args.get("permanent").and_then(|v| v.as_bool()).unwrap_or(false);
                let ttl_mins = args.get("ttl_minutes").and_then(|v| v.as_u64()).unwrap_or(30).clamp(1, 1440);
                if is_builtin_deny_app(app_id, app_id) {
                    return Err((RiskLevel::L4, CsError::hard_deny(format!("app '{app_id}' is in immutable self-protection deny list"))));
                }
                let rid = format!("ar_{}", &Uuid::new_v4().simple().to_string()[..10]);
                let svc = Arc::clone(self);
                let caller_id = caller.caller_id.clone();
                let app_id_bg = app_id.to_string();
                let reason_bg = reason.to_string();
                let rid_bg = rid.clone();
                self.access_requests.lock().unwrap().insert(rid.clone(), AccessRequestState { status: "pending".into(), detail: None, expires_at: None });
                let summary = if req_permanent {
                    format!("Authorize app {app_id_bg} (permanent)")
                } else {
                    format!("Authorize app {app_id_bg}")
                };
                let lifetime_line = if req_permanent {
                    "Requested lifetime: permanent".to_string()
                } else {
                    format!("Requested TTL: {ttl_mins}m")
                };
                let (item, rx) = self.approvals.create(
                    ApprovalKind::AppAccess,
                    RiskLevel::L3,
                    caller_id.clone(),
                    "app_request_access".into(),
                    summary,
                    vec![format!("Capabilities: {:?}", caps_list), format!("Reason: {reason_bg}"), lifetime_line],
                    None,
                    Some(app_id_bg.clone()),
                    Some(app_id_bg.clone()),
                    None,
                    None,
                    json!({ "app_id": app_id_bg, "reason": reason_bg, "ttl_minutes": ttl_mins, "permanent": req_permanent }),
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
                            let (lifetime, exp) = if is_permanent {
                                (GrantLifetime::Permanent, None)
                            } else {
                                let chosen_secs = r.ttl_seconds.unwrap_or(ttl_mins * 60).clamp(60, 86400 * 7);
                                (GrantLifetime::TemporaryTtl, Some(Utc::now() + Duration::seconds(chosen_secs as i64)))
                            };
                            match svc.store.upsert_app_permission(AppPermissionRecord {
                                app_id: app_id_bg.clone(),
                                display_name: app_id_bg,
                                team_or_signer: None,
                                capabilities: AppCapabilities::from_names(&caps_list),
                                lifetime,
                                expires_at: exp,
                                created_at: Utc::now(),
                                reason: Some(reason_bg),
                            }) {
                                Ok(_) => {
                                    map.insert(rid_bg, AccessRequestState {
                                        status: "approved".into(),
                                        detail: if exp.is_none() { Some("permanent".into()) } else { None },
                                        expires_at: exp.map(|t| t.to_rfc3339()),
                                    });
                                }
                                Err(e) => {
                                    map.insert(rid_bg, AccessRequestState { status: "denied".into(), detail: Some(e.message), expires_at: None });
                                }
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
                Ok((RiskLevel::L3, Some("pending".into()), json!({ "app_id": app_id }), text_out(json!({ "request_id": rid, "status": "pending" })), None))
            }
            "web_fetch" => {
                let url = req_str(args, "url").map_err(|e| (RiskLevel::L2, e))?;
                // Validate SSRF before approval so blocked URLs fail immediately at L4.
                cs_web::validate_public_http_url(url).map_err(|e| (RiskLevel::L4, e))?;
                let out = cs_web::web_fetch(url).await.map_err(|e| (RiskLevel::L2, e))?;
                Ok((RiskLevel::L1, Some("ssrf_guarded".into()), json!({ "url": url }), text_out(out), None))
            }
            "web_search" => {
                let query = req_str(args, "query").map_err(|e| (RiskLevel::L0, e))?;
                let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(8) as usize;
                let out = cs_web::web_search(query, limit).await.map_err(|e| (RiskLevel::L0, e))?;
                Ok((RiskLevel::L0, Some("readonly".into()), json!({ "query": query }), text_out(out), None))
            }
            _ => unreachable!(),
        }
    }
}
