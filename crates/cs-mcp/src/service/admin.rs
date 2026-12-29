use super::SandboxService;
use chrono::Utc;
use cs_audit::{
    ArtifactBundle, AuditChainVerifyReport, AuditEventInput, AuditFileInfo, AuditQuery,
    AuditQueryResult,
};
use cs_core::{
    builtin_deny_read_home_rel, builtin_deny_write_abs, builtin_deny_write_home_rel,
    builtin_deny_write_root_rel, AppPermissionRecord, ApprovalDecision, ApprovalHistoryItem,
    ApprovalItem, CallerRecord, CoreEvent, CsError, CsResult, EmergencyStopReport,
    InstalledAppInfo, OverviewState, PermissionMode, RevokeReport, RiskLevel, SelfCheckItem,
    SelfCheckReport, ToolDomain, WorkspaceRootsState,
};
use cs_plugins::{DiagnosticStep, PluginHealth, PluginSummary};
use cs_policy::ApprovalResolution;
use cs_sandbox::check_sandbox_available;
use serde_json::{json, Value};
use std::path::PathBuf;

impl SandboxService {
    pub fn get_overview(&self) -> OverviewState {
        let snap = self.store.snapshot.load();
        let trusted_host_callers: Vec<String> = self
            .store
            .list_callers()
            .into_iter()
            .filter(|c| !c.revoked && !c.frozen && c.shell_mode == cs_core::ShellMode::TrustedHost)
            .map(|c| c.name)
            .collect();
        OverviewState {
            version: env!("CARGO_PKG_VERSION").to_string(),
            bind_addr: snap.config.bind_addr.clone(),
            port: snap.config.port,
            paused: snap.paused,
            emergency_stopped: self.actuator.is_emergency_stopped(),
            permission_mode: snap.permission_mode,
            app_access_mode: snap.app_access_mode,
            locale: snap.settings.locale.clone(),
            theme: snap.settings.theme.clone(),
            sandbox_enabled: snap.config.sandbox_enabled,
            pending_approvals: self.approvals.list_pending().len(),
            active_leases: self.leases.list_active(),
            static_roots_count: snap.static_roots.len(),
            authorized_apps_count: self.store.list_app_permissions().len(),
            callers_count: self.store.list_callers().len(),
            trusted_host_callers,
            hud: self.leases.current_hud_state(self.actuator.is_emergency_stopped()),
        }
    }

    pub fn set_global_paused(&self, paused: bool) -> CsResult<()> {
        self.store.set_paused(paused)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "set_global_paused".into(),
            risk: Some(RiskLevel::L2),
            decision: if paused { "paused" } else { "resumed" }.into(),
            ..Default::default()
        });
        Ok(())
    }

    pub fn set_permission_mode(&self, mode: PermissionMode) -> CsResult<()> {
        self.store.set_permission_mode(mode)?;
        Ok(())
    }

    pub fn set_app_access_mode(&self, mode: cs_core::AppAccessMode) -> CsResult<()> {
        self.store.set_app_access_mode(mode)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "set_app_access_mode".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            args: json!({ "app_access_mode": mode }),
            ..Default::default()
        });
        self.emit(CoreEvent::SettingsChanged(self.store.get_app_settings()));
        Ok(())
    }

    pub fn get_app_settings(&self) -> cs_core::AppSettings {
        self.store.get_app_settings()
    }

    pub fn update_app_settings(&self, settings: cs_core::AppSettings) -> CsResult<cs_core::AppSettings> {
        let saved = self.store.update_app_settings(settings)?;
        self.emit(CoreEvent::SettingsChanged(saved.clone()));
        Ok(saved)
    }

    pub fn list_custom_deny_apps(&self) -> Vec<String> {
        self.store.list_custom_deny_apps()
    }

    pub fn update_custom_deny_apps(&self, app_ids: Vec<String>) -> CsResult<()> {
        self.store.update_custom_deny_apps(app_ids)?;
        Ok(())
    }

    pub fn trigger_emergency_stop(&self, source: &str) -> EmergencyStopReport {
        self.actuator.trigger_emergency_stop();
        let revoked_leases = self.leases.revoke_all();
        let denied_ids = self.approvals.deny_all("emergency_stop");
        for aid in denied_ids {
            self.emit(CoreEvent::ApprovalResolved {
                approval_id: aid,
                decision: "deny".into(),
                resolved_by: "emergency_stop".into(),
            });
        }
        let cancelled_tasks = if let Ok(mut map) = self.active_cancels.lock() {
            let n = map.len();
            for (_, tok) in map.drain() {
                tok.cancel();
            }
            n
        } else {
            0
        };
        let report = EmergencyStopReport {
            ts: Utc::now(),
            source: source.to_string(),
            revoked_leases,
            cancelled_tasks,
        };
        let _ = self.audit.log(AuditEventInput {
            caller: source.into(),
            domain: Some(ToolDomain::System),
            tool: "emergency_stop".into(),
            risk: Some(RiskLevel::L3),
            decision: "emergency_stop".into(),
            result: serde_json::to_value(&report).unwrap_or_default(),
            ..Default::default()
        });
        self.emit(CoreEvent::HudStateChanged(self.leases.current_hud_state(true)));
        self.emit(CoreEvent::EmergencyTriggered(report.clone()));
        report
    }

    pub fn reset_emergency_stop(&self) {
        self.actuator.reset_emergency_stop();
        self.emit(CoreEvent::HudStateChanged(self.leases.current_hud_state(false)));
    }

    pub fn run_self_check(&self) -> SelfCheckReport {
        let mut items = Vec::new();
        let sb = check_sandbox_available(self.store.config().sandbox_enabled);
        items.push(SelfCheckItem {
            name: "OS Sandbox".into(),
            ok: sb.is_ok(),
            detail: sb.unwrap_or_else(|e| e.to_string()),
        });
        let (screen, ax) = self.actuator.check_permissions();
        items.push(SelfCheckItem {
            name: "Screen Recording Permission".into(),
            ok: screen,
            detail: if screen { "Granted" } else { "Not granted" }.into(),
        });
        items.push(SelfCheckItem {
            name: "Accessibility Permission".into(),
            ok: ax,
            detail: if ax { "Granted" } else { "Not granted" }.into(),
        });
        let chain = self.audit.verify_chain();
        items.push(SelfCheckItem {
            name: "Audit Hash Chain".into(),
            ok: chain.ok,
            detail: if chain.ok {
                format!("OK ({} files, {} entries)", chain.files_checked, chain.entries_checked)
            } else {
                format!("Broken: {:?}", chain.reason)
            },
        });
        let all_ok = items.iter().all(|i| i.ok);
        SelfCheckReport {
            ok: all_ok,
            platform: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            items,
        }
    }

    pub fn list_pending_approvals(&self) -> Vec<ApprovalItem> {
        self.approvals.list_pending()
    }

    pub fn resolve_approval(
        &self,
        approval_id: &str,
        decision: ApprovalDecision,
        lease_minutes: Option<u64>,
        lease_max_steps: Option<u32>,
        ttl_seconds: Option<u64>,
        resolved_by: &str,
        input_verified_physical: bool,
    ) -> CsResult<ApprovalHistoryItem> {
        if !input_verified_physical {
            let _ = self.audit.log(AuditEventInput {
                caller: resolved_by.into(),
                domain: Some(ToolDomain::System),
                tool: "resolve_approval".into(),
                risk: Some(RiskLevel::L4),
                decision: "deny_synthetic_input".into(),
                args: json!({ "approval_id": approval_id }),
                ..Default::default()
            });
            return Err(CsError::self_protected(
                "synthetic input rejected on approval dialog",
            ));
        }
        let hist = self.approvals.resolve(
            approval_id,
            ApprovalResolution {
                decision,
                lease_minutes,
                lease_max_steps,
                ttl_seconds,
                resolved_by: resolved_by.to_string(),
                input_verified_physical,
            },
        )?;
        let _ = self.store.record_approval_history(&hist);
        self.emit(CoreEvent::ApprovalResolved {
            approval_id: approval_id.to_string(),
            decision: hist.decision.clone(),
            resolved_by: resolved_by.to_string(),
        });
        Ok(hist)
    }


    pub fn list_approval_history(&self, limit: usize, offset: usize) -> CsResult<Vec<ApprovalHistoryItem>> {
        self.store.list_approval_history(limit, offset)
    }

    pub fn list_installed_apps(&self) -> Vec<InstalledAppInfo> {
        cs_actuator::list_installed_apps()
    }

    pub fn list_app_permissions(&self) -> Vec<AppPermissionRecord> {
        self.store.list_app_permissions()
    }

    pub fn upsert_app_permission(&self, rec: AppPermissionRecord) -> CsResult<AppPermissionRecord> {
        let saved = self.store.upsert_app_permission(rec)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "upsert_app_permission".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "app_id": saved.app_id, "display_name": saved.display_name }),
            ..Default::default()
        });
        Ok(saved)
    }

    /// Millisecond-level hot revocation: updates ArcSwap snapshot, revokes leases, cancels tasks.
    pub fn revoke_app_permission(&self, app_id: &str) -> CsResult<RevokeReport> {
        self.store.remove_app_permission(app_id)?;
        let revoked_leases = self.leases.revoke_for_app(app_id);
        let cancelled_tasks = self.cancel_tasks_matching(app_id);
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "revoke_app_permission".into(),
            risk: Some(RiskLevel::L2),
            decision: "permission_revoked".into(),
            target: json!({ "app_id": app_id }),
            result: json!({ "revoked_leases": revoked_leases, "cancelled_tasks": cancelled_tasks }),
            ..Default::default()
        });
        self.emit(CoreEvent::PermissionRevoked {
            kind: "app".into(),
            target_id: app_id.to_string(),
            killed_tasks: cancelled_tasks,
        });
        self.emit(CoreEvent::HudStateChanged(
            self.leases.current_hud_state(self.actuator.is_emergency_stopped()),
        ));
        Ok(RevokeReport {
            target_id: app_id.to_string(),
            revoked_leases,
            cancelled_tasks,
        })
    }

    pub fn revoke_lease(&self, lease_id: &str) {
        self.leases.revoke_by_id(lease_id);
        self.emit(CoreEvent::HudStateChanged(
            self.leases.current_hud_state(self.actuator.is_emergency_stopped()),
        ));
    }

    pub fn list_workspace_roots(&self) -> WorkspaceRootsState {
        let snap = self.store.snapshot.load();
        let now = Utc::now();
        WorkspaceRootsState {
            static_roots: snap.static_roots.clone(),
            temp_grants: snap
                .temp_roots
                .iter()
                .filter(|g| g.expires_at > now)
                .cloned()
                .collect(),
            builtin_deny_read: builtin_deny_read_home_rel()
                .iter()
                .map(|s| format!("~/{s}"))
                .collect(),
            builtin_deny_write: builtin_deny_write_home_rel()
                .iter()
                .map(|s| format!("~/{s}"))
                .chain(builtin_deny_write_abs().iter().map(|s| s.to_string()))
                .chain(builtin_deny_write_root_rel().iter().map(|s| format!("<root>/{s}")))
                .collect(),
            custom_deny_read: snap
                .custom_deny_read
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
            custom_deny_write: snap
                .custom_deny_write
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect(),
        }
    }

    pub fn list_callers(&self) -> Vec<CallerRecord> {
        self.store.list_callers()
    }

    pub fn list_audit_files(&self) -> Vec<AuditFileInfo> {
        self.audit.list_files()
    }

    pub fn query_audit_logs(&self, q: &AuditQuery) -> CsResult<AuditQueryResult> {
        self.audit.query(q)
    }

    pub fn get_audit_artifact(&self, artifact_id: &str) -> CsResult<ArtifactBundle> {
        self.artifacts.load(artifact_id)
    }

    pub fn verify_audit_chain(&self) -> AuditChainVerifyReport {
        self.audit.verify_chain()
    }

    pub async fn list_plugins(&self) -> Vec<PluginSummary> {
        self.plugins.list_summaries().await
    }

    pub async fn toggle_plugin(&self, plugin_id: &str, enable: bool) -> CsResult<PluginHealth> {
        let port = self.store.config().port;
        let health = self.plugins.toggle(plugin_id, enable, port).await?;
        self.emit(CoreEvent::PluginStatusChanged {
            plugin_id: plugin_id.to_string(),
            health: serde_json::to_value(&health).unwrap_or_default(),
        });
        Ok(health)
    }

    pub async fn configure_plugin(&self, plugin_id: &str, config: Value) -> CsResult<PluginHealth> {
        let port = self.store.config().port;
        let health = self.plugins.configure(plugin_id, config, port).await?;
        self.emit(CoreEvent::PluginStatusChanged {
            plugin_id: plugin_id.to_string(),
            health: serde_json::to_value(&health).unwrap_or_default(),
        });
        Ok(health)
    }

    pub fn export_audit_bundle(&self, dest_path: &PathBuf, include_artifacts: bool) -> CsResult<()> {
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let files = self.audit.list_files();
        let verify = self.audit.verify_chain();
        let mut entries_total = Vec::new();
        for f in &files {
            let q = self.audit.query(&AuditQuery {
                file_name: Some(f.name.clone()),
                caller: None,
                domain: None,
                risk: None,
                decision: None,
                keyword: None,
                cursor_seq: None,
                limit: 500,
            })?;
            entries_total.push(json!({ "file": f.name, "size_bytes": f.size_bytes, "entries": q.entries }));
        }
        let bundle = json!({
            "exported_at": Utc::now().to_rfc3339(),
            "chain_verify": verify,
            "include_artifacts_requested": include_artifacts,
            "artifacts_dir": if include_artifacts { Some(self.artifacts.root_dir().to_string_lossy().into_owned()) } else { None },
            "files": entries_total,
        });
        std::fs::write(dest_path, serde_json::to_vec_pretty(&bundle)?)?;
        Ok(())
    }

    pub async fn diagnose_plugin(&self, plugin_id: &str) -> CsResult<Vec<DiagnosticStep>> {
        self.plugins.diagnose(plugin_id, self.store.config().port).await
    }

    pub fn generate_mcp_client_snippet(&self, endpoint: &str, client_kind: &str) -> String {
        match client_kind {
            "claude" | "cursor" => serde_json::to_string_pretty(&json!({
                "mcpServers": {
                    "computer-sandbox": {
                        "url": endpoint,
                        "headers": {
                            "Authorization": "Bearer <YOUR_CALLER_TOKEN>"
                        }
                    }
                }
            }))
            .unwrap_or_default(),
            "muse" => serde_json::to_string_pretty(&json!({
                "type": "streamable-http",
                "url": endpoint,
                "auth": { "type": "bearer", "token_env": "CSMCP_TOKEN" }
            }))
            .unwrap_or_default(),
            _ => format!("POST {endpoint}\nAuthorization: Bearer <YOUR_CALLER_TOKEN>"),
        }
    }

}
