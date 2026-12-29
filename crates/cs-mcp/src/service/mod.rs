mod admin;
mod admin_shell;
mod dispatch;
mod gate;
mod tools_fs;
mod tools_gui_web;
mod tools_shell;
mod tools_shell_req;

use cs_actuator::Actuator;
use cs_audit::{summarize_typed_text, ArtifactStore, AuditEventInput, RollingAuditLogger};
use cs_core::{CoreConfig, CoreEvent, CsError, CsResult, RiskLevel, StateStore, ToolDomain, CallerRecord};
use cs_plugins::{PluginManager, TailscalePlugin};
use cs_policy::{ApprovalBroker, LeaseManager};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub(super) type ToolDispatchResult = Result<(RiskLevel, Option<String>, Value, Vec<Value>, Option<String>), (RiskLevel, CsError)>;

#[derive(Clone, Debug)]
pub(super) struct AccessRequestState {
    status: String,
    detail: Option<String>,
    expires_at: Option<String>,
}

/// Unified Core + MCP orchestration service shared by HTTP server, Stdio bridge, `cs-ctl`, and Tauri UI.
pub struct SandboxService {
    pub store: Arc<StateStore>,
    pub audit: Arc<RollingAuditLogger>,
    pub artifacts: Arc<ArtifactStore>,
    pub leases: Arc<LeaseManager>,
    pub approvals: Arc<ApprovalBroker>,
    pub actuator: Arc<Actuator>,
    pub plugins: Arc<PluginManager>,
    pub(super) events_tx: broadcast::Sender<CoreEvent>,
    pub(super) access_requests: Mutex<HashMap<String, AccessRequestState>>,
    pub(super) active_cancels: Mutex<HashMap<String, CancellationToken>>,
}

impl SandboxService {
    pub fn open(config: CoreConfig) -> CsResult<Arc<Self>> {
        Self::open_with_backend(config, Arc::new(cs_actuator::NativeDesktopBackend))
    }

    pub fn open_with_backend(
        config: CoreConfig,
        backend: Arc<dyn cs_actuator::DesktopBackend>,
    ) -> CsResult<Arc<Self>> {
        let store = StateStore::open(config.clone())?;
        let audit_dir = config.data_dir.join("audit");
        let audit = RollingAuditLogger::open(
            audit_dir.clone(),
            config.audit_max_file_bytes,
            config.audit_max_files,
        )?;
        let artifacts = Arc::new(ArtifactStore::new(
            audit_dir.join("artifacts"),
            config.artifact_max_bytes,
            config.artifact_max_days,
        )?);
        let mut pm = PluginManager::new();
        pm.register(Arc::new(TailscalePlugin::new()));

        let (events_tx, _) = broadcast::channel(256);
        let svc = Arc::new(Self {
            store,
            audit,
            artifacts,
            leases: LeaseManager::new(),
            approvals: ApprovalBroker::new(),
            actuator: Arc::new(Actuator::with_backend(backend)),
            plugins: Arc::new(pm),
            events_tx,
            access_requests: Mutex::new(HashMap::new()),
            active_cancels: Mutex::new(HashMap::new()),
        });
        let _ = svc.audit.log(AuditEventInput {
            trace_id: "boot".into(),
            caller: "system".into(),
            peer: "local".into(),
            domain: Some(ToolDomain::System),
            tool: "service_start".into(),
            risk: Some(RiskLevel::L0),
            decision: "start".into(),
            args: json!({ "bind": config.bind_addr, "port": config.port, "sandbox": config.sandbox_enabled }),
            result: json!({ "ok": true }),
            ..Default::default()
        });
        Ok(svc)
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<CoreEvent> {
        self.events_tx.subscribe()
    }

    pub(super) fn emit(&self, ev: CoreEvent) {
        let _ = self.events_tx.send(ev);
    }


    pub(super) fn cancel_tasks_matching(&self, needle: &str) -> usize {
        let Ok(mut map) = self.active_cancels.lock() else {
            return 0;
        };
        let keys: Vec<String> = map
            .keys()
            .filter(|k| k.contains(needle))
            .cloned()
            .collect();
        for k in &keys {
            if let Some(tok) = map.remove(k) {
                tok.cancel();
            }
        }
        keys.len()
    }

    pub(super) fn register_cancel(&self, key: String) -> CancellationToken {
        let tok = CancellationToken::new();
        if let Ok(mut map) = self.active_cancels.lock() {
            map.insert(key, tok.clone());
        }
        tok
    }

    pub(super) fn unregister_cancel(&self, key: &str) {
        if let Ok(mut map) = self.active_cancels.lock() {
            map.remove(key);
        }
    }


    // ------------------------------------------------------------------ MCP Tool Dispatch

    /// Single audited entry point for all 25 MCP tools (HTTP and Stdio both route here).
    pub async fn call_tool(
        self: &Arc<Self>,
        caller: &CallerRecord,
        peer: &str,
        tool_name: &str,
        args: &Value,
    ) -> Value {
        let start = Instant::now();
        let trace_id = format!("tr_{}", &Uuid::new_v4().simple().to_string()[..10]);
        let snap = self.store.snapshot.load_full();

        if snap.paused {
            return self.audit_and_error(
                &trace_id,
                caller,
                peer,
                ToolDomain::System,
                tool_name,
                RiskLevel::L0,
                args,
                CsError::hard_deny("Computer Sandbox MCP is globally paused by user"),
                start,
            );
        }
        if self.actuator.is_emergency_stopped() {
            return self.audit_and_error(
                &trace_id,
                caller,
                peer,
                ToolDomain::System,
                tool_name,
                RiskLevel::L0,
                args,
                CsError::emergency("emergency stop is active; reset locally before resuming"),
                start,
            );
        }

        let domain = match tool_name {
            t if t.starts_with("fs_") || t.starts_with("workspace_") => ToolDomain::Fs,
            t if t.starts_with("shell_") => ToolDomain::Cli,
            t if t.starts_with("gui_") || t.starts_with("app_") => ToolDomain::Gui,
            t if t.starts_with("web_") => ToolDomain::Web,
            _ => ToolDomain::System,
        };

        if domain != ToolDomain::System && !caller.allowed_domains.contains(&domain) {
            return self.audit_and_error(
                &trace_id,
                caller,
                peer,
                domain,
                tool_name,
                RiskLevel::L4,
                args,
                CsError::hard_deny(format!("caller '{}' lacks permission for domain {:?}", caller.caller_id, domain)),
                start,
            );
        }

        let res = self
            .dispatch_inner(&trace_id, caller, peer, domain, tool_name, args, &snap)
            .await;

        match res {
            Ok((risk, gate, target, content, artifact_id)) => {
                let entry = self.audit.log(AuditEventInput {
                    trace_id,
                    caller: caller.caller_id.clone(),
                    peer: peer.to_string(),
                    domain: Some(domain),
                    tool: tool_name.to_string(),
                    risk: Some(risk),
                    decision: "allow".into(),
                    gate,
                    target,
                    args: sanitize_audit_args(tool_name, args),
                    result: json!({ "ok": true, "duration_ms": start.elapsed().as_millis() as u64 }),
                    artifact_id,
                });
                if let Ok(e) = entry {
                    self.emit(CoreEvent::AuditAppended(serde_json::to_value(e).unwrap_or_default()));
                }
                self.store.touch_caller_seen(&caller.caller_id);
                json!({ "content": content, "isError": false })
            }
            Err((risk, err)) => self.audit_and_error(
                &trace_id,
                caller,
                peer,
                domain,
                tool_name,
                risk,
                args,
                err,
                start,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_and_error(
        &self,
        trace_id: &str,
        caller: &CallerRecord,
        peer: &str,
        domain: ToolDomain,
        tool_name: &str,
        risk: RiskLevel,
        args: &Value,
        err: CsError,
        start: Instant,
    ) -> Value {
        let entry = self.audit.log(AuditEventInput {
            trace_id: trace_id.to_string(),
            caller: caller.caller_id.clone(),
            peer: peer.to_string(),
            domain: Some(domain),
            tool: tool_name.to_string(),
            risk: Some(risk),
            decision: "deny".into(),
            target: json!({}),
            args: sanitize_audit_args(tool_name, args),
            result: json!({
                "ok": false,
                "error_code": err.code.as_str(),
                "error": err.message,
                "duration_ms": start.elapsed().as_millis() as u64
            }),
            ..Default::default()
        });
        if let Ok(e) = entry {
            self.emit(CoreEvent::AuditAppended(serde_json::to_value(e).unwrap_or_default()));
        }
        json!({
            "content": [{ "type": "text", "text": json!({ "error_code": err.code.as_str(), "message": err.message }).to_string() }],
            "isError": true
        })
    }
}

pub(super) fn req_str<'a>(args: &'a Value, key: &str) -> CsResult<&'a str> {
    args.get(key)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CsError::invalid_args(format!("missing required string parameter '{key}'")))
}

pub(super) fn sanitize_audit_args(tool: &str, args: &Value) -> Value {
    if tool == "gui_keyboard" {
        if let Some(txt) = args.get("text").and_then(|v| v.as_str()) {
            let mut obj = args.clone();
            if let Some(map) = obj.as_object_mut() {
                map.insert("text".into(), summarize_typed_text(txt));
            }
            return obj;
        }
    }
    if tool == "fs_write" {
        if let Some(content) = args.get("content").and_then(|v| v.as_str()) {
            let mut obj = args.clone();
            if let Some(map) = obj.as_object_mut() {
                map.insert("content".into(), json!({ "bytes": content.len() }));
            }
            return obj;
        }
    }
    args.clone()
}
