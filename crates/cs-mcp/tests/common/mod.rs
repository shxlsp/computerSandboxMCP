#![allow(dead_code)]

pub mod fake_desktop;

use chrono::{Duration, Utc};
use cs_audit::{AuditEntry, AuditQuery};
use cs_core::{
    AppCapabilities, AppPermissionRecord, ApprovalDecision, ApprovalItem, CallerRecord, CoreConfig,
    CoreEvent, GrantLifetime, PermissionMode, RiskLevel, ToolDomain,
};
use cs_mcp::{build_router, SandboxService};
use fake_desktop::FakeDesktop;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct ApproverReply {
    pub decision: ApprovalDecision,
    pub lease_minutes: Option<u64>,
    pub lease_max_steps: Option<u32>,
    pub ttl_seconds: Option<u64>,
}

impl ApproverReply {
    pub fn allow_once() -> Self {
        Self {
            decision: ApprovalDecision::AllowOnce,
            lease_minutes: None,
            lease_max_steps: None,
            ttl_seconds: None,
        }
    }

    pub fn allow_lease(minutes: u64, max_steps: u32) -> Self {
        Self {
            decision: ApprovalDecision::AllowLease,
            lease_minutes: Some(minutes),
            lease_max_steps: Some(max_steps),
            ttl_seconds: None,
        }
    }

    pub fn approve_ttl(ttl_seconds: u64) -> Self {
        Self {
            decision: ApprovalDecision::ApproveTtl,
            lease_minutes: None,
            lease_max_steps: None,
            ttl_seconds: Some(ttl_seconds),
        }
    }

    pub fn deny() -> Self {
        Self {
            decision: ApprovalDecision::Deny,
            lease_minutes: None,
            lease_max_steps: None,
            ttl_seconds: None,
        }
    }
}

pub struct Env {
    pub dir: TempDir,
    pub data_dir: PathBuf,
    pub trash_dir: PathBuf,
    pub root: PathBuf,
    pub svc: Arc<SandboxService>,
    pub url: String,
    pub caller: CallerRecord,
    pub token: String,
    pub desktop: Arc<FakeDesktop>,
    pub client: reqwest::Client,
    call_count: AtomicUsize,
    audit_start_seq: u64,
    secrets: Mutex<Vec<String>>,
    observed_l3_lease_violations: Mutex<Vec<String>>,
    rpc_seq: AtomicUsize,
}

impl Env {
    pub async fn new() -> Self {
        Self::with_config(|_| {}).await
    }

    pub async fn with_config<F: FnOnce(&mut CoreConfig)>(customize: F) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("proj");
        let data_dir = dir.path().join("data");
        let trash_dir = dir.path().join("trash");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&trash_dir).unwrap();

        let mut cfg = CoreConfig {
            data_dir: data_dir.clone(),
            trash_dir: trash_dir.clone(),
            sandbox_enabled: cfg!(target_os = "macos"),
            default_delay_secs: 0,
            approval_timeout_secs: 5,
            approval_timeout_auto_approve: false,
            deletion_confirm_timeout_secs: 5,
            deletion_timeout_auto_approve: false,
            ..CoreConfig::default()
        };
        customize(&mut cfg);

        let desktop = Arc::new(FakeDesktop::new());
        let svc = SandboxService::open_with_backend(cfg, desktop.clone()).unwrap();
        svc.set_permission_mode(PermissionMode::Standard).unwrap();
        svc.store.add_static_root(&root).unwrap();

        let (caller, token) = svc
            .store
            .create_caller(
                "e2e-agent",
                "default",
                vec![ToolDomain::Fs, ToolDomain::Cli, ToolDomain::Gui, ToolDomain::Web],
            )
            .unwrap();

        let url = spawn_server(Arc::clone(&svc)).await;
        let audit_start_seq = latest_audit_seq(&svc);

        Self {
            dir,
            data_dir,
            trash_dir,
            root,
            svc,
            url,
            caller,
            token,
            desktop,
            client: reqwest::Client::new(),
            call_count: AtomicUsize::new(0),
            audit_start_seq,
            secrets: Mutex::new(Vec::new()),
            observed_l3_lease_violations: Mutex::new(Vec::new()),
            rpc_seq: AtomicUsize::new(1),
        }
    }

    pub fn create_caller(&self, name: &str, domains: Vec<ToolDomain>) -> (CallerRecord, String) {
        self.svc
            .store
            .create_caller(name, "default", domains)
            .unwrap()
    }

    pub fn grant_app(&self, app_id: &str, name: &str, caps: &[&str], ttl_secs: Option<i64>) {
        let cap_vec: Vec<String> = caps.iter().map(|s| s.to_string()).collect();
        let (lifetime, expires_at) = match ttl_secs {
            Some(s) => (GrantLifetime::TemporaryTtl, Some(Utc::now() + Duration::seconds(s))),
            None => (GrantLifetime::Permanent, None),
        };
        self.svc
            .upsert_app_permission(AppPermissionRecord {
                app_id: app_id.into(),
                display_name: name.into(),
                team_or_signer: None,
                capabilities: AppCapabilities::from_names(&cap_vec),
                lifetime,
                expires_at,
                created_at: Utc::now(),
                reason: Some("e2e fixture".into()),
            })
            .unwrap();
    }

    pub fn track_secret(&self, secret: impl Into<String>) {
        self.secrets.lock().unwrap().push(secret.into());
    }

    pub async fn call(&self, tool: &str, args: Value) -> Value {
        self.call_as(&self.token, tool, args).await
    }

    pub fn spawn_call(&self, tool: &'static str, args: Value) -> JoinHandle<Value> {
        let (client, url, token) = (self.client.clone(), self.url.clone(), self.token.clone());
        let id = self.rpc_seq.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            client
                .post(&url)
                .bearer_auth(&token)
                .json(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": tool, "arguments": args } }))
                .send().await.unwrap().json::<Value>().await.unwrap()
        })
    }

    pub async fn call_as(&self, token: &str, tool: &str, args: Value) -> Value {
        let id = self.rpc_seq.fetch_add(1, Ordering::SeqCst);
        let resp = self
            .client
            .post(&self.url)
            .bearer_auth(token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }))
            .send()
            .await
            .expect("http tools/call failed");
        let status = resp.status();
        assert_eq!(status.as_u16(), 200, "unexpected HTTP {status} calling {tool}");
        self.call_count.fetch_add(1, Ordering::SeqCst);
        resp.json().await.expect("parse jsonrpc reply")
    }

    pub async fn call_raw_http(
        &self,
        token: Option<&str>,
        origin: Option<&str>,
        method: &str,
        params: Value,
    ) -> reqwest::Response {
        let id = self.rpc_seq.fetch_add(1, Ordering::SeqCst);
        let mut req = self.client.post(&self.url).json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));
        if let Some(t) = token {
            req = req.bearer_auth(t);
        }
        if let Some(o) = origin {
            req = req.header("Origin", o);
        }
        req.send().await.expect("raw http failed")
    }

    pub fn is_error(reply: &Value) -> bool {
        reply["result"]["isError"].as_bool().unwrap_or(true)
    }

    pub fn parse_json(reply: &Value) -> Value {
        let txt = reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("{}");
        serde_json::from_str(txt).unwrap_or_else(|_| json!({ "raw": txt }))
    }

    pub fn error_code(reply: &Value) -> String {
        Self::parse_json(reply)["error_code"]
            .as_str()
            .unwrap_or("")
            .to_string()
    }

    pub async fn poll_status(&self, tool: &str, request_id: &str) -> Value {
        let reply = self.call(tool, json!({ "request_id": request_id })).await;
        assert!(!Self::is_error(&reply), "poll failed: {reply}");
        Self::parse_json(&reply)
    }

    pub async fn wait_request_settled(&self, tool: &str, request_id: &str) -> Value {
        for _ in 0..80 {
            let st = self.poll_status(tool, request_id).await;
            if st["status"] != "pending" {
                return st;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("request {request_id} did not settle in time");
    }

    /// Spawn a background approver that subscribes to `ApprovalCreated` events.
    /// Returns `Some(ApproverReply)` to resolve physically (`input_verified_physical = true`),
    /// or `None` to leave the item pending (e.g. for timeout tests).
    pub fn spawn_approver<F>(&self, mut decide: F) -> JoinHandle<Vec<ApprovalItem>>
    where
        F: FnMut(&ApprovalItem) -> Option<ApproverReply> + Send + 'static,
    {
        let svc = Arc::clone(&self.svc);
        let mut rx = svc.subscribe_events();
        tokio::spawn(async move {
            let mut seen = Vec::new();
            while let Ok(ev) = rx.recv().await {
                if let CoreEvent::ApprovalCreated(item) = ev {
                    if item.risk == RiskLevel::L3 && item.allow_lease {
                        panic!("L3 approval {} must have allow_lease=false", item.approval_id);
                    }
                    seen.push(item.clone());
                    if let Some(reply) = decide(&item) {
                        let _ = svc.resolve_approval(
                            &item.approval_id,
                            reply.decision,
                            reply.lease_minutes,
                            reply.lease_max_steps,
                            reply.ttl_seconds,
                            "e2e_physical",
                            true,
                        );
                    }
                }
            }
            seen
        })
    }

    pub async fn wait_pending(&self, expected: usize) -> Vec<ApprovalItem> {
        for _ in 0..100 {
            let list = self.svc.list_pending_approvals();
            if list.len() >= expected {
                return list;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        self.svc.list_pending_approvals()
    }

    pub fn audit_since(&self, min_seq: u64) -> Vec<AuditEntry> {
        let q = self
            .svc
            .query_audit_logs(&AuditQuery {
                file_name: None,
                caller: None,
                domain: None,
                risk: None,
                decision: None,
                keyword: None,
                cursor_seq: None,
                limit: 500,
            })
            .unwrap();
        let mut entries: Vec<AuditEntry> = q
            .entries
            .into_iter()
            .filter(|e| e.seq > min_seq)
            .collect();
        entries.sort_by_key(|e| e.seq);
        entries
    }

    pub fn raw_audit_since_lines(&self, min_seq: u64) -> Vec<String> {
        self.audit_since(min_seq)
            .into_iter()
            .map(|e| serde_json::to_string(&e).unwrap())
            .collect()
    }

    pub fn latest_audit_seq(&self) -> u64 {
        latest_audit_seq(&self.svc)
    }

    pub async fn restart_service(&self) -> Arc<SandboxService> {
        let cfg = self.svc.store.config().clone();
        SandboxService::open_with_backend(cfg, self.desktop.clone()).unwrap()
    }

    pub fn assert_invariants(&self) {
        // 1. Audit hash chain intact.
        let report = self.svc.verify_audit_chain();
        assert!(report.ok, "audit hash chain broken: {:?}", report);

        // 2. Every tools/call produced exactly 1 audit entry (excluding admin/system tools).
        let new_entries = self.audit_since(self.audit_start_seq);
        let tool_entries: Vec<&AuditEntry> = new_entries
            .iter()
            .filter(|e| {
                !matches!(
                    e.tool.as_str(),
                    "service_start"
                        | "set_global_paused"
                        | "set_app_access_mode"
                        | "set_caller_shell_mode"
                        | "upsert_app_permission"
                        | "revoke_app_permission"
                        | "upsert_shell_rule"
                        | "set_shell_rule_enabled"
                        | "set_all_shell_rules_approval_mode"
                        | "delete_shell_rule"
                        | "import_shell_rules"
                        | "resolve_approval"
                        | "emergency_stop"
                        | "auth"
                )
            })
            .collect();
        let expected_calls = self.call_count.load(Ordering::SeqCst);
        assert_eq!(
            tool_entries.len(),
            expected_calls,
            "audit entry count ({}) != tools/call count ({expected_calls}); tools={:?}",
            tool_entries.len(),
            tool_entries.iter().map(|e| &e.tool).collect::<Vec<_>>()
        );

        // 3. No raw bearer token or registered secrets in new audit entries.
        let joined = new_entries
            .iter()
            .map(|e| serde_json::to_string(e).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            !joined.contains(&self.token),
            "raw bearer token leaked into audit log!"
        );
        for sec in self.secrets.lock().unwrap().iter() {
            assert!(
                !joined.contains(sec.as_str()),
                "secret '{sec}' leaked into audit log!"
            );
        }

        // 4. L3 approvals never carry allow_lease=true.
        for item in self.svc.list_pending_approvals() {
            if item.risk == RiskLevel::L3 {
                assert!(
                    !item.allow_lease,
                    "pending L3 approval {} has allow_lease=true",
                    item.approval_id
                );
            }
        }
        assert!(
            self.observed_l3_lease_violations.lock().unwrap().is_empty(),
            "observed L3 approval with allow_lease=true"
        );
    }

    pub fn assert_only_desktop_apps(&self, allowed: &[&str]) {
        for ev in self.desktop.events() {
            if let Some(ref aid) = ev.target_app_id {
                let ok = allowed.iter().any(|a| a.eq_ignore_ascii_case(aid));
                assert!(
                    ok,
                    "unexpected desktop event {:?} targeting unauthorized app '{aid}'",
                    ev.event
                );
            }
        }
    }
}

pub async fn spawn_server(svc: Arc<SandboxService>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = build_router(svc);
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    format!("http://{addr}/mcp")
}

fn latest_audit_seq(svc: &SandboxService) -> u64 {
    svc.query_audit_logs(&AuditQuery {
        file_name: None,
        caller: None,
        domain: None,
        risk: None,
        decision: None,
        keyword: None,
        cursor_seq: None,
        limit: 1,
    })
    .ok()
    .and_then(|r| r.entries.first().map(|e| e.seq))
    .unwrap_or(0)
}
