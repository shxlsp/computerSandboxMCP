use chrono::Utc;
use cs_core::{
    ApprovalDecision, ApprovalKind, CoreConfig, GrantLifetime, PermissionMode, RiskLevel,
    ShellAllowlistRule, ShellApprovalMode, ShellMode, ShellNetworkMode, ToolDomain,
};
use cs_mcp::SandboxService;
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::tempdir;

fn parse_tool_json(res: &Value) -> Value {
    let txt = res["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(txt).unwrap()
}

#[tokio::test]
async fn trusted_host_blocks_data_dir_and_forces_l4_timeout_deny() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&proj).unwrap();

    let cfg = CoreConfig {
        data_dir: data_dir.clone(),
        approval_timeout_secs: 5,
        approval_timeout_auto_approve: true, // Must STILL auto-deny for trusted_host L4!
        sandbox_enabled: cfg!(target_os = "macos"),
        ..CoreConfig::default()
    };
    let svc = SandboxService::open(cfg).unwrap();
    svc.store.add_static_root(&proj).unwrap();
    let (caller, _) = svc
        .store
        .create_caller("TrustedAgent", "default", vec![ToolDomain::Fs, ToolDomain::Cli])
        .unwrap();
    svc.set_caller_shell_mode(&caller.caller_id, ShellMode::TrustedHost)
        .unwrap();
    assert_eq!(svc.get_overview().trusted_host_callers, vec!["TrustedAgent"]);

    // 1. Self-protection rejects references to gateway data_dir immediately.
    let self_res = svc
        .call_tool(
            &caller,
            "local",
            "shell_exec",
            &json!({ "command": format!("cat '{}'/state.db", data_dir.display()) }),
        )
        .await;
    assert_eq!(self_res["isError"], true);
    let err = parse_tool_json(&self_res);
    assert_eq!(err["error_code"], "SELF_PROTECTED");

    // 2. shell_request_allowlist rejects trusted_host callers.
    let req_res = svc
        .call_tool(
            &caller,
            "local",
            "shell_request_allowlist",
            &json!({ "reason": "test", "cwd": proj, "program": "echo" }),
        )
        .await;
    assert_eq!(req_res["isError"], true);

    // 3. Catastrophic L4 command forces L4 approval card and auto-denies on timeout.
    let svc_bg = Arc::clone(&svc);
    let caller_bg = caller.clone();
    let task = tokio::spawn(async move {
        svc_bg
            .call_tool(
                &caller_bg,
                "local",
                "shell_exec",
                &json!({ "command": "git push --force origin main" }),
            )
            .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let pending = svc.list_pending_approvals();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].risk, RiskLevel::L4);
    assert_eq!(pending[0].kind, ApprovalKind::ShellExec);

    let out = task.await.unwrap();
    assert_eq!(out["isError"], true);
    let err = parse_tool_json(&out);
    assert_eq!(err["error_code"], "APPROVAL_TIMEOUT");
}

#[tokio::test]
async fn shell_request_allowlist_validates_and_approves_scoped_rule() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        approval_timeout_secs: 5,
        approval_timeout_auto_approve: true, // Must STILL auto-deny!
        sandbox_enabled: cfg!(target_os = "macos"),
        ..CoreConfig::default()
    };
    let svc = SandboxService::open(cfg).unwrap();
    svc.set_permission_mode(PermissionMode::Standard).unwrap();
    svc.store.add_static_root(&proj).unwrap();
    let (caller, _) = svc
        .store
        .create_caller("SandboxedAgent", "default", vec![ToolDomain::Fs, ToolDomain::Cli])
        .unwrap();

    // Reject dangerous program
    let bad_bin = svc
        .call_tool(
            &caller,
            "local",
            "shell_request_allowlist",
            &json!({ "reason": "x", "cwd": proj, "program": "sudo" }),
        )
        .await;
    assert_eq!(bad_bin["isError"], true);

    // Reject sensitive path
    let bad_path = svc
        .call_tool(
            &caller,
            "local",
            "shell_request_allowlist",
            &json!({
                "reason": "x",
                "cwd": proj,
                "program": "node",
                "extra_read_paths": ["~/.ssh"]
            }),
        )
        .await;
    assert_eq!(bad_path["isError"], true);

    // Valid request returns pending and creates ShellAllowlist L3 card
    let req_res = svc
        .call_tool(
            &caller,
            "local",
            "shell_request_allowlist",
            &json!({
                "reason": "read browser profile",
                "description": "Portal ops",
                "cwd": proj,
                "program": "echo",
                "argv_prefix": ["ok"],
                "network_mode": "none",
                "permanent": true
            }),
        )
        .await;
    assert_eq!(req_res["isError"], false);
    let rid = parse_tool_json(&req_res)["request_id"]
        .as_str()
        .unwrap()
        .to_string();

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let pending = svc.list_pending_approvals();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kind, ApprovalKind::ShellAllowlist);
    assert_eq!(pending[0].risk, RiskLevel::L3);

    svc.resolve_approval(
        &pending[0].approval_id,
        ApprovalDecision::ApproveTtl,
        None,
        None,
        Some(0),
        "ui_local",
        true,
    )
    .unwrap();

    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let poll = svc
        .call_tool(
            &caller,
            "local",
            "shell_get_allowlist_request",
            &json!({ "request_id": rid }),
        )
        .await;
    assert_eq!(poll["isError"], false);
    let pjson = parse_tool_json(&poll);
    assert_eq!(pjson["status"], "approved");
    let rule_id = pjson["rule_id"].as_str().unwrap();

    let saved = svc
        .list_shell_rules()
        .into_iter()
        .find(|r| r.rule_id == rule_id)
        .unwrap();
    // Forced caller binding + default auto approval mode
    assert_eq!(saved.caller_ids, vec![caller.caller_id.clone()]);
    assert_eq!(saved.approval_mode, ShellApprovalMode::Auto);
    assert_eq!(saved.lifetime, GrantLifetime::Permanent);

    // shell_list_allowlist sees the rule
    let list_res = svc
        .call_tool(&caller, "local", "shell_list_allowlist", &json!({}))
        .await;
    assert_eq!(list_res["isError"], false);
    let ljson = parse_tool_json(&list_res);
    assert_eq!(ljson["shell_mode"], "sandboxed");
    assert_eq!(ljson["rules"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn allowlist_enforces_clean_git_files_and_lease_reuse() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("repo");
    std::fs::create_dir_all(&proj).unwrap();
    let script = proj.join("run.sh");
    std::fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();

    // Init git repo and commit run.sh
    let run_git = |args: &[&str]| {
        let st = std::process::Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(args)
            .output()
            .unwrap();
        assert!(st.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&st.stderr));
    };
    run_git(&["init"]);
    run_git(&["config", "user.email", "t@example.com"]);
    run_git(&["config", "user.name", "Test"]);
    run_git(&["add", "run.sh"]);
    run_git(&["commit", "-m", "init"]);

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        approval_timeout_secs: 5,
        sandbox_enabled: cfg!(target_os = "macos"),
        ..CoreConfig::default()
    };
    let svc = SandboxService::open(cfg).unwrap();
    svc.store.add_static_root(&proj).unwrap();
    let (caller, _) = svc
        .store
        .create_caller("LeaseAgent", "default", vec![ToolDomain::Fs, ToolDomain::Cli])
        .unwrap();

    svc.upsert_shell_rule(ShellAllowlistRule {
        rule_id: "sr_git_guard".into(),
        description: "Guarded script".into(),
        caller_ids: vec![caller.caller_id.clone()],
        cwd: proj.to_string_lossy().into_owned(),
        program: "sh".into(),
        argv_prefix: vec!["run.sh".into()],
        argv_next_enum: vec![],
        allow_extra_args: false,
        extra_read_paths: vec![],
        allow_keychain_read: false,
        network_mode: ShellNetworkMode::None,
        allowed_domains: vec![],
        allow_rfc1918: false,
        approval_mode: ShellApprovalMode::L3WithLease,
        require_clean_git_files: vec!["run.sh".into()],
        enabled: true,
        lifetime: GrantLifetime::Permanent,
        expires_at: None,
        reason: None,
        created_at: Utc::now(),
    })
    .unwrap();

    // Dirty file must be rejected before approval popup.
    std::fs::write(&script, "#!/bin/sh\necho poisoned\n").unwrap();
    let dirty = svc
        .call_tool(
            &caller,
            "local",
            "shell_exec",
            &json!({ "argv": ["sh", "run.sh"], "cwd": proj }),
        )
        .await;
    assert_eq!(dirty["isError"], true);
    assert!(svc.list_pending_approvals().is_empty());

    // Restore clean state -> first call asks approval and grants lease.
    std::fs::write(&script, "#!/bin/sh\necho ok\n").unwrap();
    let svc_bg = Arc::clone(&svc);
    let caller_bg = caller.clone();
    let proj_bg = proj.clone();
    let task = tokio::spawn(async move {
        svc_bg
            .call_tool(
                &caller_bg,
                "local",
                "shell_exec",
                &json!({ "argv": ["sh", "run.sh"], "cwd": proj_bg }),
            )
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    let pending = svc.list_pending_approvals();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].allow_lease);
    svc.resolve_approval(
        &pending[0].approval_id,
        ApprovalDecision::AllowLease,
        Some(5),
        Some(5),
        None,
        "ui_local",
        true,
    )
    .unwrap();
    let first = task.await.unwrap();
    assert_eq!(first["isError"], false, "res: {}", first);
    assert_eq!(parse_tool_json(&first)["sandbox_tier"], "allowlist:sr_git_guard");

    // Second call reuses lease with no approval popup.
    let second = svc
        .call_tool(
            &caller,
            "local",
            "shell_exec",
            &json!({ "argv": ["sh", "run.sh"], "cwd": proj }),
        )
        .await;
    assert_eq!(second["isError"], false, "res: {}", second);
    assert!(svc.list_pending_approvals().is_empty());
}
