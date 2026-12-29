mod common;

use common::Env;
use cs_core::{
    AppCapabilities, AppPermissionRecord, GrantLifetime, PermissionMode, ShellAllowlistRule,
    ShellApprovalMode, ShellNetworkMode, TempRootGrant,
};
use serde_json::json;

#[tokio::test]
async fn e2e_j8_01_in_memory_requests_lost_after_restart() {
    let env = Env::new().await;
    let ar = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Safari", "capabilities": ["observe"], "reason": "r" }),
        )
        .await;
    let ar_id = Env::parse_json(&ar)["request_id"].as_str().unwrap().to_string();

    let extra = env.dir.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let wr = env
        .call("workspace_request_access", json!({ "path": extra, "reason": "r" }))
        .await;
    let wr_id = Env::parse_json(&wr)["request_id"].as_str().unwrap().to_string();

    let sr = env
        .call(
            "shell_request_allowlist",
            json!({ "reason": "r", "cwd": env.root, "program": "echo" }),
        )
        .await;
    let sr_id = Env::parse_json(&sr)["request_id"].as_str().unwrap().to_string();

    let restarted = env.restart_service().await;
    for (tool, id) in [
        ("app_get_access_request", ar_id),
        ("workspace_get_access_request", wr_id),
        ("shell_get_allowlist_request", sr_id),
    ] {
        let out = restarted
            .call_tool(&env.caller, "local", tool, &json!({ "request_id": id }))
            .await;
        assert_eq!(out["isError"], true);
        let err: serde_json::Value =
            serde_json::from_str(out["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(err["error_code"], "NOT_FOUND");
    }
}

#[tokio::test]
async fn e2e_j8_02_restart_persists_durable_state_and_drops_expired_ephemeral() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe"], None);
    env.grant_app("com.apple.Notes", "Notes", &["observe"], Some(3600));
    env.svc
        .upsert_app_permission(AppPermissionRecord {
            app_id: "com.google.Chrome".into(),
            display_name: "Chrome".into(),
            team_or_signer: None,
            capabilities: AppCapabilities::from_names(&["observe".into()]),
            lifetime: GrantLifetime::TemporaryTtl,
            expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(60)),
            created_at: chrono::Utc::now(),
            reason: None,
        })
        .unwrap();

    env.svc.store.add_temp_root(TempRootGrant {
        request_id: "wr_tmp".into(),
        path: env.dir.path().to_path_buf(),
        reason: "tmp".into(),
        caller_id: env.caller.caller_id.clone(),
        granted_at: chrono::Utc::now(),
        expires_at: chrono::Utc::now() + chrono::Duration::seconds(3600),
    });
    env.svc.leases.grant(&env.caller.caller_id, "com.apple.Safari", 10, 5);
    env.svc
        .upsert_shell_rule(ShellAllowlistRule {
            rule_id: "sr_persist".into(),
            description: "persist".into(),
            caller_ids: vec![env.caller.caller_id.clone()],
            cwd: env.root.to_string_lossy().into_owned(),
            program: "echo".into(),
            argv_prefix: vec![],
            argv_next_enum: vec![],
            allow_extra_args: true,
            extra_read_paths: vec![],
            allow_keychain_read: false,
            network_mode: ShellNetworkMode::None,
            allowed_domains: vec![],
            allow_rfc1918: false,
            approval_mode: ShellApprovalMode::Auto,
            require_clean_git_files: vec![],
            enabled: true,
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            reason: None,
            created_at: chrono::Utc::now(),
        })
        .unwrap();

    let restarted = env.restart_service().await;
    let snap = restarted.store.snapshot.load();
    assert!(snap.find_app_permission("com.apple.Safari").is_some());
    assert!(snap.find_app_permission("com.apple.Notes").is_some());
    assert!(snap.find_app_permission("com.google.Chrome").is_none());
    assert!(snap.temp_roots.is_empty());
    assert_eq!(snap.static_roots.len(), 1);
    assert!(snap.shell_allowlist_rules.iter().any(|r| r.rule_id == "sr_persist"));
    assert!(restarted.leases.list_active().is_empty());
    assert!(restarted.store.list_callers().iter().any(|c| c.caller_id == env.caller.caller_id));
}

#[tokio::test]
async fn e2e_j8_03_hot_switch_permission_mode_takes_effect_immediately() {
    let env = Env::new().await;
    env.svc.set_permission_mode(PermissionMode::Strict).unwrap();
    let _approver = env.spawn_approver(|_| None);

    // Note: fs_list currently skips enforce_gate (R3), so verify hot switch on a gated L1 tool (fs_write).
    let file = env.root.join("hot.txt");
    let res = env
        .call("fs_write", json!({ "path": file, "content": "hi" }))
        .await;
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "APPROVAL_TIMEOUT");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j8_04_one_audit_per_call_and_sensitive_args_redacted() {
    let env = Env::new().await;
    let secret_file = "FILE_SECRET_CONTENT_J804";
    let secret_typed = "TYPED_SECRET_VALUE_J804";
    env.track_secret(secret_file);
    env.track_secret(secret_typed);
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(common::ApproverReply::allow_once()));

    let _ = env
        .call("fs_write", json!({ "path": env.root.join("s.txt"), "content": secret_file }))
        .await;
    let _ = env
        .call("gui_keyboard", json!({ "action": "type", "text": secret_typed, "app_id": "com.apple.Safari" }))
        .await;
    let _ = env.call("no_such_tool", json!({})).await;
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j8_05_tamper_single_line_detected() {
    let env = Env::new().await;
    let _ = env.call("workspace_list_roots", json!({})).await;
    let _ = env.call("workspace_list_roots", json!({})).await;
    assert!(env.svc.verify_audit_chain().ok);

    let active = env.data_dir.join("audit").join("audit.jsonl");
    let content = std::fs::read_to_string(&active).unwrap();
    let tampered = content.replacen("\"allow\"", "\"ALLOW\"", 1);
    std::fs::write(&active, tampered).unwrap();

    let report = env.svc.verify_audit_chain();
    assert!(!report.ok, "single-line tamper must break SHA-256 hash chain");
}

#[tokio::test]
#[ignore = "R8: external chain-head anchoring in state.db not yet implemented"]
async fn e2e_j8_05b_whole_chain_rewrite_detected_via_anchor() {
    let env = Env::new().await;
    let _ = env.call("workspace_list_roots", json!({})).await;
    // With R8 implemented, rewriting the entire JSONL with recomputed hashes would fail against state.db anchor.
    assert!(env.svc.verify_audit_chain().ok);
}

#[tokio::test]
async fn e2e_j8_06_audit_log_rollover_keeps_bounded_files_and_valid_chain() {
    let env = Env::with_config(|cfg| {
        cfg.audit_max_file_bytes = 2048;
        cfg.audit_max_files = 4;
    })
    .await;

    for i in 0..40 {
        let _ = env
            .call("no_such_tool", json!({ "pad": format!("{i}-{}", "x".repeat(200)) }))
            .await;
    }

    let files = env.svc.list_audit_files();
    assert!(files.len() <= 4, "expected <= 4 rolling files, got {}", files.len());
    assert!(env.svc.verify_audit_chain().ok);
}
