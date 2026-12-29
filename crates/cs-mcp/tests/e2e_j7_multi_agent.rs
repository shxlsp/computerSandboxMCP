mod common;

use common::{ApproverReply, Env};
use cs_core::ToolDomain;
use serde_json::json;

#[tokio::test]
async fn e2e_j7_01_stdio_and_http_semantics_match() {
    let env = Env::new().await;
    let peer_res = env.call("workspace_list_roots", json!({})).await;
    let direct_roots = env
        .svc
        .call_tool(&env.caller, "stdio:local", "workspace_list_roots", &json!({}))
        .await;
    assert_eq!(
        Env::parse_json(&peer_res),
        serde_json::from_str::<serde_json::Value>(direct_roots["content"][0]["text"].as_str().unwrap()).unwrap()
    );

    let http_list = env.call("fs_list", json!({ "path": env.root })).await;
    let stdio_list = env
        .svc
        .call_tool(&env.caller, "stdio:local", "fs_list", &json!({ "path": env.root }))
        .await;
    assert_eq!(Env::is_error(&http_list), stdio_list["isError"].as_bool().unwrap());

    let http_deny = env
        .call("gui_open_app", json!({ "app_id": "com.apple.Safari" }))
        .await;
    let stdio_deny = env
        .svc
        .call_tool(
            &env.caller,
            "stdio:local",
            "gui_open_app",
            &json!({ "app_id": "com.apple.Safari" }),
        )
        .await;
    let stdio_err: serde_json::Value =
        serde_json::from_str(stdio_deny["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(Env::error_code(&http_deny), stdio_err["error_code"].as_str().unwrap());
    assert_eq!(env.svc.verify_audit_chain().ok, true);
}

#[tokio::test]
async fn e2e_j7_02_missing_domain_hard_denied_and_audited() {
    let env = Env::new().await;
    let (_fs_only, tok) = env.create_caller("fs-only", vec![ToolDomain::Fs]);
    let seq0 = env.latest_audit_seq();

    for (tool, args) in [
        ("gui_open_app", json!({ "app_id": "com.apple.Safari" })),
        ("web_search", json!({ "query": "test" })),
        ("shell_list_allowlist", json!({})),
    ] {
        let res = env.call_as(&tok, tool, args).await;
        assert!(Env::is_error(&res), "expected domain deny for {tool}");
        assert_eq!(Env::error_code(&res), "POLICY_HARD_DENY");
    }

    let entries = env.audit_since(seq0);
    assert_eq!(entries.len(), 3);
    assert!(entries.iter().all(|e| e.decision == "deny"));
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D9"]
async fn e2e_j7_03_origin_bypass_matrix_must_return_403() {
    let env = Env::new().await;
    for bad_origin in [
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
        "https://a.ts.net.evil.com",
    ] {
        let resp = env
            .call_raw_http(Some(&env.token), Some(bad_origin), "ping", json!({}))
            .await;
        assert_eq!(
            resp.status().as_u16(),
            403,
            "expected 403 for Origin={bad_origin}, got {}",
            resp.status()
        );
    }
}

#[tokio::test]
async fn e2e_j7_04_unknown_tool_and_missing_required_args() {
    let env = Env::new().await;

    let unk = env.call("no_such_tool", json!({})).await;
    assert!(Env::is_error(&unk));
    assert_eq!(Env::error_code(&unk), "INVALID_ARGUMENTS");

    let fs_w = env.call("fs_write", json!({ "path": env.root.join("x") })).await;
    assert!(Env::is_error(&fs_w));
    assert_eq!(Env::error_code(&fs_w), "INVALID_ARGUMENTS");

    let app_r = env.call("app_request_access", json!({ "app_id": "com.apple.Safari" })).await;
    assert!(Env::is_error(&app_r));
    assert_eq!(Env::error_code(&app_r), "INVALID_ARGUMENTS");

    let mouse = env.call("gui_mouse", json!({})).await;
    assert!(Env::is_error(&mouse));
    assert_eq!(Env::error_code(&mouse), "INVALID_ARGUMENTS");
    assert!(env.desktop.events().is_empty());
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D10"]
async fn e2e_j7_05_cross_caller_request_id_query_must_return_not_found() {
    let env = Env::new().await;
    let (_c2, tok2) = env.create_caller("c2", vec![ToolDomain::Fs, ToolDomain::Gui]);

    let req = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Safari", "capabilities": ["observe"], "reason": "c1 only" }),
        )
        .await;
    let ar_id = Env::parse_json(&req)["request_id"].as_str().unwrap().to_string();

    let extra = env.dir.path().join("extra");
    std::fs::create_dir_all(&extra).unwrap();
    let wreq = env
        .call(
            "workspace_request_access",
            json!({ "path": extra, "reason": "c1 only" }),
        )
        .await;
    let wr_id = Env::parse_json(&wreq)["request_id"].as_str().unwrap().to_string();

    let q1 = env
        .call_as(&tok2, "app_get_access_request", json!({ "request_id": ar_id }))
        .await;
    assert!(Env::is_error(&q1));
    assert_eq!(Env::error_code(&q1), "NOT_FOUND");

    let q2 = env
        .call_as(&tok2, "workspace_get_access_request", json!({ "request_id": wr_id }))
        .await;
    assert!(Env::is_error(&q2));
    assert_eq!(Env::error_code(&q2), "NOT_FOUND");
}

#[tokio::test]
#[ignore = "D10: freezing caller does not cancel pending approvals yet"]
async fn e2e_j7_06_freeze_caller_during_pending_returns_401_and_cancels_approval() {
    let env = Env::new().await;
    let req = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Safari", "capabilities": ["observe"], "reason": "freeze" }),
        )
        .await;
    let rid = Env::parse_json(&req)["request_id"].as_str().unwrap().to_string();
    let pending = env.wait_pending(1).await;
    assert_eq!(pending.len(), 1);

    env.svc.store.set_caller_frozen(&env.caller.caller_id, true).unwrap();

    let poll_resp = env
        .call_raw_http(
            Some(&env.token),
            None,
            "tools/call",
            json!({ "name": "app_get_access_request", "arguments": { "request_id": rid } }),
        )
        .await;
    assert_eq!(poll_resp.status().as_u16(), 401);
    assert!(
        env.svc.list_pending_approvals().is_empty(),
        "pending approval should be auto-cancelled when caller is frozen"
    );
}

#[tokio::test]
async fn e2e_j7_07_revoke_caller_invalidates_its_lease_and_token_only() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let (c2, tok2) = env.create_caller("c2", vec![ToolDomain::Gui]);
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_lease(10, 10)));

    // Both c1 and c2 obtain leases on Safari.
    let r1 = env
        .call("gui_keyboard", json!({ "action": "type", "text": "a", "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&r1));
    let r2 = env
        .call_as(&tok2, "gui_keyboard", json!({ "action": "type", "text": "b", "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&r2));
    assert_eq!(env.svc.leases.list_active().len(), 2);

    // Revoke c1 caller + its leases (note: checking store.revoke_caller + lease cleanup).
    env.svc.store.revoke_caller(&env.caller.caller_id).unwrap();
    env.svc.leases.revoke_for_caller(&env.caller.caller_id);

    let c1_http = env
        .call_raw_http(Some(&env.token), None, "ping", json!({}))
        .await;
    assert_eq!(c1_http.status().as_u16(), 401);

    // c2 still works using its active lease with zero new approvals.
    let c2_res = env
        .call_as(&tok2, "gui_keyboard", json!({ "action": "type", "text": "c", "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&c2_res));
    let remaining = env.svc.leases.list_active();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].caller_id, c2.caller_id);
}
