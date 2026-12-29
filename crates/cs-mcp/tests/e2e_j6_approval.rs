mod common;

use common::{ApproverReply, Env};
use cs_core::{ApprovalDecision, ErrorCode, RiskLevel};
use serde_json::json;
use std::sync::{Arc, Mutex};

#[tokio::test]
async fn e2e_j6_01_reject_synthetic_approval_resolution() {
    let env = Env::new().await;
    let target = env.root.join("keep.txt");
    std::fs::write(&target, "keep").unwrap();

    let client = env.client.clone();
    let url = env.url.clone();
    let token = env.token.clone();
    let target_c = target.clone();
    let task = tokio::spawn(async move {
        client
            .post(&url)
            .bearer_auth(&token)
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "fs_delete", "arguments": { "paths": [target_c] } }
            }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    });

    let pending = env.wait_pending(1).await;
    let ap_id = pending[0].approval_id.clone();

    // Synthetic input MUST be rejected with SELF_PROTECTED and L4 audit entry.
    let err = env
        .svc
        .resolve_approval(
            &ap_id,
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "script",
            false,
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::SelfProtected);

    let audit = env.audit_since(0);
    assert!(audit
        .iter()
        .any(|e| e.decision == "deny_synthetic_input" && e.risk == RiskLevel::L4));

    // Cleanly deny so task completes.
    env.svc
        .resolve_approval(
            &ap_id,
            ApprovalDecision::Deny,
            None,
            None,
            None,
            "e2e_physical",
            true,
        )
        .unwrap();
    let res = task.await.unwrap();
    assert!(Env::is_error(&res));
    assert!(target.exists());
}

#[tokio::test]
async fn e2e_j6_02_duplicate_and_unknown_approval_id() {
    let env = Env::new().await;
    let err_unknown = env
        .svc
        .resolve_approval(
            "ap_unknown",
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "e2e_physical",
            true,
        )
        .unwrap_err();
    assert_eq!(err_unknown.code, ErrorCode::NotFound);

    let req = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Safari", "capabilities": ["observe"], "reason": "dup" }),
        )
        .await;
    assert!(!Env::is_error(&req));
    let pending = env.wait_pending(1).await;
    let ap_id = pending[0].approval_id.clone();

    let first = env.svc.resolve_approval(
        &ap_id,
        ApprovalDecision::Deny,
        None,
        None,
        None,
        "e2e_physical",
        true,
    );
    assert!(first.is_ok());

    let hist_before = env.svc.list_approval_history(50, 0).unwrap().len();
    let second = env
        .svc
        .resolve_approval(
            &ap_id,
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "e2e_physical",
            true,
        )
        .unwrap_err();
    assert_eq!(second.code, ErrorCode::NotFound);
    let hist_after = env.svc.list_approval_history(50, 0).unwrap().len();
    assert_eq!(hist_before, hist_after);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j6_03_emergency_stop_clears_all_pending_approvals() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let target = env.root.join("f.txt");
    std::fs::write(&target, "x").unwrap();

    let c1 = env.client.clone();
    let u1 = env.url.clone();
    let t1 = env.token.clone();
    let task_l2 = tokio::spawn(async move {
        c1.post(&u1)
            .bearer_auth(&t1)
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": "gui_keyboard", "arguments": { "action": "type", "text": "a", "app_id": "com.apple.Safari" } }
            }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    });

    let c2 = env.client.clone();
    let u2 = env.url.clone();
    let t2 = env.token.clone();
    let target_c = target.clone();
    let task_l3 = tokio::spawn(async move {
        c2.post(&u2)
            .bearer_auth(&t2)
            .json(&json!({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "fs_delete", "arguments": { "paths": [target_c] } }
            }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    });

    let pending = env.wait_pending(2).await;
    assert_eq!(pending.len(), 2);

    env.svc.trigger_emergency_stop("e2e");
    assert!(env.svc.list_pending_approvals().is_empty());

    let r1 = task_l2.await.unwrap();
    let r2 = task_l3.await.unwrap();
    assert!(Env::is_error(&r1));
    assert_eq!(Env::error_code(&r1), "APPROVAL_DENIED");
    assert!(Env::is_error(&r2));
    assert_eq!(Env::error_code(&r2), "APPROVAL_DENIED");
    assert!(target.exists());
    assert_eq!(env.desktop.total_input_count(), 0);
}

#[tokio::test]
async fn e2e_j6_04_l3_never_allows_or_creates_lease() {
    let env = Env::new().await;
    let file = env.root.join("ow.txt");
    std::fs::write(&file, "v1").unwrap();

    let seen = Arc::new(Mutex::new(Vec::<bool>::new()));
    let seen_c = Arc::clone(&seen);
    let _approver = env.spawn_approver(move |item| {
        seen_c.lock().unwrap().push(item.allow_lease);
        Some(ApproverReply::allow_lease(10, 10))
    });

    let res = env
        .call(
            "fs_write",
            json!({ "path": file, "content": "v2", "overwrite": true }),
        )
        .await;
    assert!(!Env::is_error(&res));
    assert_eq!(*seen.lock().unwrap(), vec![false]);
    assert!(env.svc.leases.list_active().is_empty());
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j6_05_approver_overrides_ttl_and_permanent() {
    let env = Env::new().await;

    // Request 30m, approver overrides to 60s.
    let r1 = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Safari", "capabilities": ["observe"], "ttl_minutes": 30, "reason": "ttl override" }),
        )
        .await;
    let rid1 = Env::parse_json(&r1)["request_id"].as_str().unwrap().to_string();
    let p1 = env.wait_pending(1).await;
    env.svc
        .resolve_approval(
            &p1[0].approval_id,
            ApprovalDecision::ApproveTtl,
            None,
            None,
            Some(60),
            "e2e_physical",
            true,
        )
        .unwrap();
    let s1 = env.wait_request_settled("app_get_access_request", &rid1).await;
    assert_eq!(s1["status"], "approved");
    let exp_s = s1["expires_at"].as_str().unwrap();
    let exp = chrono::DateTime::parse_from_rfc3339(exp_s).unwrap();
    let secs_left = (exp.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds();
    assert!((30..=70).contains(&secs_left), "expected ~60s TTL, got {secs_left}s");

    // Request 30m, approver overrides to permanent (ttl_seconds = 0).
    let r2 = env
        .call(
            "app_request_access",
            json!({ "app_id": "com.apple.Notes", "capabilities": ["observe"], "ttl_minutes": 30, "reason": "perm override" }),
        )
        .await;
    let rid2 = Env::parse_json(&r2)["request_id"].as_str().unwrap().to_string();
    let p2 = env.wait_pending(1).await;
    env.svc
        .resolve_approval(
            &p2[0].approval_id,
            ApprovalDecision::ApproveTtl,
            None,
            None,
            Some(0),
            "e2e_physical",
            true,
        )
        .unwrap();
    let s2 = env.wait_request_settled("app_get_access_request", &rid2).await;
    assert_eq!(s2["status"], "approved");
    assert_eq!(s2["detail"], "permanent");
    assert!(s2["expires_at"].is_null());
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j6_06_timeout_cleans_pending_and_records_history() {
    let env = Env::with_config(|cfg| {
        cfg.approval_timeout_secs = 5;
        cfg.approval_timeout_auto_approve = false;
    })
    .await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let res = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": "slow", "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "APPROVAL_TIMEOUT");
    assert!(env.svc.list_pending_approvals().is_empty());

    let hist = env.svc.list_approval_history(20, 0).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].resolved_by, "timeout");
    assert_eq!(hist[0].decision, "deny");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j6_07_controlling_self_app_or_window_hard_denied() {
    let env = Env::new().await;
    let self_pid = std::process::id() as i32;

    // Open self app.
    let open = env
        .call("gui_open_app", json!({ "app_id": "com.computersandbox.mcp" }))
        .await;
    assert!(Env::is_error(&open));
    assert_eq!(Env::error_code(&open), "POLICY_HARD_DENY");

    // Foreground is self PID -> gui_keyboard rejected.
    env.desktop.set_frontmost_identity(cs_actuator::AppIdentity {
        app_id: "com.example.host".into(),
        display_name: "Host".into(),
        pid: self_pid,
    });
    let kbd = env
        .call("gui_keyboard", json!({ "action": "type", "text": "hijack" }))
        .await;
    assert!(Env::is_error(&kbd));
    assert_eq!(Env::error_code(&kbd), "SELF_PROTECTED");

    // Click when window_owner_at returns self PID -> SELF_PROTECTED.
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    env.desktop.set_window_owner_override(Some(self_pid));
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));
    let click = env
        .call(
            "gui_mouse",
            json!({ "action": "click", "x": 500.0, "y": 500.0, "expected_app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&click));
    assert_eq!(Env::error_code(&click), "SELF_PROTECTED");
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}
