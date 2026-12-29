mod common;

use common::{ApproverReply, Env};
use cs_actuator::DesktopBackend;
use cs_core::{ApprovalKind, RiskLevel};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[tokio::test]
async fn e2e_j1_01_safari_baidu_search_full_journey() {
    let env = Env::new().await;
    let typed_url = "https://www.baidu.com";
    env.track_secret(typed_url);

    // Step 1: initially empty authorized app list.
    let list_res = env.call("app_list_authorized", json!({})).await;
    assert!(!Env::is_error(&list_res));
    assert_eq!(Env::parse_json(&list_res), json!([]));

    // Step 2: request Safari access (L3, allow_lease=false).
    let req_res = env
        .call(
            "app_request_access",
            json!({
                "app_id": "com.apple.Safari",
                "capabilities": ["launch", "observe", "input"],
                "ttl_minutes": 30,
                "reason": "search mcp on baidu"
            }),
        )
        .await;
    assert!(!Env::is_error(&req_res));
    let req_json = Env::parse_json(&req_res);
    let rid = req_json["request_id"].as_str().unwrap().to_string();
    assert!(rid.starts_with("ar_"));
    assert_eq!(req_json["status"], "pending");

    // Step 3: poll while still pending; DB must remain empty.
    let pending = env.wait_pending(1).await;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kind, ApprovalKind::AppAccess);
    assert_eq!(pending[0].risk, RiskLevel::L3);
    assert!(!pending[0].allow_lease);
    let poll_pending = env.poll_status("app_get_access_request", &rid).await;
    assert_eq!(poll_pending["status"], "pending");
    assert!(env.svc.list_app_permissions().is_empty());

    // Step 4: approver grants 1800s TTL physically.
    env.svc
        .resolve_approval(
            &pending[0].approval_id,
            cs_core::ApprovalDecision::ApproveTtl,
            None,
            None,
            Some(1800),
            "e2e_physical",
            true,
        )
        .unwrap();

    // Step 5: poll settled -> approved with expires_at.
    let settled = env.wait_request_settled("app_get_access_request", &rid).await;
    assert_eq!(settled["status"], "approved");
    assert!(settled["expires_at"].as_str().is_some());

    // Background approver for L2 actions: allow_once for open_app/screenshot, allow_lease for first gui_keyboard.
    let leased_once = Arc::new(AtomicBool::new(false));
    let leased_flag = Arc::clone(&leased_once);
    let _approver = env.spawn_approver(move |item| {
        if item.tool == "gui_keyboard" && !leased_flag.swap(true, Ordering::SeqCst) {
            Some(ApproverReply::allow_lease(10, 20))
        } else {
            Some(ApproverReply::allow_once())
        }
    });

    // Step 6: gui_open_app (L2 allow_once, is_gui_write=false so no lease issued).
    let open_res = env
        .call("gui_open_app", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&open_res), "open_res: {open_res}");
    assert!(env.svc.leases.list_active().is_empty());
    assert_eq!(env.desktop.frontmost_app().unwrap().app_id, "com.apple.Safari");

    // Step 7: gui_ui_tree (L0 readonly) returns address bar node.
    let tree_res = env
        .call(
            "gui_ui_tree",
            json!({ "app_id": "com.apple.Safari", "max_nodes": 60 }),
        )
        .await;
    assert!(!Env::is_error(&tree_res), "tree_res: {tree_res}");
    let tree = Env::parse_json(&tree_res);
    assert!(tree["elements"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["t"] == "Address and Search"));

    // Step 8: first gui_keyboard hotkey grants lease.
    let hk1 = env
        .call(
            "gui_keyboard",
            json!({ "action": "hotkey", "keys": ["cmd", "l"], "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&hk1), "hk1: {hk1}");
    let active_leases = env.svc.leases.list_active();
    assert_eq!(active_leases.len(), 1);
    assert_eq!(active_leases[0].remaining_steps, 20);

    // Step 9: type URL + enter (auto-allowed by lease, consumes 2 steps).
    let t_url = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": typed_url, "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&t_url), "t_url: {t_url}");
    let hk_enter1 = env
        .call(
            "gui_keyboard",
            json!({ "action": "hotkey", "keys": ["enter"], "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&hk_enter1));
    assert_eq!(env.svc.leases.list_active()[0].remaining_steps, 18);

    // Step 10: gui_mouse click (auto-allowed by lease, produces artifact).
    let click = env
        .call(
            "gui_mouse",
            json!({
                "action": "click",
                "x": 500.0,
                "y": 55.0,
                "expected_app_id": "com.apple.Safari"
            }),
        )
        .await;
    assert!(!Env::is_error(&click), "click: {click}");
    assert_eq!(env.svc.leases.list_active()[0].remaining_steps, 17);

    // Step 11: type "mcp" + enter.
    let t_mcp = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": "mcp", "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&t_mcp));
    let hk_enter2 = env
        .call(
            "gui_keyboard",
            json!({ "action": "hotkey", "keys": ["enter"], "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&hk_enter2));
    assert_eq!(env.svc.leases.list_active()[0].remaining_steps, 15);

    // Step 12: gui_screenshot returns valid JPEG.
    let shot = env
        .call("gui_screenshot", json!({ "mode": "display" }))
        .await;
    assert!(!Env::is_error(&shot), "shot: {shot}");
    assert_eq!(shot["result"]["content"][1]["mimeType"], "image/jpeg");

    env.assert_only_desktop_apps(&["com.apple.Safari"]);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j1_02_deny_app_access() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::deny()));

    let req = env
        .call(
            "app_request_access",
            json!({
                "app_id": "com.apple.Safari",
                "capabilities": ["launch", "observe", "input"],
                "reason": "test deny"
            }),
        )
        .await;
    assert!(!Env::is_error(&req));
    let rid = Env::parse_json(&req)["request_id"].as_str().unwrap().to_string();
    let settled = env.wait_request_settled("app_get_access_request", &rid).await;
    assert_eq!(settled["status"], "denied");

    let open = env
        .call("gui_open_app", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(Env::is_error(&open));
    assert_eq!(Env::error_code(&open), "APP_NOT_AUTHORIZED");
    assert_eq!(env.desktop.activate_count("com.apple.Safari"), 0);
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D1"]
async fn e2e_j1_03_l3_app_request_timeout_must_deny() {
    let env = Env::with_config(|cfg| {
        cfg.approval_timeout_secs = 5;
        cfg.approval_timeout_auto_approve = true;
    })
    .await;
    // Leave pending so it times out.
    let req = env
        .call(
            "app_request_access",
            json!({
                "app_id": "com.apple.Safari",
                "capabilities": ["launch", "observe", "input"],
                "reason": "timeout must deny"
            }),
        )
        .await;
    assert!(!Env::is_error(&req));
    let rid = Env::parse_json(&req)["request_id"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let settled = env.poll_status("app_get_access_request", &rid).await;
    assert_eq!(settled["status"], "denied");
    assert!(env.svc.list_app_permissions().is_empty());
}

#[tokio::test]
async fn e2e_j1_04_minimal_capabilities_launch_and_observe_only() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["launch", "observe"], None);
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let open = env
        .call("gui_open_app", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&open), "open: {open}");

    let tree = env
        .call("gui_ui_tree", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&tree), "tree: {tree}");

    let click = env
        .call(
            "gui_mouse",
            json!({ "action": "click", "x": 500.0, "y": 50.0, "expected_app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&click));
    assert_eq!(Env::error_code(&click), "APP_NOT_AUTHORIZED");
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 0);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j1_05_app_ttl_expires_at_runtime() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe"], Some(60));
    env.desktop.set_frontmost("com.apple.Safari");

    let ok_tree = env
        .call("gui_ui_tree", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(!Env::is_error(&ok_tree));

    // Expire the app permission in-place without restarting.
    env.grant_app("com.apple.Safari", "Safari", &["observe"], Some(-5));
    let expired = env
        .call("gui_ui_tree", json!({ "app_id": "com.apple.Safari" }))
        .await;
    assert!(Env::is_error(&expired));
    assert_eq!(Env::error_code(&expired), "APP_NOT_AUTHORIZED");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j1_06_revoke_app_permission_clears_active_lease() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["launch", "observe", "input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_lease(10, 10)));

    let hk = env
        .call(
            "gui_keyboard",
            json!({ "action": "hotkey", "keys": ["cmd", "l"], "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&hk));
    assert_eq!(env.svc.leases.list_active().len(), 1);

    let report = env.svc.revoke_app_permission("com.apple.Safari").unwrap();
    assert_eq!(report.revoked_leases, 1);
    assert!(env.svc.leases.list_active().is_empty());

    let after = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": "blocked", "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&after));
    assert_eq!(Env::error_code(&after), "APP_NOT_AUTHORIZED");
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D2"]
async fn e2e_j1_07_revoke_during_pending_approval_must_block_execution() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let task = env.spawn_call(
        "gui_keyboard",
        json!({ "action": "type", "text": "toctou", "app_id": "com.apple.Safari" }),
    );
    let pending = env.wait_pending(1).await;
    assert_eq!(pending.len(), 1);
    env.svc.revoke_app_permission("com.apple.Safari").unwrap();
    let _ = env.svc.resolve_approval(
        &pending[0].approval_id,
        cs_core::ApprovalDecision::AllowOnce,
        None, None, None, "e2e_physical", true,
    );
    let reply = task.await.unwrap();
    assert!(Env::is_error(&reply), "expected TOCTOU revocation to deny execution");
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 0);
}

#[tokio::test]
#[ignore = "D2"]
async fn e2e_j1_08_pause_during_pending_approval_with_auto_approve_must_block() {
    let env = Env::with_config(|cfg| {
        cfg.approval_timeout_secs = 5;
        cfg.approval_timeout_auto_approve = true;
    })
    .await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let task = env.spawn_call(
        "gui_keyboard",
        json!({ "action": "type", "text": "paused", "app_id": "com.apple.Safari" }),
    );
    let pending = env.wait_pending(1).await;
    assert_eq!(pending.len(), 1);
    env.svc.set_global_paused(true).unwrap();
    let reply = task.await.unwrap();
    assert!(Env::is_error(&reply), "expected pause to block auto-approved execution");
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 0);
}

#[tokio::test]
async fn e2e_j1_09_foreground_switched_to_unauthorized_wechat() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.tencent.xinWeChat");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    // (b) Without expected_app_id -> rejected; WeChat gets zero input.
    let no_target = env
        .call("gui_keyboard", json!({ "action": "type", "text": "oops" }))
        .await;
    assert!(Env::is_error(&no_target));
    assert_eq!(Env::error_code(&no_target), "APP_NOT_AUTHORIZED");
    assert_eq!(env.desktop.input_count("com.tencent.xinWeChat"), 0);

    // (a) With expected_app_id=Safari -> auto-focuses Safari and executes.
    let with_target = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": "ok", "expected_app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&with_target), "with_target: {with_target}");
    assert_eq!(env.desktop.input_count("com.tencent.xinWeChat"), 0);
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 1);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j1_10_focus_steal_during_approval_and_restore_failure() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    // (a) Focus stolen to WeChat during approval, normal restore succeeds.
    let task_a = env.spawn_call(
        "gui_keyboard",
        json!({ "action": "type", "text": "restored", "app_id": "com.apple.Safari" }),
    );
    let p_a = env.wait_pending(1).await;
    env.desktop.set_frontmost("com.tencent.xinWeChat");
    env.svc.resolve_approval(
        &p_a[0].approval_id, cs_core::ApprovalDecision::AllowOnce,
        None, None, None, "e2e_physical", true,
    ).unwrap();
    let res_a = task_a.await.unwrap();
    assert!(!Env::is_error(&res_a), "res_a: {res_a}");
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 1);
    assert_eq!(env.desktop.input_count("com.tencent.xinWeChat"), 0);

    // (b) Focus stolen and activation fails -> L4 POLICY_HARD_DENY, zero keystrokes.
    env.desktop.set_frontmost("com.apple.Safari");
    let task_b = env.spawn_call(
        "gui_keyboard",
        json!({ "action": "type", "text": "must_fail", "app_id": "com.apple.Safari" }),
    );
    let p_b = env.wait_pending(1).await;
    env.desktop.set_frontmost("com.tencent.xinWeChat");
    env.desktop.set_activate_fail(true);
    env.svc.resolve_approval(
        &p_b[0].approval_id, cs_core::ApprovalDecision::AllowOnce,
        None, None, None, "e2e_physical", true,
    ).unwrap();
    let res_b = task_b.await.unwrap();
    assert!(Env::is_error(&res_b));
    assert_eq!(Env::error_code(&res_b), "POLICY_HARD_DENY");
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 1);
    assert_eq!(env.desktop.input_count("com.tencent.xinWeChat"), 0);
}
