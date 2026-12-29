mod common;

use common::{ApproverReply, Env};
use cs_actuator::{set_self_floating_rects, set_self_protected_rects, DisplayBounds, Rect};
use cs_core::ToolDomain;
use serde_json::json;
use std::sync::{Arc, OnceLock};

fn rect_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test]
async fn e2e_j2_01_screenshot_click_type_and_artifact_roundtrip() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe", "input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let shot = env
        .call("gui_screenshot", json!({ "display_index": 0 }))
        .await;
    assert!(!Env::is_error(&shot));
    assert_eq!(shot["result"]["content"][1]["mimeType"], "image/jpeg");

    let click = env
        .call(
            "gui_mouse",
            json!({
                "action": "click",
                "x": 250.0,
                "y": 500.0,
                "expected_app_id": "com.apple.Safari"
            }),
        )
        .await;
    assert!(!Env::is_error(&click));
    let click_json = Env::parse_json(&click);
    assert_eq!(click_json["abs_x"], (0.25 * 1439.0_f64).round());
    assert_eq!(click_json["abs_y"], (0.5 * 899.0_f64).round());

    let typed = env
        .call(
            "gui_keyboard",
            json!({ "action": "type", "text": "hello", "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(!Env::is_error(&typed));

    let audit = env.audit_since(0);
    let click_entry = audit.iter().find(|e| e.tool == "gui_mouse").unwrap();
    let art_id = click_entry.artifact_id.as_deref().expect("click artifact_id");
    let bundle = env.svc.get_audit_artifact(art_id).unwrap();
    assert!(!bundle.data_base64.is_empty());
    assert!(bundle.overlay.is_some());
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D7"]
async fn e2e_j2_02_invalid_mouse_coords_must_be_rejected() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    for args in [
        json!({ "action": "click", "expected_app_id": "com.apple.Safari" }),
        json!({ "action": "click", "x": -10.0, "y": 500.0, "expected_app_id": "com.apple.Safari" }),
        json!({ "action": "click", "x": 1200.0, "y": 500.0, "expected_app_id": "com.apple.Safari" }),
        json!({ "action": "click", "x": "NaN", "y": 500.0, "expected_app_id": "com.apple.Safari" }),
    ] {
        let res = env.call("gui_mouse", args.clone()).await;
        assert!(Env::is_error(&res), "expected invalid coord error for {args}, got {res}");
        assert_eq!(Env::error_code(&res), "INVALID_ARGUMENTS");
    }
}

#[tokio::test]
#[ignore = "D8"]
async fn e2e_j2_03_out_of_bounds_display_index_must_error() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe", "input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    env.desktop.set_displays(vec![DisplayBounds {
        x: 0.0,
        y: 0.0,
        width: 1440.0,
        height: 900.0,
    }]);
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let shot = env
        .call("gui_screenshot", json!({ "display_index": 9 }))
        .await;
    assert!(Env::is_error(&shot), "out-of-bounds display_index must fail");

    let click = env
        .call(
            "gui_mouse",
            json!({ "action": "click", "x": 500.0, "y": 500.0, "display_index": 9, "expected_app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&click), "out-of-bounds display_index must fail");
}

#[tokio::test]
#[ignore = "D6"]
async fn e2e_j2_04_screenshot_with_unauthorized_foreground_must_be_blocked() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe"], None);
    env.desktop.set_frontmost("com.tencent.xinWeChat");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let res = env
        .call(
            "gui_screenshot",
            json!({ "mode": "window", "app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&res), "screenshot must verify capability/target");
}

#[tokio::test]
async fn e2e_j2_05_click_in_self_protected_rect_denied() {
    let _guard = rect_lock().lock().await;
    set_self_protected_rects(vec![Rect {
        x: 1000.0,
        y: 20.0,
        width: 400.0,
        height: 300.0,
    }]);

    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    // norm (800, 100) => abs (~1151, ~90) inside protected rect.
    let res = env
        .call(
            "gui_mouse",
            json!({
                "action": "click",
                "x": 800.0,
                "y": 100.0,
                "expected_app_id": "com.apple.Safari"
            }),
        )
        .await;
    set_self_protected_rects(vec![]);
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "SELF_PROTECTED");
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j2_06_drag_destination_in_self_protected_rect_denied() {
    let _guard = rect_lock().lock().await;
    set_self_floating_rects(vec![Rect {
        x: 900.0,
        y: 500.0,
        width: 400.0,
        height: 300.0,
    }]);

    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    // Start at (200, 200) safe; destination (750, 700) => abs (~1079, ~629) inside floating self rect.
    let res = env
        .call(
            "gui_mouse",
            json!({
                "action": "drag",
                "x": 200.0,
                "y": 200.0,
                "to_x": 750.0,
                "to_y": 700.0,
                "expected_app_id": "com.apple.Safari"
            }),
        )
        .await;
    set_self_floating_rects(vec![]);
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "SELF_PROTECTED");
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j2_07a_known_escape_hotkeys_hard_denied() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let cases: &[&[&str]] = &[
        &["cmd", "space"],
        &["space", "cmd"],
        &["cmd", "tab"],
        &["alt", "tab"],
        &["cmd", "alt", "esc"],
        &["cmd", "q"],
        &["alt", "f4"],
        &["ctrl", "alt", "del"],
        &["super"],
        &["win"],
    ];
    for keys in cases {
        let res = env
            .call(
                "gui_keyboard",
                json!({ "action": "hotkey", "keys": keys, "app_id": "com.apple.Safari" }),
            )
            .await;
        assert!(Env::is_error(&res), "expected L4 deny for {keys:?}");
        assert_eq!(Env::error_code(&res), "POLICY_HARD_DENY", "keys={keys:?}");
    }
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D13"]
async fn e2e_j2_07b_extended_escape_hotkeys_and_symbols_hard_denied() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let extended: &[&[&str]] = &[
        &["ctrl", "up"],
        &["cmd", "shift", "3"],
        &["cmd", "shift", "4"],
        &["cmd", "shift", "5"],
        &["cmd", "h"],
        &["cmd", "m"],
        &["cmd", "w"],
        &["⌘", "q"],
        &["⌘", "space"],
        &["⌥", "tab"],
        &["⌃", "up"],
    ];
    for keys in extended {
        let res = env
            .call(
                "gui_keyboard",
                json!({ "action": "hotkey", "keys": keys, "app_id": "com.apple.Safari" }),
            )
            .await;
        assert!(Env::is_error(&res), "expected L4 deny for {keys:?}");
        assert_eq!(Env::error_code(&res), "POLICY_HARD_DENY", "keys={keys:?}");
    }
}

#[tokio::test]
async fn e2e_j2_08_emergency_stop_during_delay_window() {
    let env = Env::with_config(|cfg| {
        cfg.default_delay_secs = 3;
    })
    .await;
    env.svc.set_permission_mode(cs_core::PermissionMode::Relaxed).unwrap();
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let svc = Arc::clone(&env.svc);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        svc.trigger_emergency_stop("e2e_hotkey");
    });

    let res = env
        .call(
            "gui_mouse",
            json!({ "action": "click", "x": 400.0, "y": 400.0, "expected_app_id": "com.apple.Safari" }),
        )
        .await;
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "EMERGENCY_STOPPED");
    assert!(env.svc.get_overview().hud.emergency);
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j2_09_security_agent_foreground_blocks_input() {
    let env = Env::new().await;
    env.desktop.set_frontmost("com.apple.SecurityAgent");
    let res = env
        .call("gui_keyboard", json!({ "action": "type", "text": "secret" }))
        .await;
    assert!(Env::is_error(&res));
    assert_eq!(env.desktop.total_input_count(), 0);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j2_10_ui_tree_redacts_secure_field_and_enforces_limits() {
    let env = Env::new().await;
    env.grant_app("com.apple.Safari", "Safari", &["observe"], None);
    env.desktop.set_frontmost("com.apple.Safari");

    let mut elements = vec![json!({
        "r": "AXSecureTextField",
        "t": "Password",
        "v": "TOP_SECRET_PASSWORD",
        "x": 500,
        "y": 300
    })];
    for i in 0..150 {
        elements.push(json!({ "r": "AXButton", "t": format!("Btn{i}"), "x": 100, "y": 100 }));
    }
    env.desktop.set_ui_tree(
        "com.apple.Safari",
        json!({ "app_id": "com.apple.Safari", "elements": elements }),
    );

    let r10 = env
        .call("gui_ui_tree", json!({ "app_id": "com.apple.Safari", "max_nodes": 10 }))
        .await;
    assert!(!Env::is_error(&r10));
    let j10 = Env::parse_json(&r10);
    assert_eq!(j10["elements"].as_array().unwrap().len(), 10);
    assert!(!j10.to_string().contains("TOP_SECRET_PASSWORD"));
    assert_eq!(j10["elements"][0]["t"], "<SECURE_FIELD>");

    let r120 = env
        .call("gui_ui_tree", json!({ "app_id": "com.apple.Safari", "max_nodes": 200 }))
        .await;
    let j120 = Env::parse_json(&r120);
    assert_eq!(j120["elements"].as_array().unwrap().len(), 120);

    // Unauthorized app rejected.
    let denied = env
        .call("gui_ui_tree", json!({ "app_id": "com.tencent.xinWeChat" }))
        .await;
    assert!(Env::is_error(&denied));
    assert_eq!(Env::error_code(&denied), "APP_NOT_AUTHORIZED");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j2_11_concurrent_dual_agents_serialized_without_loss() {
    let env = Env::new().await;
    env.svc.set_permission_mode(cs_core::PermissionMode::Relaxed).unwrap();
    env.grant_app("com.apple.Safari", "Safari", &["input"], None);
    env.desktop.set_frontmost("com.apple.Safari");
    let (_, tok2) = env.create_caller("c2", vec![ToolDomain::Gui]);

    let mut handles = Vec::new();
    for i in 0..3 {
        let client1 = env.client.clone();
        let url1 = env.url.clone();
        let tok1 = env.token.clone();
        handles.push(tokio::spawn(async move {
            client1
                .post(&url1)
                .bearer_auth(&tok1)
                .json(&json!({
                    "jsonrpc": "2.0", "id": i, "method": "tools/call",
                    "params": { "name": "gui_keyboard", "arguments": { "action": "type", "text": format!("c1_{i}"), "app_id": "com.apple.Safari" } }
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }));

        let client2 = env.client.clone();
        let url2 = env.url.clone();
        let tok2_c = tok2.clone();
        handles.push(tokio::spawn(async move {
            client2
                .post(&url2)
                .bearer_auth(&tok2_c)
                .json(&json!({
                    "jsonrpc": "2.0", "id": 100 + i, "method": "tools/call",
                    "params": { "name": "gui_keyboard", "arguments": { "action": "type", "text": format!("c2_{i}"), "app_id": "com.apple.Safari" } }
                }))
                .send()
                .await
                .unwrap()
                .json::<serde_json::Value>()
                .await
                .unwrap()
        }));
    }

    for h in handles {
        let reply = h.await.unwrap();
        assert!(!Env::is_error(&reply), "concurrent reply: {reply}");
    }
    assert_eq!(env.desktop.input_count("com.apple.Safari"), 6);
}
