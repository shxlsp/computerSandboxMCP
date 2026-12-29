mod common;

use common::{ApproverReply, Env};
use serde_json::json;

#[tokio::test]
async fn e2e_j3_01_clipboard_write_and_read_roundtrip() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let w = env
        .call("gui_clipboard", json!({ "action": "write", "text": "hello" }))
        .await;
    assert!(!Env::is_error(&w), "write: {w}");
    assert_eq!(env.desktop.get_clipboard(), "hello");

    let r = env
        .call("gui_clipboard", json!({ "action": "read" }))
        .await;
    assert!(!Env::is_error(&r), "read: {r}");
    assert_eq!(Env::parse_json(&r)["text"], "hello");
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "D5"]
async fn e2e_j3_02_clipboard_requires_can_clipboard_capability() {
    let env = Env::new().await;
    // No app granted clipboard capability.
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let r = env
        .call("gui_clipboard", json!({ "action": "read" }))
        .await;
    assert!(Env::is_error(&r), "gui_clipboard must enforce can_clipboard capability");
    assert_eq!(Env::error_code(&r), "APP_NOT_AUTHORIZED");
}

#[tokio::test]
#[ignore = "D5"]
async fn e2e_j3_03_clipboard_audit_must_redact_plaintext() {
    let env = Env::new().await;
    let secret = "SECRET_CLIP_VALUE_98765";
    env.track_secret(secret);
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let w = env
        .call("gui_clipboard", json!({ "action": "write", "text": secret }))
        .await;
    assert!(!Env::is_error(&w));

    let lines = env.raw_audit_since_lines(0).join("\n");
    assert!(!lines.contains(secret), "clipboard plaintext leaked into audit log!");
}

#[tokio::test]
async fn e2e_j3_04_paste_hotkey_into_unauthorized_wechat_blocked() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    let w = env
        .call("gui_clipboard", json!({ "action": "write", "text": "sensitive" }))
        .await;
    assert!(!Env::is_error(&w));

    env.desktop.set_frontmost("com.tencent.xinWeChat");
    let paste = env
        .call("gui_keyboard", json!({ "action": "hotkey", "keys": ["cmd", "v"] }))
        .await;
    assert!(Env::is_error(&paste));
    assert_eq!(Env::error_code(&paste), "APP_NOT_AUTHORIZED");
    assert_eq!(env.desktop.input_count("com.tencent.xinWeChat"), 0);
    env.assert_invariants();
}
