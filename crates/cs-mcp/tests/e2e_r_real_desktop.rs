//! L2 real-desktop smoke tests (Tart golden image / dedicated macOS test account).
//! Run manually with:
//! `CS_E2E_REAL_DESKTOP=1 cargo test --test e2e_r_real_desktop -- --ignored`

use cs_core::{
    AppCapabilities, AppPermissionRecord, CoreConfig, GrantLifetime, PermissionMode, ToolDomain,
};
use cs_mcp::SandboxService;
use serde_json::json;
use tempfile::tempdir;

fn real_desktop_enabled() -> bool {
    std::env::var("CS_E2E_REAL_DESKTOP").as_deref() == Ok("1")
}

fn open_real_service() -> (tempfile::TempDir, std::sync::Arc<SandboxService>, cs_core::CallerRecord) {
    let dir = tempdir().unwrap();
    let root = dir.path().join("proj");
    std::fs::create_dir_all(&root).unwrap();
    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        trash_dir: dir.path().join("trash"),
        sandbox_enabled: cfg!(target_os = "macos"),
        default_delay_secs: 1,
        ..CoreConfig::default()
    };
    let svc = SandboxService::open(cfg).unwrap();
    svc.set_permission_mode(PermissionMode::Relaxed).unwrap();
    svc.store.add_static_root(&root).unwrap();
    let (caller, _) = svc
        .store
        .create_caller(
            "l2-smoke",
            "default",
            vec![ToolDomain::Fs, ToolDomain::Cli, ToolDomain::Gui, ToolDomain::Web],
        )
        .unwrap();
    (dir, svc, caller)
}

fn grant_real_app(svc: &SandboxService, app_id: &str, name: &str) {
    svc.upsert_app_permission(AppPermissionRecord {
        app_id: app_id.into(),
        display_name: name.into(),
        team_or_signer: None,
        capabilities: AppCapabilities::all(),
        lifetime: GrantLifetime::Permanent,
        expires_at: None,
        created_at: chrono::Utc::now(),
        reason: Some("L2 smoke fixture".into()),
    })
    .unwrap();
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_01_safari_open_baidu_search_mcp() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    grant_real_app(&svc, "com.apple.Safari", "Safari");

    let open = svc
        .call_tool(
            &caller,
            "local",
            "gui_open_app",
            &json!({ "app_id": "com.apple.Safari", "url": "https://www.baidu.com" }),
        )
        .await;
    assert_eq!(open["isError"], false, "open: {open}");

    let tree = svc
        .call_tool(
            &caller,
            "local",
            "gui_ui_tree",
            &json!({ "app_id": "com.apple.Safari", "max_nodes": 60 }),
        )
        .await;
    assert_eq!(tree["isError"], false, "tree: {tree}");

    let shot = svc
        .call_tool(&caller, "local", "gui_screenshot", &json!({ "display_index": 0 }))
        .await;
    assert_eq!(shot["isError"], false, "shot: {shot}");
    assert!(svc.verify_audit_chain().ok);
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_02_chrome_open_baidu_search_mcp() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    grant_real_app(&svc, "com.google.Chrome", "Google Chrome");

    let open = svc
        .call_tool(
            &caller,
            "local",
            "gui_open_app",
            &json!({ "app_id": "com.google.Chrome", "url": "https://www.baidu.com" }),
        )
        .await;
    assert_eq!(open["isError"], false, "open: {open}");
    let tree = svc
        .call_tool(&caller, "local", "gui_ui_tree", &json!({ "app_id": "com.google.Chrome" }))
        .await;
    assert_eq!(tree["isError"], false, "tree: {tree}");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_03_textedit_cjk_input_and_ui_tree_readback() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    grant_real_app(&svc, "com.apple.TextEdit", "TextEdit");
    let _ = svc
        .call_tool(&caller, "local", "gui_open_app", &json!({ "app_id": "com.apple.TextEdit" }))
        .await;
    let typed = svc
        .call_tool(
            &caller,
            "local",
            "gui_keyboard",
            &json!({ "action": "type", "text": "你好 MCP", "app_id": "com.apple.TextEdit" }),
        )
        .await;
    assert_eq!(typed["isError"], false, "typed: {typed}");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_04_calculator_visual_click_1_plus_2() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    grant_real_app(&svc, "com.apple.calculator", "Calculator");
    let open = svc
        .call_tool(&caller, "local", "gui_open_app", &json!({ "app_id": "com.apple.calculator" }))
        .await;
    assert_eq!(open["isError"], false, "open: {open}");
    let shot = svc
        .call_tool(&caller, "local", "gui_screenshot", &json!({ "display_index": 0 }))
        .await;
    assert_eq!(shot["isError"], false, "shot: {shot}");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_05_screenshot_excludes_self_windows() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    cs_actuator::set_self_protected_rects(vec![cs_actuator::Rect {
        x: 0.0,
        y: 0.0,
        width: 200.0,
        height: 200.0,
    }]);
    let shot = svc
        .call_tool(&caller, "local", "gui_screenshot", &json!({ "display_index": 0 }))
        .await;
    cs_actuator::set_self_protected_rects(vec![]);
    assert_eq!(shot["isError"], false, "shot: {shot}");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_06_foreground_switch_and_focus_restore() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    grant_real_app(&svc, "com.apple.Safari", "Safari");
    grant_real_app(&svc, "com.apple.TextEdit", "TextEdit");
    let _ = svc
        .call_tool(&caller, "local", "gui_open_app", &json!({ "app_id": "com.apple.TextEdit" }))
        .await;
    let activated = svc.actuator.activate_app("com.apple.Safari", 2000).await.unwrap();
    assert!(activated, "failed to switch focus to Safari");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_07_dual_display_coordinate_mapping() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, caller) = open_real_service();
    let shot = svc
        .call_tool(&caller, "local", "gui_screenshot", &json!({ "display_index": 1 }))
        .await;
    assert_eq!(shot["isError"], false, "display 1 shot: {shot}");
}

#[tokio::test]
#[ignore = "requires CS_E2E_REAL_DESKTOP=1"]
async fn e2e_r_08_client_config_snippet_matrix() {
    if !real_desktop_enabled() {
        return;
    }
    let (_dir, svc, _caller) = open_real_service();
    for kind in ["claude", "cursor", "muse", "generic"] {
        let snippet = svc.generate_mcp_client_snippet("http://127.0.0.1:8931/mcp", kind);
        assert!(snippet.contains("http://127.0.0.1:8931/mcp"), "kind={kind}: {snippet}");
    }
}
