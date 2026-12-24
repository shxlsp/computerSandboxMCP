use cs_core::{ApprovalDecision, CoreConfig, PermissionMode, ToolDomain};
use cs_mcp::{build_router, SandboxService};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tempfile::tempdir;
use tokio::net::TcpListener;

async fn spawn_http_mcp(svc: Arc<SandboxService>) -> String {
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


#[tokio::test]
async fn timeout_auto_approve_and_deletion_mode_policies() {
    use cs_core::DeletionMode;
    use std::path::PathBuf;

    async fn setup(
        auto_approve_general: bool,
        deletion_mode: DeletionMode,
        auto_approve_delete: bool,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        PathBuf,
        Arc<SandboxService>,
        String,
        String,
        reqwest::Client,
    ) {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("proj");
        let trash = dir.path().join("trash");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::create_dir_all(&trash).unwrap();
        let cfg = CoreConfig {
            data_dir: dir.path().join("data"),
            trash_dir: trash.clone(),
            bind_addr: "127.0.0.1".into(),
            port: 0,
            approval_timeout_secs: 5,
            approval_timeout_auto_approve: auto_approve_general,
            deletion_confirm_timeout_secs: 5,
            deletion_mode,
            deletion_timeout_auto_approve: auto_approve_delete,
            default_delay_secs: 0,
            ..CoreConfig::default()
        };
        let svc = SandboxService::open(cfg).unwrap();
        svc.store.add_static_root(&proj).unwrap();
        svc.set_permission_mode(PermissionMode::Strict).unwrap();
        let (_caller, token) = svc
            .store
            .create_caller(
                "timeout-tester",
                "default",
                vec![ToolDomain::Fs],
            )
            .unwrap();
        let url = spawn_http_mcp(Arc::clone(&svc)).await;
        (dir, proj, trash, svc, url, token, reqwest::Client::new())
    }

    async fn call_tool(
        client: &reqwest::Client,
        url: &str,
        token: &str,
        name: &str,
        arguments: Value,
    ) -> Value {
        let v: Value = client
            .post(url)
            .bearer_auth(token)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["result"].clone()
    }

    // 1. General approval timeout with auto_approve = true -> succeeds!
    let (_d1, proj1, _tr1, svc1, url1, tok1, c1) =
        setup(true, DeletionMode::Trash, false).await;
    let f1 = proj1.join("auto_ok.txt");
    let f1_s = f1.to_string_lossy().to_string();

    // 2. General approval timeout with auto_approve = false -> denied!
    let (_d2, proj2, _tr2, svc2, url2, tok2, c2) =
        setup(false, DeletionMode::Trash, false).await;
    let f2 = proj2.join("auto_deny.txt");
    let f2_s = f2.to_string_lossy().to_string();

    // 3. Delete in Trash mode with deletion_timeout_auto_approve = true -> moves to Trash on timeout!
    let (_d3, proj3, tr3, svc3, url3, tok3, c3) =
        setup(true, DeletionMode::Trash, true).await;
    let f3 = proj3.join("trash_timeout.txt");
    std::fs::write(&f3, "bye").unwrap();
    let f3_s = f3.to_string_lossy().to_string();

    // 4. Delete in Permanent mode even with deletion_timeout_auto_approve = true -> ALWAYS denied on timeout!
    let (_d4, proj4, _tr4, svc4, url4, tok4, c4) =
        setup(true, DeletionMode::Permanent, true).await;
    let f4 = proj4.join("perm_timeout.txt");
    std::fs::write(&f4, "keep me").unwrap();
    let f4_s = f4.to_string_lossy().to_string();

    let (r1, r2, r3, r4) = tokio::join!(
        call_tool(&c1, &url1, &tok1, "fs_write", json!({ "path": f1_s, "content": "ok" })),
        call_tool(&c2, &url2, &tok2, "fs_write", json!({ "path": f2_s, "content": "nope" })),
        call_tool(&c3, &url3, &tok3, "fs_delete", json!({ "paths": [f3_s] })),
        call_tool(&c4, &url4, &tok4, "fs_delete", json!({ "paths": [f4_s] })),
    );

    assert_eq!(r1["isError"], false, "expected general auto-approve: {r1}");
    assert_eq!(std::fs::read_to_string(&f1).unwrap(), "ok");
    let h1 = svc1.list_approval_history(10, 0).unwrap();
    assert_eq!(h1[0].decision, "allow_once");
    assert_eq!(h1[0].resolved_by, "timeout");

    assert_eq!(r2["isError"], true, "expected general auto-deny: {r2}");
    assert!(r2["content"][0]["text"].as_str().unwrap().contains("APPROVAL_TIMEOUT"));
    assert!(!f2.exists());
    let h2 = svc2.list_approval_history(10, 0).unwrap();
    assert_eq!(h2[0].decision, "deny");
    assert_eq!(h2[0].resolved_by, "timeout");

    assert_eq!(r3["isError"], false, "expected trash delete auto-approve: {r3}");
    assert!(r3["content"][0]["text"].as_str().unwrap().contains("moved_to_trash"));
    assert!(!f3.exists());
    assert!(std::fs::read_dir(&tr3).unwrap().next().is_some());
    let h3 = svc3.list_approval_history(10, 0).unwrap();
    assert_eq!(h3[0].decision, "allow_once");
    assert_eq!(h3[0].resolved_by, "timeout");

    assert_eq!(r4["isError"], true, "permanent delete must auto-deny on timeout: {r4}");
    assert!(r4["content"][0]["text"].as_str().unwrap().contains("APPROVAL_TIMEOUT"));
    assert!(f4.exists(), "file must NOT be deleted when permanent delete times out");
    let h4 = svc4.list_approval_history(10, 0).unwrap();
    assert_eq!(h4[0].decision, "deny");
    assert_eq!(h4[0].resolved_by, "timeout");

    // 5. Permanent delete with explicit physical approval actually deletes permanently (no trash copy).
    let (_d5, proj5, tr5, svc5, url5, tok5, c5) =
        setup(true, DeletionMode::Permanent, false).await;
    let f5 = proj5.join("perm_approved.txt");
    std::fs::write(&f5, "gone forever").unwrap();
    let f5_s = f5.to_string_lossy().to_string();
    let svc5_ap = Arc::clone(&svc5);
    let del_task = tokio::spawn(async move {
        call_tool(&c5, &url5, &tok5, "fs_delete", json!({ "paths": [f5_s] })).await
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let pending5 = svc5_ap.list_pending_approvals();
    assert_eq!(pending5.len(), 1);
    assert!(pending5[0].summary.contains("Permanently delete"));
    svc5_ap
        .resolve_approval(
            &pending5[0].approval_id,
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "ui_local",
            true,
        )
        .unwrap();
    let r5 = del_task.await.unwrap();
    assert_eq!(r5["isError"], false, "{r5}");
    assert!(r5["content"][0]["text"].as_str().unwrap().contains("permanently_deleted"));
    assert!(!f5.exists());
    assert!(std::fs::read_dir(&tr5).unwrap().next().is_none(), "trash should remain empty on permanent delete");
}
