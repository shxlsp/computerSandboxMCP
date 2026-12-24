use cs_core::{ApprovalDecision, CoreConfig, ToolDomain};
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
async fn workspace_access_request_ttl_and_permanent_promotion() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    let extra = dir.path().join("extra");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&extra).unwrap();
    let cfg = CoreConfig { data_dir: dir.path().join("data"), trash_dir: dir.path().join("trash"), approval_timeout_secs: 10, ..CoreConfig::default() };
    let svc = SandboxService::open(cfg).unwrap();
    svc.store.add_static_root(&proj).unwrap();
    let (_caller, token) = svc.store.create_caller("ws-tester", "default", vec![ToolDomain::Fs]).unwrap();
    let url = spawn_http_mcp(Arc::clone(&svc)).await;
    let client = reqwest::Client::new();

    // 12. workspace_request_access honors user-chosen TTL (120s instead of caller's 86400s)
    let req_res: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": {
                "name": "workspace_request_access",
                "arguments": { "path": extra, "reason": "read docs", "ttl_seconds": 86400 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let parsed_req: Value = serde_json::from_str(req_res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let rid = parsed_req["request_id"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let p_wr = svc.list_pending_approvals();
    assert_eq!(p_wr.len(), 1);
    svc.resolve_approval(
        &p_wr[0].approval_id,
        ApprovalDecision::ApproveTtl,
        None,
        None,
        Some(120),
        "ui_local",
        true,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let poll: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "tools/call",
            "params": { "name": "workspace_get_access_request", "arguments": { "request_id": rid } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(poll["result"]["content"][0]["text"].as_str().unwrap().contains("\"approved\""));
    let roots = svc.list_workspace_roots();
    assert_eq!(roots.temp_grants.len(), 1);
    let secs_left = (roots.temp_grants[0].expires_at - roots.temp_grants[0].granted_at).num_seconds();
    assert!((110..=130).contains(&secs_left), "expected ~120s TTL, got {secs_left}");

    // 12b. Local approver can promote workspace_request_access to permanent static root (ttl_seconds = Some(0))
    let perm_dir = dir.path().join("perm_extra");
    std::fs::create_dir_all(&perm_dir).unwrap();
    let req_perm: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 180,
            "method": "tools/call",
            "params": {
                "name": "workspace_request_access",
                "arguments": { "path": perm_dir, "reason": "permanent workspace", "ttl_seconds": 86400 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let parsed_perm: Value = serde_json::from_str(req_perm["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let perm_rid = parsed_perm["request_id"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let p_perm = svc.list_pending_approvals();
    assert_eq!(p_perm.len(), 1);
    svc.resolve_approval(
        &p_perm[0].approval_id,
        ApprovalDecision::ApproveTtl,
        None,
        None,
        Some(0),
        "ui_local",
        true,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let poll_perm: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 181,
            "method": "tools/call",
            "params": { "name": "workspace_get_access_request", "arguments": { "request_id": perm_rid } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let poll_perm_body: Value = serde_json::from_str(poll_perm["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(poll_perm_body["status"], "approved");
    assert_eq!(poll_perm_body["detail"], "permanent");
    assert!(poll_perm_body["expires_at"].is_null());
    let perm_canon = perm_dir.canonicalize().unwrap();
    assert!(svc.list_workspace_roots().static_roots.contains(&perm_canon));

    // 12c. Agent may explicitly request permanent: true; local approval with None honors it as permanent
    let req_perm_dir = dir.path().join("agent_req_perm");
    std::fs::create_dir_all(&req_perm_dir).unwrap();
    let req_perm2: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 182,
            "method": "tools/call",
            "params": {
                "name": "workspace_request_access",
                "arguments": { "path": req_perm_dir, "reason": "long-term workspace", "permanent": true }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let parsed_perm2: Value = serde_json::from_str(req_perm2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let perm_rid2 = parsed_perm2["request_id"].as_str().unwrap().to_string();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let p_perm2 = svc.list_pending_approvals();
    assert_eq!(p_perm2.len(), 1);
    assert_eq!(p_perm2[0].args_sanitized["permanent"], true);
    svc.resolve_approval(
        &p_perm2[0].approval_id,
        ApprovalDecision::ApproveTtl,
        None,
        None,
        None,
        "ui_local",
        true,
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let poll_perm2: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 183,
            "method": "tools/call",
            "params": { "name": "workspace_get_access_request", "arguments": { "request_id": perm_rid2 } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let poll_perm2_body: Value = serde_json::from_str(poll_perm2["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(poll_perm2_body["status"], "approved");
    assert_eq!(poll_perm2_body["detail"], "permanent");
    assert!(svc.list_workspace_roots().static_roots.contains(&req_perm_dir.canonicalize().unwrap()));

}
