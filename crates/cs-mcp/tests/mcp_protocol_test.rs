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
async fn mcp_http_2025_06_18_full_protocol_and_security_suite() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    let extra = dir.path().join("extra");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&extra).unwrap();

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        trash_dir: dir.path().join("trash"),
        sandbox_enabled: cfg!(target_os = "macos"),
        default_delay_secs: 0,
        approval_timeout_secs: 10,
        deletion_confirm_timeout_secs: 10,
        ..CoreConfig::default()
    };
    let svc = SandboxService::open(cfg).unwrap();
    svc.set_permission_mode(PermissionMode::Standard).unwrap();
    svc.store.add_static_root(&proj).unwrap();

    let (caller, token) = svc
        .store
        .create_caller(
            "mcp-spec-client",
            "default",
            vec![ToolDomain::Fs, ToolDomain::Cli, ToolDomain::Gui, ToolDomain::Web],
        )
        .unwrap();

    let url = spawn_http_mcp(Arc::clone(&svc)).await;
    let client = reqwest::Client::new();

    // 1. GET /mcp -> 405 with Allow header
    let get_resp = client.get(&url).send().await.unwrap();
    assert_eq!(get_resp.status().as_u16(), 405);
    assert!(get_resp.headers().get("allow").is_some());

    // 2. Cross-origin Origin -> 403 Forbidden (DNS rebinding protection)
    let bad_origin = client
        .post(&url)
        .header("Origin", "https://evil.example")
        .bearer_auth(&token)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status().as_u16(), 403);

    // 3. Missing / invalid Bearer token -> 401
    let no_auth = client
        .post(&url)
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status().as_u16(), 401);

    let bad_auth = client
        .post(&url)
        .bearer_auth("csmcp_invalid_token_1234567890")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_auth.status().as_u16(), 401);

    // 4. initialize -> negotiates version & sets Mcp-Session-Id header
    let init_resp = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "generic-mcp-client", "version": "1.0.0" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(init_resp.status().as_u16(), 200);
    let sid = init_resp
        .headers()
        .get("mcp-session-id")
        .expect("Mcp-Session-Id header")
        .to_str()
        .unwrap()
        .to_string();
    assert!(!sid.is_empty());
    let init_json: Value = init_resp.json().await.unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "computer-sandbox-mcp");

    // 5. notifications/initialized -> 202 Accepted
    let notif = client
        .post(&url)
        .bearer_auth(&token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status().as_u16(), 202);

    // 6. ping -> {}
    let ping: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ping["id"], 2);
    assert_eq!(ping["result"], json!({}));

    // 7. Unknown method -> JSON-RPC -32601; non-object arguments -> -32602
    let unk: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "does/not/exist" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unk["error"]["code"], -32601);

    let bad_args: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "fs_list", "arguments": "not-an-object" }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_args["error"]["code"], -32602);

    // 8. tools/list -> all 22 tools with valid object inputSchema
    let tools_resp: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 22);
    for t in tools {
        assert!(t["name"].is_string());
        assert!(t["description"].is_string());
        assert_eq!(t["inputSchema"]["type"], "object");
    }

    // 9. fs_write -> fs_edit -> fs_grep -> fs_glob -> fs_list -> fs_read
    let file_path = proj.join("app.rs");
    let call_tool = |id: u64, name: &str, args: Value| {
        let c = client.clone();
        let u = url.clone();
        let tok = token.clone();
        let n = name.to_string();
        async move {
            let v: Value = c
                .post(&u)
                .bearer_auth(&tok)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": n, "arguments": args }
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            v["result"].clone()
        }
    };

    let w = call_tool(10, "fs_write", json!({ "path": file_path, "content": "fn main() { println!(\"v1\"); }\n" })).await;
    assert_eq!(w["isError"], false, "{w}");

    let e = call_tool(11, "fs_edit", json!({ "path": file_path, "edits": [{ "old_text": "v1", "new_text": "v2" }] })).await;
    assert_eq!(e["isError"], false, "{e}");
    assert!(e["content"][0]["text"].as_str().unwrap().contains("+1:"));

    let g = call_tool(12, "fs_grep", json!({ "path": proj, "pattern": "v2" })).await;
    assert_eq!(g["isError"], false);
    assert!(g["content"][0]["text"].as_str().unwrap().contains("app.rs"));

    let gl = call_tool(13, "fs_glob", json!({ "cwd": proj, "pattern": "*.rs" })).await;
    assert_eq!(gl["isError"], false);
    assert!(gl["content"][0]["text"].as_str().unwrap().contains("app.rs"));

    let ls = call_tool(14, "fs_list", json!({ "path": proj })).await;
    assert_eq!(ls["isError"], false);

    // 10. fs_delete on workspace root itself is L4 hard denied
    let del_root = call_tool(15, "fs_delete", json!({ "paths": [proj] })).await;
    assert_eq!(del_root["isError"], true);
    assert!(del_root["content"][0]["text"].as_str().unwrap().contains("POLICY_HARD_DENY"));

    // 11. fs_delete on file requires local approval -> approves -> moves to Trash (recoverable!)
    let svc_ap = Arc::clone(&svc);
    let c_del = client.clone();
    let u_del = url.clone();
    let t_del = token.clone();
    let del_task = tokio::spawn(async move {
        let v: Value = c_del
            .post(&u_del)
            .bearer_auth(&t_del)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 16,
                "method": "tools/call",
                "params": { "name": "fs_delete", "arguments": { "paths": [file_path] } }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["result"].clone()
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let pending = svc_ap.list_pending_approvals();
    assert_eq!(pending.len(), 1);
    // Synthetic input rejected!
    assert!(svc_ap
        .resolve_approval(
            &pending[0].approval_id,
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "redteam",
            false,
        )
        .is_err());
    // Physical input approved!
    svc_ap
        .resolve_approval(
            &pending[0].approval_id,
            ApprovalDecision::AllowOnce,
            None,
            None,
            None,
            "ui_local",
            true,
        )
        .unwrap();
    let del_res = del_task.await.unwrap();
    assert_eq!(del_res["isError"], false, "{del_res}");
    assert!(del_res["content"][0]["text"].as_str().unwrap().contains("moved_to_trash"));
    assert!(!proj.join("app.rs").exists());

    // 13. Caller last_seen_at updated in memory snapshot!
    let updated_caller = svc.list_callers().into_iter().find(|c| c.caller_id == caller.caller_id).unwrap();
    assert!(updated_caller.last_seen_at.is_some());

    // 14. Global pause blocks tools/call immediately.
    svc.set_global_paused(true).unwrap();
    let paused_res: Value = client
        .post(&url)
        .bearer_auth(&token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": { "name": "workspace_list_roots", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(paused_res["result"]["isError"], true);
    svc.set_global_paused(false).unwrap();

    // 15. Freeze / Rotate / Revoke / DELETE /mcp
    svc.store.set_caller_frozen(&caller.caller_id, true).unwrap();
    assert_eq!(
        client.post(&url).bearer_auth(&token).json(&json!({ "jsonrpc": "2.0", "id": 20, "method": "ping" })).send().await.unwrap().status().as_u16(),
        401
    );
    svc.store.set_caller_frozen(&caller.caller_id, false).unwrap();
    let new_tok = svc.store.rotate_caller_token(&caller.caller_id).unwrap();
    assert_eq!(
        client.post(&url).bearer_auth(&token).json(&json!({ "jsonrpc": "2.0", "id": 21, "method": "ping" })).send().await.unwrap().status().as_u16(),
        401
    );
    assert_eq!(
        client.delete(&url).bearer_auth(&new_tok).send().await.unwrap().status().as_u16(),
        200
    );
    svc.store.revoke_caller(&caller.caller_id).unwrap();
    assert_eq!(
        client.post(&url).bearer_auth(&new_tok).json(&json!({ "jsonrpc": "2.0", "id": 22, "method": "ping" })).send().await.unwrap().status().as_u16(),
        401
    );

    // 16. Audit hash chain integrity & bundle export
    let report = svc.verify_audit_chain();
    assert!(report.ok, "audit chain failed: {report:?}");
    let bundle_path = dir.path().join("bundle.json");
    svc.export_audit_bundle(&bundle_path, false).unwrap();
    assert!(bundle_path.exists());
}

