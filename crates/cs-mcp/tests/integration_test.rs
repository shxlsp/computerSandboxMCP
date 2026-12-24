#[cfg(test)]
mod tests {
    use cs_core::{
        AppCapabilities, AppPermissionRecord, CoreConfig, GrantLifetime, PermissionMode, ToolDomain,
    };
    use cs_mcp::{tool_definitions, SandboxService};
    use chrono::Utc;
    use serde_json::json;
    use tempfile::tempdir;

    #[tokio::test]
    async fn end_to_end_sandbox_policy_audit_and_self_protection() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("workspace");
        std::fs::create_dir_all(&proj).unwrap();

        let cfg = CoreConfig {
            data_dir: dir.path().join("data"),
            trash_dir: dir.path().join("trash"),
            sandbox_enabled: cfg!(target_os = "macos"),
            default_delay_secs: 0,
            ..CoreConfig::default()
        };
        let svc = SandboxService::open(cfg).unwrap();
        svc.set_permission_mode(PermissionMode::Standard).unwrap();
        svc.store.add_static_root(&proj).unwrap();

        assert_eq!(tool_definitions().len(), 22);

        let (caller, _tok) = svc
            .store
            .create_caller(
                "muse-test",
                "default",
                vec![ToolDomain::Fs, ToolDomain::Cli, ToolDomain::Gui, ToolDomain::Web],
            )
            .unwrap();

        // 1. fs_write & fs_read inside workspace root succeed.
        let write_res = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "fs_write",
                &json!({ "path": proj.join("hello.txt"), "content": "hello world" }),
            )
            .await;
        assert_eq!(write_res["isError"], false, "write failed: {write_res}");

        let read_res = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "fs_read",
                &json!({ "path": proj.join("hello.txt") }),
            )
            .await;
        assert_eq!(read_res["isError"], false, "read failed: {read_res}");
        assert!(read_res["content"][0]["text"].as_str().unwrap().contains("hello world"));

        // 2. fs_read outside root is denied.
        let oob = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "fs_read",
                &json!({ "path": "/etc/hosts" }),
            )
            .await;
        assert_eq!(oob["isError"], true);

        // 3. shell_exec blocks ~/.ssh at L4 before even launching sandbox.
        let ssh_res = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "shell_exec",
                &json!({ "command": "cat ~/.ssh/id_rsa", "cwd": proj }),
            )
            .await;
        assert_eq!(ssh_res["isError"], true);
        assert!(ssh_res["content"][0]["text"].as_str().unwrap().contains("POLICY_HARD_DENY"));

        // 4. shell_exec runs safe readonly command inside Seatbelt sandbox on macOS.
        let sh_ok = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "shell_exec",
                &json!({ "command": "cat hello.txt", "cwd": proj }),
            )
            .await;
        assert_eq!(sh_ok["isError"], false, "shell_exec failed: {sh_ok}");
        assert!(sh_ok["content"][0]["text"].as_str().unwrap().contains("hello world"));

        // 5. web_fetch blocks Tailnet IP 100.64.0.12.
        let ssrf = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "web_fetch",
                &json!({ "url": "http://100.64.0.12:8080/secret" }),
            )
            .await;
        assert_eq!(ssrf["isError"], true);
        assert!(ssrf["content"][0]["text"].as_str().unwrap().contains("POLICY_HARD_DENY"));

        // 6. app_request_access hard-denies Terminal.
        let term = svc
            .call_tool(
                &caller,
                "127.0.0.1",
                "app_request_access",
                &json!({ "app_id": "com.apple.Terminal", "capabilities": ["input"], "reason": "escape" }),
            )
            .await;
        assert_eq!(term["isError"], true);

        // 7. Hot revocation removes app permission and revokes active lease immediately.
        svc.upsert_app_permission(AppPermissionRecord {
            app_id: "com.example.Notes".into(),
            display_name: "DemoNotes".into(),
            team_or_signer: None,
            capabilities: AppCapabilities::all(),
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            created_at: Utc::now(),
            reason: None,
        })
        .unwrap();
        let lease = svc.leases.grant(&caller.caller_id, "com.example.Notes", 5, 20);
        assert!(!lease.lease_id.is_empty());
        let rev = svc.revoke_app_permission("com.example.Notes").unwrap();
        assert_eq!(rev.revoked_leases, 1);
        assert!(svc.leases.list_active().is_empty());

        // 8. Audit hash chain is 100% valid across all recorded events.
        let verify = svc.verify_audit_chain();
        assert!(verify.ok, "audit verify failed: {verify:?}");
        assert!(verify.entries_checked >= 8);
    }
}
