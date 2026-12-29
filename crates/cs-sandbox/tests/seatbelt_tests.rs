#![cfg(target_os = "macos")]

use cs_core::{CoreConfig, PolicySnapshot, SandboxTier, ShellNetworkMode};
use cs_sandbox::{run_sandboxed_shell, run_shell_with_options, ShellExecOptions};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn macos_seatbelt_allows_root_read_and_blocks_write_in_readonly() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("hello.txt"), "sandbox-ok").unwrap();

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        sandbox_enabled: true,
        ..CoreConfig::default()
    };
    let mut snap = PolicySnapshot::empty(cfg);
    snap.static_roots.push(proj.canonicalize().unwrap());

    let out = run_sandboxed_shell(
        &snap,
        None,
        Some("cat hello.txt"),
        Some(proj.clone()),
        SandboxTier::Readonly,
        10,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(out.exit_code, Some(0), "stderr: {}", out.stderr_tail);
    assert!(out.stdout_tail.contains("sandbox-ok"));

    let denied_write = run_sandboxed_shell(
        &snap,
        None,
        Some("touch forbidden.txt"),
        Some(proj.clone()),
        SandboxTier::Readonly,
        10,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_ne!(denied_write.exit_code, Some(0));
    assert!(!proj.join("forbidden.txt").exists());
}

#[tokio::test]
async fn macos_seatbelt_extra_read_paths_are_readonly() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    let extra = dir.path().join("extra_ro");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::create_dir_all(&extra).unwrap();
    let extra_file = extra.join("cookie.txt");
    std::fs::write(&extra_file, "secret-cookie-ok").unwrap();

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        sandbox_enabled: true,
        ..CoreConfig::default()
    };
    let mut snap = PolicySnapshot::empty(cfg);
    snap.static_roots.push(proj.canonicalize().unwrap());

    let extra_canon = extra.canonicalize().unwrap();
    let opts = ShellExecOptions {
        tier: SandboxTier::WorkspaceWrite,
        extra_read_paths: vec![extra_canon.clone()],
        network_mode: Some(ShellNetworkMode::None),
        timeout_secs: 10,
        ..Default::default()
    };

    let read_out = run_shell_with_options(
        &snap,
        None,
        Some(&format!("cat '{}'", extra_file.display())),
        Some(proj.clone()),
        opts.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(read_out.exit_code, Some(0), "stderr: {}", read_out.stderr_tail);
    assert!(read_out.stdout_tail.contains("secret-cookie-ok"));

    let write_out = run_shell_with_options(
        &snap,
        None,
        Some(&format!("touch '{}'", extra_canon.join("pwn.txt").display())),
        Some(proj.clone()),
        opts,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_ne!(write_out.exit_code, Some(0));
    assert!(!extra_canon.join("pwn.txt").exists());
}

#[tokio::test]
async fn macos_seatbelt_keychain_read_allows_read_and_denies_write() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();

    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        sandbox_enabled: true,
        ..CoreConfig::default()
    };
    let mut snap = PolicySnapshot::empty(cfg);
    snap.static_roots.push(proj.canonicalize().unwrap());

    let opts = ShellExecOptions {
        tier: SandboxTier::WorkspaceWrite,
        allow_keychain_read: true,
        network_mode: Some(ShellNetworkMode::None),
        timeout_secs: 10,
        ..Default::default()
    };

    let read_kc = run_shell_with_options(
        &snap,
        None,
        Some("ls /Library/Keychains"),
        Some(proj.clone()),
        opts.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(read_kc.exit_code, Some(0), "stderr: {}", read_kc.stderr_tail);

    let sec_cli = run_shell_with_options(
        &snap,
        None,
        Some("/usr/bin/security list-keychains"),
        Some(proj.clone()),
        opts.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        sec_cli.exit_code,
        Some(0),
        "security list-keychains failed; stderr: {}",
        sec_cli.stderr_tail
    );
    assert!(
        sec_cli.stdout_tail.to_ascii_lowercase().contains("keychain"),
        "expected keychain output, got: {}",
        sec_cli.stdout_tail
    );

    if let Some(home) = dirs::home_dir() {
        let user_kc = home.join("Library").join("Keychains");
        if user_kc.exists() {
            let read_user_kc = run_shell_with_options(
                &snap,
                None,
                Some(&format!("ls '{}'", user_kc.display())),
                Some(proj.clone()),
                opts.clone(),
                CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_eq!(read_user_kc.exit_code, Some(0), "stderr: {}", read_user_kc.stderr_tail);

            let write_kc = run_shell_with_options(
                &snap,
                None,
                Some(&format!("touch '{}'", user_kc.join(".cs_write_test").display())),
                Some(proj.clone()),
                opts,
                CancellationToken::new(),
            )
            .await
            .unwrap();
            assert_ne!(write_kc.exit_code, Some(0));
            assert!(!user_kc.join(".cs_write_test").exists());
        }
    }
}

#[tokio::test]
async fn macos_seatbelt_direct_mode_denies_gateway_port() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_port = listener.local_addr().unwrap().port();
    let other_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let other_port = other_listener.local_addr().unwrap().port();

    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let cfg = CoreConfig {
        data_dir: dir.path().join("data"),
        port: gw_port,
        sandbox_enabled: true,
        ..CoreConfig::default()
    };
    let mut snap = PolicySnapshot::empty(cfg);
    snap.static_roots.push(proj.canonicalize().unwrap());

    let opts = ShellExecOptions {
        tier: SandboxTier::WorkspaceWrite,
        network_mode: Some(ShellNetworkMode::Direct),
        deny_gateway_port: Some(gw_port),
        timeout_secs: 10,
        ..Default::default()
    };

    let blocked = run_shell_with_options(
        &snap,
        None,
        Some(&format!(
            "python3 -c \"import socket; s=socket.create_connection(('127.0.0.1', {gw_port}), 2); s.close()\""
        )),
        Some(proj.clone()),
        opts.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_ne!(blocked.exit_code, Some(0), "gateway port should be denied");
    assert_ne!(blocked.exit_code, Some(65), "sandbox-exec syntax error: {}", blocked.stderr_tail);
    assert!(
        blocked.stderr_tail.contains("Operation not permitted")
            || blocked.stderr_tail.contains("PermissionError"),
        "expected Seatbelt permission denial, got: {}",
        blocked.stderr_tail
    );

    let allowed = run_shell_with_options(
        &snap,
        None,
        Some(&format!(
            "python3 -c \"import socket; s=socket.create_connection(('127.0.0.1', {other_port}), 2); s.close()\""
        )),
        Some(proj.clone()),
        opts,
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(allowed.exit_code, Some(0), "other port should succeed; stderr={}", allowed.stderr_tail);
}
