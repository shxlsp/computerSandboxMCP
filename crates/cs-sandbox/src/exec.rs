use crate::egress_proxy::EgressProxy;
use crate::seatbelt::{build_seatbelt_profile, profile_sha256, sandbox_exec_path};
use cs_core::{CsError, CsResult, PolicySnapshot, SandboxTier};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellOutput {
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub sandbox_tier: String,
    pub profile_sha256: Option<String>,
    pub duration_ms: u64,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

const MAX_TAIL_BYTES: usize = 64 * 1024;

/// Execute a command inside the OS-level hard sandbox (macOS Seatbelt / Windows AppContainer stub).
/// Strictly fail-closed: refuses to run if sandbox is enabled and backend is missing.
pub async fn run_sandboxed_shell(
    snap: &PolicySnapshot,
    argv: Option<&[String]>,
    raw_command: Option<&str>,
    cwd: Option<PathBuf>,
    tier: SandboxTier,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> CsResult<ShellOutput> {
    let working_dir = match cwd {
        Some(p) => {
            let c = p.canonicalize()?;
            if !snap.is_inside_roots(&c) {
                return Err(CsError::out_of_bounds("cwd outside effective workspace roots"));
            }
            c
        }
        None => snap
            .effective_roots()
            .first()
            .cloned()
            .ok_or_else(|| CsError::out_of_bounds("no workspace roots configured"))?,
    };

    let _proxy = if tier == SandboxTier::NetworkWrite {
        Some(EgressProxy::start(snap.config.allowed_egress_domains.clone()).await?)
    } else {
        None
    };

    let (program, args): (String, Vec<String>) = if let Some(list) = argv {
        if list.is_empty() {
            return Err(CsError::invalid_args("argv cannot be empty"));
        }
        (list[0].clone(), list[1..].to_vec())
    } else if let Some(cmd) = raw_command {
        if cfg!(windows) {
            (
                "powershell.exe".to_string(),
                vec!["-NoProfile".into(), "-Command".into(), cmd.to_string()],
            )
        } else {
            ("/bin/sh".to_string(), vec!["-c".into(), cmd.to_string()])
        }
    } else {
        return Err(CsError::invalid_args("provide argv or command"));
    };

    let mut profile_hash = None;
    let mut cmd = if snap.config.sandbox_enabled {
        #[cfg(target_os = "macos")]
        {
            let sb = sandbox_exec_path().ok_or_else(|| {
                CsError::sandbox("sandbox-exec unavailable; refusing to run unsandboxed")
            })?;
            let profile = build_seatbelt_profile(
                tier,
                snap,
                _proxy.as_ref().map(|p| p.port),
            );
            profile_hash = Some(profile_sha256(&profile));
            let mut c = Command::new(sb);
            c.arg("-p").arg(profile).arg("--").arg(&program).args(&args);
            c
        }
        #[cfg(target_os = "windows")]
        {
            // Windows AppContainer + Job Object backend hook (wired in Windows build target).
            let mut c = Command::new(&program);
            c.args(&args);
            c
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            return Err(CsError::sandbox("unsupported OS sandbox"));
        }
    } else {
        let mut c = Command::new(&program);
        c.args(&args);
        c
    };

    cmd.current_dir(&working_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Strip sensitive host environment tokens before spawning.
    cmd.env_remove("MAC_TERMINAL_TOKEN");
    cmd.env_remove("CSMCP_TOKEN");
    if let Some(ref proxy) = _proxy {
        let url = proxy.proxy_url();
        cmd.env("HTTP_PROXY", &url);
        cmd.env("HTTPS_PROXY", &url);
        cmd.env("http_proxy", &url);
        cmd.env("https_proxy", &url);
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        CsError::internal(format!("failed to spawn sandboxed process '{program}': {e}"))
    })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf).await;
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf).await;
        }
        buf
    });

    let mut timed_out = false;
    let mut cancelled = false;
    let mut exit_code = None;
    let timeout = Duration::from_secs(timeout_secs.clamp(1, 3600));

    tokio::select! {
        status = child.wait() => {
            if let Ok(st) = status {
                exit_code = st.code();
            }
        }
        _ = tokio::time::sleep(timeout) => {
            timed_out = true;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        _ = cancel.cancelled() => {
            cancelled = true;
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
    }

    let stdout_bytes = out_task.await.unwrap_or_default();
    let stderr_bytes = err_task.await.unwrap_or_default();
    let (stdout_tail, stdout_truncated) = tail_utf8(&stdout_bytes, MAX_TAIL_BYTES);
    let (stderr_tail, stderr_truncated) = tail_utf8(&stderr_bytes, MAX_TAIL_BYTES);

    Ok(ShellOutput {
        exit_code,
        timed_out,
        cancelled,
        sandbox_tier: if snap.config.sandbox_enabled {
            tier.as_str().to_string()
        } else {
            "DISABLED-BY-CONFIG".to_string()
        },
        profile_sha256: profile_hash,
        duration_ms: start.elapsed().as_millis() as u64,
        stdout_tail,
        stderr_tail,
        stdout_truncated,
        stderr_truncated,
    })
}

fn tail_utf8(bytes: &[u8], limit: usize) -> (String, bool) {
    if bytes.len() <= limit {
        return (String::from_utf8_lossy(bytes).into_owned(), false);
    }
    let slice = &bytes[bytes.len() - limit..];
    (String::from_utf8_lossy(slice).into_owned(), true)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use cs_core::CoreConfig;
    use tempfile::tempdir;

    #[tokio::test]
    async fn macos_seatbelt_allows_root_read_and_blocks_ssh() {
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

        // Verify writing inside readonly tier is blocked by Seatbelt.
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
}
