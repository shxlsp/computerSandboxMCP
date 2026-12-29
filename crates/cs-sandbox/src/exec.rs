use crate::egress_proxy::EgressProxy;
use crate::seatbelt::{build_seatbelt_profile_with_options, profile_sha256, sandbox_exec_path, SeatbeltOptions};
use cs_core::{CsError, CsResult, PolicySnapshot, SandboxTier, ShellNetworkMode};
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

#[derive(Debug, Clone)]
pub struct ShellExecOptions {
    pub tier: SandboxTier,
    pub tier_label: Option<String>,
    pub trusted_host: bool,
    pub allow_cwd_outside_roots: bool,
    pub extra_read_paths: Vec<PathBuf>,
    pub allow_keychain_read: bool,
    pub network_mode: Option<ShellNetworkMode>,
    pub allowed_domains: Vec<String>,
    pub allow_rfc1918: bool,
    pub deny_gateway_port: Option<u16>,
    pub timeout_secs: u64,
}

impl Default for ShellExecOptions {
    fn default() -> Self {
        Self {
            tier: SandboxTier::Readonly,
            tier_label: None,
            trusted_host: false,
            allow_cwd_outside_roots: false,
            extra_read_paths: Vec::new(),
            allow_keychain_read: false,
            network_mode: None,
            allowed_domains: Vec::new(),
            allow_rfc1918: false,
            deny_gateway_port: None,
            timeout_secs: 60,
        }
    }
}

const MAX_TAIL_BYTES: usize = 64 * 1024;

/// Execute a command inside the OS-level hard sandbox (macOS Seatbelt / Windows AppContainer stub).
pub async fn run_sandboxed_shell(
    snap: &PolicySnapshot,
    argv: Option<&[String]>,
    raw_command: Option<&str>,
    cwd: Option<PathBuf>,
    tier: SandboxTier,
    timeout_secs: u64,
    cancel: CancellationToken,
) -> CsResult<ShellOutput> {
    let opts = ShellExecOptions {
        tier,
        timeout_secs,
        ..Default::default()
    };
    run_shell_with_options(snap, argv, raw_command, cwd, opts, cancel).await
}

/// Extended shell executor supporting allowlist Seatbelt extensions and `trusted_host` mode.
pub async fn run_shell_with_options(
    snap: &PolicySnapshot,
    argv: Option<&[String]>,
    raw_command: Option<&str>,
    cwd: Option<PathBuf>,
    opts: ShellExecOptions,
    cancel: CancellationToken,
) -> CsResult<ShellOutput> {
    let working_dir = match cwd {
        Some(p) => {
            let c = p.canonicalize()?;
            if !opts.allow_cwd_outside_roots && !snap.is_inside_roots(&c) {
                return Err(CsError::out_of_bounds("cwd outside effective workspace roots"));
            }
            c
        }
        None => snap
            .effective_roots()
            .first()
            .cloned()
            .or_else(|| opts.trusted_host.then(dirs::home_dir).flatten())
            .ok_or_else(|| CsError::out_of_bounds("no workspace roots configured"))?,
    };

    let _proxy = if opts.trusted_host {
        None
    } else if opts.network_mode == Some(ShellNetworkMode::Proxy) {
        Some(EgressProxy::start_with_options(opts.allowed_domains.clone(), opts.allow_rfc1918).await?)
    } else if opts.network_mode.is_none() && opts.tier == SandboxTier::NetworkWrite {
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

    let use_sandbox = !opts.trusted_host && snap.config.sandbox_enabled;
    let mut profile_hash = None;
    let mut cmd = if use_sandbox {
        #[cfg(target_os = "macos")]
        {
            let sb = sandbox_exec_path().ok_or_else(|| {
                CsError::sandbox("sandbox-exec unavailable; refusing to run unsandboxed")
            })?;
            let sb_opts = SeatbeltOptions {
                extra_read_paths: opts.extra_read_paths.clone(),
                allow_keychain_read: opts.allow_keychain_read,
                network_mode: opts.network_mode,
                deny_gateway_port: opts.deny_gateway_port,
                rule_cwd: opts.allow_cwd_outside_roots.then(|| working_dir.clone()),
            };
            let profile = build_seatbelt_profile_with_options(
                opts.tier,
                snap,
                _proxy.as_ref().map(|p| p.port),
                &sb_opts,
            );
            profile_hash = Some(profile_sha256(&profile));
            let mut c = Command::new(sb);
            c.arg("-p").arg(profile).arg("--").arg(&program).args(&args);
            c
        }
        #[cfg(target_os = "windows")]
        {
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

    cmd.env_remove("MAC_TERMINAL_TOKEN");
    cmd.env_remove("CSMCP_TOKEN");
    if let Some(ref proxy) = _proxy {
        let url = proxy.proxy_url();
        cmd.env("HTTP_PROXY", &url);
        cmd.env("HTTPS_PROXY", &url);
        cmd.env("http_proxy", &url);
        cmd.env("https_proxy", &url);
        cmd.env("NODE_USE_ENV_PROXY", "1");
    }

    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        CsError::internal(format!("failed to spawn process '{program}': {e}"))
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
    let timeout = Duration::from_secs(opts.timeout_secs.clamp(1, 3600));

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

    let sandbox_tier = if opts.trusted_host {
        opts.tier_label.unwrap_or_else(|| "host-trusted".to_string())
    } else if snap.config.sandbox_enabled {
        opts.tier_label.unwrap_or_else(|| opts.tier.as_str().to_string())
    } else {
        "DISABLED-BY-CONFIG".to_string()
    };

    Ok(ShellOutput {
        exit_code,
        timed_out,
        cancelled,
        sandbox_tier,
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

