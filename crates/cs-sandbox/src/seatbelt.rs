use cs_core::{CsError, CsResult, PolicySnapshot, SandboxTier, ShellNetworkMode};
use std::path::{Path, PathBuf};

#[cfg(target_os = "macos")]
const SYSTEM_READ: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/System",
    "/Library",
    "/opt/homebrew",
    "/usr/local",
    "/opt/local",
    "/Applications",
    "/private/etc",
    "/private/var/db/dyld",
    "/private/var/db/timezone",
    "/private/var/select",
    "/dev/null",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
];

#[derive(Debug, Clone, Default)]
pub struct SeatbeltOptions {
    pub extra_read_paths: Vec<PathBuf>,
    pub allow_keychain_read: bool,
    pub network_mode: Option<ShellNetworkMode>,
    pub deny_gateway_port: Option<u16>,
    pub rule_cwd: Option<PathBuf>,
}

pub fn sbpl_escape(path: &Path) -> String {
    let s = path.to_string_lossy();
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn sandbox_exec_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let p = PathBuf::from("/usr/bin/sandbox-exec");
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Generate a macOS Seatbelt (SBPL) profile with `deny default` and trailing `deny` rules.
pub fn build_seatbelt_profile(
    tier: SandboxTier,
    snap: &PolicySnapshot,
    egress_proxy_port: Option<u16>,
) -> String {
    build_seatbelt_profile_with_options(tier, snap, egress_proxy_port, &SeatbeltOptions::default())
}

pub fn build_seatbelt_profile_with_options(
    tier: SandboxTier,
    snap: &PolicySnapshot,
    egress_proxy_port: Option<u16>,
    opts: &SeatbeltOptions,
) -> String {
    let roots = snap.effective_roots();
    let mut lines = vec![
        format!("; Computer Sandbox MCP Seatbelt profile tier={}", tier.as_str()),
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-exec*)".to_string(),
        "(allow process-fork)".to_string(),
        "(allow process-info* (target same-sandbox))".to_string(),
        "(allow signal (target same-sandbox))".to_string(),
        "(allow mach-priv-task-port (target same-sandbox))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow user-preference-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        "(allow ipc-posix-shm)".to_string(),
        "(allow ipc-posix-sem)".to_string(),
        "(allow pseudo-tty)".to_string(),
        "(allow file-read-data file-write-data file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\") (literal \"/dev/ptmx\"))".to_string(),
        "(allow file-read* (literal \"/\"))".to_string(),
        "(allow file-read-metadata (vnode-type DIRECTORY))".to_string(),
        "(allow file-read-metadata (literal \"/var\") (literal \"/etc\") (literal \"/tmp\") (literal \"/home\"))".to_string(),
    ];

    #[cfg(target_os = "macos")]
    {
        let sys_rules = SYSTEM_READ
            .iter()
            .map(|p| format!("(subpath {})", sbpl_escape(Path::new(p))))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!("(allow file-read* file-map-executable {sys_rules})"));
    }

    let home_dir = dirs::home_dir();
    if let Some(ref home) = home_dir {
        lines.push(format!(
            "(allow file-read* (literal {}) (subpath {}))",
            sbpl_escape(&home.join(".gitconfig")),
            sbpl_escape(&home.join(".config").join("git"))
        ));
    }

    // Roots read + map-exec
    if !roots.is_empty() {
        let root_rules = roots
            .iter()
            .map(|r| format!("(subpath {})", sbpl_escape(r)))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push(format!("(allow file-read* file-map-executable {root_rules})"));
    }

    // Allowlist rule cwd read-only + map-exec (writes stay strictly limited to roots/tmp/caches).
    if let Some(ref rcwd) = opts.rule_cwd {
        lines.push(format!(
            "(allow file-read* file-map-executable (subpath {}))",
            sbpl_escape(rcwd)
        ));
    }

    // Allowlist extra read-only paths (never writable).
    if !opts.extra_read_paths.is_empty() {
        let extra = opts
            .extra_read_paths
            .iter()
            .map(|p| format!("(subpath {})", sbpl_escape(p)))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push("; allowlist extra read-only paths".to_string());
        lines.push(format!("(allow file-read* {extra})"));
    }

    // Optional read-only keychain access for allowlist rules (writes remain denied).
    if opts.allow_keychain_read {
        let mut kc_rules = vec![
            format!("(subpath {})", sbpl_escape(Path::new("/Library/Keychains"))),
            format!("(subpath {})", sbpl_escape(Path::new("/private/var/db/mds"))),
        ];
        if let Some(ref home) = home_dir {
            kc_rules.push(format!(
                "(subpath {})",
                sbpl_escape(&home.join("Library").join("Keychains"))
            ));
            kc_rules.push(format!(
                "(literal {})",
                sbpl_escape(
                    &home
                        .join("Library")
                        .join("Preferences")
                        .join("com.apple.security.plist")
                )
            ));
        }
        lines.push("; allowlist read-only keychain access".to_string());
        lines.push(format!("(allow file-read* {})", kc_rules.join(" ")));
        // macOS Security.framework / `security` CLI requires write access to per-user MDS cache.
        lines.push(
            "(allow file-read* file-write* (regex #\"^/private/var/folders/[^/]+/[^/]+/C/mds\"))"
                .to_string(),
        );
    }

    // Write rules: workspace roots + tmp + caches (never extra_read_paths or keychains).
    let allow_writes = !matches!(tier, SandboxTier::Readonly) || opts.network_mode.is_some();
    if allow_writes {
        lines.push("(allow file-read* file-write* (literal \"/private/tmp\") (literal \"/tmp\") (subpath \"/private/tmp\") (subpath \"/tmp\"))".to_string());
        lines.push("(allow file-read* file-write* (regex #\"^/private/var/folders/[^/]+/[^/]+/T/\"))".to_string());
        let mut writes: Vec<String> = roots
            .iter()
            .map(|r| format!("(subpath {})", sbpl_escape(r)))
            .collect();
        for c in &snap.config.cache_dirs {
            lines.push(format!("(allow file-read* (subpath {}))", sbpl_escape(c)));
            writes.push(format!("(subpath {})", sbpl_escape(c)));
        }
        if !writes.is_empty() {
            lines.push(format!("(allow file-write* {})", writes.join(" ")));
        }
    }

    // Network rules: explicit allowlist network_mode overrides tier defaults.
    match opts.network_mode {
        Some(ShellNetworkMode::None) => {
            emit_localhost_network(&mut lines);
        }
        Some(ShellNetworkMode::Proxy) => {
            emit_proxy_network(&mut lines, egress_proxy_port);
        }
        Some(ShellNetworkMode::Direct) => {
            lines.push("; allowlist network_mode=direct (gateway port denied below)".to_string());
            lines.push("(allow network-outbound)".to_string());
            lines.push("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_string());
            if let Some(port) = opts.deny_gateway_port {
                // macOS Seatbelt SBPL only accepts `localhost:<port>` or `*:<port>` (not literal `127.0.0.1:<port>`);
                // `localhost:<port>` blocks 127.0.0.1, localhost, and ::1 on that port.
                lines.push(format!(
                    "(deny network-outbound (remote ip \"localhost:{port}\"))"
                ));
            }
        }
        None => match tier {
            SandboxTier::Readonly => {
                lines.push("; readonly tier: no writes except /dev/null, no network".to_string());
                lines.push("(deny network*)".to_string());
            }
            SandboxTier::WorkspaceWrite => {
                emit_localhost_network(&mut lines);
            }
            SandboxTier::NetworkWrite => {
                emit_proxy_network(&mut lines, egress_proxy_port);
            }
        },
    }

    // Trailing DENY rules ALWAYS win (deny beats allow).
    let keychains_path = home_dir
        .as_ref()
        .map(|h| h.join("Library").join("Keychains"));
    let deny_read: Vec<PathBuf> = snap
        .all_deny_read_paths()
        .into_iter()
        .filter(|p| {
            if opts.allow_keychain_read {
                if let Some(ref kc) = keychains_path {
                    if p == kc {
                        return false;
                    }
                }
            }
            true
        })
        .collect();
    if !deny_read.is_empty() {
        let dr = deny_read
            .iter()
            .map(|p| format!("(subpath {})", sbpl_escape(p)))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push("; DENY read (overrides all allows above)".to_string());
        lines.push(format!("(deny file-read* file-map-executable {dr})"));
    }

    let mut deny_write = snap.all_deny_write_paths();
    for p in &opts.extra_read_paths {
        deny_write.push(p.clone());
    }
    if opts.allow_keychain_read {
        deny_write.push(PathBuf::from("/Library/Keychains"));
        deny_write.push(PathBuf::from("/private/var/db/mds"));
        if let Some(ref kc) = keychains_path {
            deny_write.push(kc.clone());
        }
    }
    if !deny_write.is_empty() {
        let dw = deny_write
            .iter()
            .map(|p| format!("(subpath {})", sbpl_escape(p)))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push("; DENY write (overrides all allows above)".to_string());
        lines.push(format!("(deny file-write* {dw})"));
    }
    lines.push("(deny file-write* (regex #\"/\\.git/(hooks|config)(/|$)\"))".to_string());
    lines.push("\n".to_string());
    lines.join("\n")
}

fn emit_localhost_network(lines: &mut Vec<String>) {
    lines.push("(allow network-bind (local ip \"localhost:*\"))".to_string());
    lines.push("(allow network-bind (local unix))".to_string());
    lines.push("(allow network-inbound (local unix))".to_string());
    lines.push("(allow network-inbound (local ip \"localhost:*\"))".to_string());
    lines.push("(deny network-outbound)".to_string());
    lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
    lines.push("(allow network-outbound (remote unix))".to_string());
}

fn emit_proxy_network(lines: &mut Vec<String>, egress_proxy_port: Option<u16>) {
    if let Some(proxy_port) = egress_proxy_port {
        lines.push("(deny network-outbound)".to_string());
        lines.push(format!(
            "(allow network-outbound (remote ip \"localhost:{proxy_port}\"))"
        ));
        lines.push("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_string());
    } else {
        lines.push("(allow network-outbound)".to_string());
        lines.push("(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))".to_string());
    }
}

/// Fail-closed check verifying the platform OS sandbox backend is ready.
pub fn check_sandbox_available(enabled: bool) -> CsResult<String> {
    if !enabled {
        return Ok("disabled-by-config".to_string());
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(p) = sandbox_exec_path() {
            return Ok(format!("macos-seatbelt ({})", p.display()));
        }
        return Err(CsError::sandbox(
            "sandbox-exec not found; refusing to run unsandboxed (fail closed)",
        ));
    }
    #[cfg(target_os = "windows")]
    {
        return Ok("windows-appcontainer-jobobject".to_string());
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        Err(CsError::sandbox("unsupported OS sandbox backend"))
    }
}

/// Compute SHA-256 prefix for auditing the exact Seatbelt profile used.
pub fn profile_sha256(profile: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(profile.as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}
