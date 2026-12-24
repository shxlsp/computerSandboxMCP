use cs_core::{CsError, CsResult, PolicySnapshot, SandboxTier};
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

/// Generate a macOS Seatbelt (SBPL) profile matching the three isolation tiers
/// with `deny default` and trailing `deny` rules (deny beats allow).
pub fn build_seatbelt_profile(
    tier: SandboxTier,
    snap: &PolicySnapshot,
    egress_proxy_port: Option<u16>,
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

    if let Some(home) = dirs::home_dir() {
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

    // Tier-specific write & network rules
    match tier {
        SandboxTier::Readonly => {
            lines.push("; readonly tier: no writes except /dev/null, no network".to_string());
            lines.push("(deny network*)".to_string());
        }
        SandboxTier::WorkspaceWrite => {
            lines.push("; workspace_write tier: roots + tmp + caches writable, no external network".to_string());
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
            lines.push("(allow network-bind (local ip \"localhost:*\"))".to_string());
            lines.push("(allow network-bind (local unix))".to_string());
            lines.push("(allow network-inbound (local unix))".to_string());
            lines.push("(allow network-inbound (local ip \"localhost:*\"))".to_string());
            lines.push("(deny network-outbound)".to_string());
            lines.push("(allow network-outbound (remote ip \"localhost:*\"))".to_string());
            lines.push("(allow network-outbound (remote unix))".to_string());
        }
        SandboxTier::NetworkWrite => {
            lines.push("; network_write tier: roots + tmp + caches writable, domain-restricted proxy".to_string());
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
    }

    // Trailing DENY rules ALWAYS win (Claude Code semantics: deny beats allow).
    let deny_read = snap.all_deny_read_paths();
    if !deny_read.is_empty() {
        let dr = deny_read
            .iter()
            .map(|p| format!("(subpath {})", sbpl_escape(p)))
            .collect::<Vec<_>>()
            .join(" ");
        lines.push("; DENY read (overrides all allows above)".to_string());
        lines.push(format!("(deny file-read* file-map-executable {dr})"));
    }

    let deny_write = snap.all_deny_write_paths();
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
