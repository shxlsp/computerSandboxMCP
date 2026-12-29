use chrono::Utc;
use cs_core::{
    expand_tilde, is_dangerous_shell_program, is_protected_extra_read_path, CsError, CsResult,
    PolicySnapshot, ShellAllowlistRule,
};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedShellCommand {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
}

impl NormalizedShellCommand {
    pub fn full_argv(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(1 + self.args.len());
        out.push(self.program.clone());
        out.extend(self.args.iter().cloned());
        out
    }
}

/// Rejects command strings carrying shell chaining, command substitution, or redirection
/// operators so allowlist matching cannot be bypassed via shell injection.
pub fn contains_dangerous_shell_meta(raw: &str) -> bool {
    raw.contains(';')
        || raw.contains('|')
        || raw.contains("&&")
        || raw.contains("||")
        || raw.contains('`')
        || raw.contains("$(")
        || raw.contains('>')
        || raw.contains('<')
        || raw.contains('\n')
        || raw.contains('\r')
}

/// Normalize `argv` (preferred) or metacharacter-free `command` plus canonicalized `cwd`.
pub fn normalize_shell_input(
    argv: Option<&[String]>,
    raw_command: Option<&str>,
    cwd: Option<&Path>,
    snap: &PolicySnapshot,
) -> Option<NormalizedShellCommand> {
    let (program, args) = if let Some(list) = argv {
        if list.is_empty() || list[0].trim().is_empty() {
            return None;
        }
        (list[0].clone(), list[1..].to_vec())
    } else if let Some(cmd) = raw_command {
        if cmd.trim().is_empty() || contains_dangerous_shell_meta(cmd) {
            return None;
        }
        let tokens = shlex::split(cmd)?;
        if tokens.is_empty() || tokens[0].trim().is_empty() {
            return None;
        }
        (tokens[0].clone(), tokens[1..].to_vec())
    } else {
        return None;
    };

    let raw_cwd = match cwd {
        Some(p) => p.to_path_buf(),
        None => snap.effective_roots().first()?.clone(),
    };
    let expanded_cwd = expand_tilde(&raw_cwd.to_string_lossy());
    let canon_cwd = expanded_cwd.canonicalize().unwrap_or(expanded_cwd);

    Some(NormalizedShellCommand {
        program,
        args,
        cwd: canon_cwd,
    })
}

fn program_matches(rule_prog: &str, actual_prog: &str) -> bool {
    let rp = rule_prog.trim();
    let ap = actual_prog.trim();
    if rp.is_empty() || ap.is_empty() {
        return false;
    }
    if rp == ap {
        return true;
    }
    if !rp.contains('/') && !rp.contains('\\') {
        let base = Path::new(ap)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(ap);
        return base == rp;
    }
    let rp_canon = Path::new(rp)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(rp));
    let ap_canon = Path::new(ap)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(ap));
    rp_canon == ap_canon
}

fn cwd_matches(rule_cwd: &str, actual_cwd: &Path) -> bool {
    let expanded = expand_tilde(rule_cwd);
    let canon = expanded.canonicalize().unwrap_or(expanded);
    actual_cwd == canon || actual_cwd.starts_with(&canon)
}

/// Match an incoming shell invocation against enabled, unexpired allowlist rules in `snap`.
pub fn match_shell_allowlist<'a>(
    snap: &'a PolicySnapshot,
    caller_id: &str,
    argv: Option<&[String]>,
    raw_command: Option<&str>,
    cwd: Option<&Path>,
) -> Option<(&'a ShellAllowlistRule, NormalizedShellCommand)> {
    let norm = normalize_shell_input(argv, raw_command, cwd, snap)?;
    let now = Utc::now();
    for rule in snap.shell_allowlist_rules.iter().rev() {
        if !rule.is_active_for(caller_id, now) {
            continue;
        }
        if !cwd_matches(&rule.cwd, &norm.cwd) {
            continue;
        }
        if !program_matches(&rule.program, &norm.program) {
            continue;
        }
        let matched_prefix_len = if norm.args.len() >= rule.argv_prefix.len()
            && norm.args[..rule.argv_prefix.len()] == rule.argv_prefix[..]
        {
            rule.argv_prefix.len()
        } else if rule
            .argv_prefix
            .first()
            .is_some_and(|p| program_matches(&rule.program, p))
            && norm.args.len() >= rule.argv_prefix.len() - 1
            && norm.args[..rule.argv_prefix.len() - 1] == rule.argv_prefix[1..]
        {
            rule.argv_prefix.len() - 1
        } else {
            continue;
        };
        let rest = &norm.args[matched_prefix_len..];
        let extra = if !rule.argv_next_enum.is_empty() {
            let Some(next) = rest.first() else {
                continue;
            };
            if !rule.argv_next_enum.iter().any(|allowed| allowed == next) {
                continue;
            }
            &rest[1..]
        } else {
            rest
        };
        if !rule.allow_extra_args && !extra.is_empty() {
            continue;
        }
        return Some((rule, norm));
    }
    None
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn has_parent_traversal(s: &str) -> bool {
    Path::new(s)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
}

/// Strict pre-flight validation for `shell_request_allowlist` MCP tool calls.
/// Invalid requests are rejected immediately without popping a local approval card.
pub fn validate_allowlist_request(
    data_dir: &Path,
    program: &str,
    cwd: &str,
    argv_prefix: &[String],
    argv_next_enum: &[String],
    extra_read_paths: &[String],
    reason: &str,
) -> CsResult<()> {
    if reason.trim().is_empty() {
        return Err(CsError::invalid_args("reason cannot be empty"));
    }
    if program.trim().is_empty() {
        return Err(CsError::invalid_args("program cannot be empty"));
    }
    if cwd.trim().is_empty() {
        return Err(CsError::invalid_args("cwd cannot be empty"));
    }
    if has_control_chars(program) || has_parent_traversal(program) {
        return Err(CsError::invalid_args(
            "program contains control characters or parent traversal",
        ));
    }
    if is_dangerous_shell_program(program) {
        return Err(CsError::hard_deny(format!(
            "program '{}' is forbidden in allowlist requests",
            program.trim()
        )));
    }
    if has_control_chars(cwd) || has_parent_traversal(cwd) {
        return Err(CsError::invalid_args(
            "cwd contains control characters or parent traversal",
        ));
    }
    for a in argv_prefix.iter().chain(argv_next_enum.iter()) {
        if has_control_chars(a) || has_parent_traversal(a) {
            return Err(CsError::invalid_args(format!(
                "argument '{a}' contains control characters or parent traversal"
            )));
        }
    }
    for p in extra_read_paths {
        if p.trim().is_empty() || has_control_chars(p) || has_parent_traversal(p) {
            return Err(CsError::invalid_args(format!(
                "extra_read_paths entry '{p}' is invalid"
            )));
        }
        if is_protected_extra_read_path(p, data_dir) {
            return Err(CsError::self_protected(format!(
                "extra_read_paths entry '{p}' references a protected credential or gateway path"
            )));
        }
    }
    Ok(())
}

/// Checks whether a shell command references the gateway's own `data_dir` (`SELF_PROTECTED`).
pub fn references_data_dir(
    snap: &PolicySnapshot,
    argv: Option<&[String]>,
    raw_command: Option<&str>,
) -> bool {
    let mut parts: Vec<String> = Vec::new();
    if let Some(cmd) = raw_command {
        parts.push(cmd.to_ascii_lowercase());
    }
    if let Some(list) = argv {
        parts.push(list.join(" ").to_ascii_lowercase());
    }
    let data_raw = snap
        .config
        .data_dir
        .to_string_lossy()
        .to_ascii_lowercase();
    let data_canon = snap
        .config
        .data_dir
        .canonicalize()
        .unwrap_or_else(|_| snap.config.data_dir.clone())
        .to_string_lossy()
        .to_ascii_lowercase();
    parts.iter().any(|s| {
        s.contains("computersandboxmcp")
            || (!data_raw.is_empty() && s.contains(&data_raw))
            || (!data_canon.is_empty() && s.contains(&data_canon))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cs_core::{CoreConfig, GrantLifetime, ShellApprovalMode, ShellNetworkMode};
    use tempfile::tempdir;

    fn sample_rule(cwd: &str, callers: Vec<String>) -> ShellAllowlistRule {
        ShellAllowlistRule {
            rule_id: "sr_portal".into(),
            description: "portal ops".into(),
            caller_ids: callers,
            cwd: cwd.into(),
            program: "node".into(),
            argv_prefix: vec!["run.cjs".into()],
            argv_next_enum: vec!["report-sync".into(), "release".into()],
            allow_extra_args: false,
            extra_read_paths: vec![],
            allow_keychain_read: true,
            network_mode: ShellNetworkMode::Direct,
            allowed_domains: vec![],
            allow_rfc1918: false,
            approval_mode: ShellApprovalMode::L3EachTime,
            require_clean_git_files: vec![],
            enabled: true,
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            reason: None,
            created_at: Utc::now(),
        }
    }

    #[test]
    fn allowlist_matches_prefix_enum_caller_and_blocks_meta_injection() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("portal");
        std::fs::create_dir_all(&proj).unwrap();
        let cfg = CoreConfig {
            data_dir: dir.path().join("data"),
            ..CoreConfig::default()
        };
        let mut snap = PolicySnapshot::empty(cfg);
        snap.static_roots.push(proj.canonicalize().unwrap());
        snap.shell_allowlist_rules
            .push(sample_rule(&proj.to_string_lossy(), vec!["agent_a".into()]));

        // Exact match via argv
        let argv = vec!["node".into(), "run.cjs".into(), "report-sync".into()];
        assert!(match_shell_allowlist(&snap, "agent_a", Some(&argv), None, Some(&proj)).is_some());

        // Caller isolation
        assert!(match_shell_allowlist(&snap, "agent_b", Some(&argv), None, Some(&proj)).is_none());

        // Wrong enum value
        let bad_enum = vec!["node".into(), "run.cjs".into(), "delete-all".into()];
        assert!(match_shell_allowlist(&snap, "agent_a", Some(&bad_enum), None, Some(&proj)).is_none());

        // Extra arg rejected when allow_extra_args == false
        let extra = vec!["node".into(), "run.cjs".into(), "release".into(), "--force".into()];
        assert!(match_shell_allowlist(&snap, "agent_a", Some(&extra), None, Some(&proj)).is_none());

        // Allow extra arg when enabled
        snap.shell_allowlist_rules[0].allow_extra_args = true;
        assert!(match_shell_allowlist(&snap, "agent_a", Some(&extra), None, Some(&proj)).is_some());

        // Metacharacter injections always rejected on command strings
        for bad in [
            "node run.cjs report-sync; id",
            "node run.cjs report-sync | cat",
            "node run.cjs report-sync && whoami",
            "node run.cjs report-sync || true",
            "node run.cjs `id`",
            "node run.cjs $(id)",
            "node run.cjs report-sync > /tmp/x",
            "node run.cjs report-sync < /etc/passwd",
        ] {
            assert!(
                match_shell_allowlist(&snap, "agent_a", None, Some(bad), Some(&proj)).is_none(),
                "should reject injected command: {bad}"
            );
        }

        // Clean command string matches
        assert!(match_shell_allowlist(
            &snap,
            "agent_a",
            None,
            Some("node run.cjs report-sync"),
            Some(&proj)
        )
        .is_some());
    }

    #[test]
    fn allowlist_handles_duplicated_program_prefix_and_prefers_newest_rule() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("portal");
        std::fs::create_dir_all(&proj).unwrap();
        let cfg = CoreConfig {
            data_dir: dir.path().join("data"),
            ..CoreConfig::default()
        };
        let mut snap = PolicySnapshot::empty(cfg);
        snap.static_roots.push(proj.canonicalize().unwrap());

        let mut old_rule = sample_rule(&proj.to_string_lossy(), vec!["agent_a".into()]);
        old_rule.rule_id = "sr_old".into();
        old_rule.argv_prefix = vec!["node".into(), "tools/joylens-workflow/run.cjs".into()];
        old_rule.argv_next_enum = vec!["color-status".into()];

        let mut new_rule = old_rule.clone();
        new_rule.rule_id = "sr_new".into();
        new_rule.extra_read_paths = vec!["~/Library/Application Support/Dia/User Data".into()];

        snap.shell_allowlist_rules.push(old_rule);
        snap.shell_allowlist_rules.push(new_rule);

        let argv = vec![
            "node".into(),
            "tools/joylens-workflow/run.cjs".into(),
            "color-status".into(),
        ];
        let (matched, _) =
            match_shell_allowlist(&snap, "agent_a", Some(&argv), None, Some(&proj)).unwrap();
        assert_eq!(matched.rule_id, "sr_new");

        let (matched_cmd, _) = match_shell_allowlist(
            &snap,
            "agent_a",
            None,
            Some("node tools/joylens-workflow/run.cjs color-status"),
            Some(&proj),
        )
        .unwrap();
        assert_eq!(matched_cmd.rule_id, "sr_new");
    }

    #[test]
    fn validate_request_rejects_sensitive_paths_and_dangerous_binaries() {
        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("data");
        assert!(validate_allowlist_request(
            &data_dir,
            "sudo",
            "/tmp",
            &[],
            &[],
            &[],
            "escalate"
        )
        .is_err());
        assert!(validate_allowlist_request(
            &data_dir,
            "node",
            "/tmp",
            &[],
            &[],
            &["~/.ssh".into()],
            "read ssh"
        )
        .is_err());
        assert!(validate_allowlist_request(
            &data_dir,
            "node",
            "/tmp",
            &[],
            &[],
            &[data_dir.to_string_lossy().into_owned()],
            "read db"
        )
        .is_err());
        assert!(validate_allowlist_request(
            &data_dir,
            "node",
            "/tmp",
            &["run.cjs".into()],
            &[],
            &["~/Library/Application Support/Dia/User Data/Default".into()],
            "read browser profile"
        )
        .is_ok());
    }
}
