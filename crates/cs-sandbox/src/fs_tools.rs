use chrono::Utc;
use cs_core::{CsError, CsResult, PolicySnapshot};
use globset::{Glob, GlobMatcher};
use ignore::WalkBuilder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// Resolve a user-supplied path against cwd and enforce workspace roots + deny rules.
pub fn resolve_and_validate_read(
    snap: &PolicySnapshot,
    raw_path: &str,
    cwd: Option<&Path>,
) -> CsResult<PathBuf> {
    let p = expand_and_join(raw_path, cwd, snap)?;
    let canonical = p.canonicalize().map_err(|e| {
        CsError::not_found(format!("path does not exist or cannot be resolved: {} ({e})", p.display()))
    })?;
    if snap.is_denied_read(&canonical) {
        return Err(CsError::hard_deny(format!(
            "read denied by deny-beats-allow rule: {}",
            canonical.display()
        )));
    }
    if !snap.is_inside_roots(&canonical) {
        return Err(CsError::out_of_bounds(format!(
            "path outside effective workspace roots: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

pub fn resolve_and_validate_write(
    snap: &PolicySnapshot,
    raw_path: &str,
    cwd: Option<&Path>,
) -> CsResult<PathBuf> {
    let p = expand_and_join(raw_path, cwd, snap)?;
    // Canonicalize deepest existing parent so new files are still root-checked.
    let canonical = if p.exists() {
        p.canonicalize()?
    } else {
        let mut ancestor = p.clone();
        let mut suffix_parts = Vec::new();
        while !ancestor.exists() {
            let name = ancestor
                .file_name()
                .ok_or_else(|| CsError::out_of_bounds("invalid write path"))?;
            suffix_parts.push(name.to_os_string());
            ancestor = ancestor
                .parent()
                .ok_or_else(|| CsError::out_of_bounds("invalid write path"))?
                .to_path_buf();
        }
        let mut resolved = ancestor.canonicalize()?;
        for part in suffix_parts.into_iter().rev() {
            resolved.push(part);
        }
        resolved
    };
    if snap.is_denied_write(&canonical) {
        return Err(CsError::hard_deny(format!(
            "write denied by deny-beats-allow rule: {}",
            canonical.display()
        )));
    }
    if !snap.is_inside_roots(&canonical) {
        return Err(CsError::out_of_bounds(format!(
            "write path outside effective workspace roots: {}",
            canonical.display()
        )));
    }
    Ok(canonical)
}

fn expand_and_join(raw: &str, cwd: Option<&Path>, snap: &PolicySnapshot) -> CsResult<PathBuf> {
    if raw.contains('\0') {
        return Err(CsError::invalid_args("path contains NUL byte"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CsError::invalid_args("path cannot be empty"));
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        dirs::home_dir()
            .ok_or_else(|| CsError::internal("cannot resolve home dir"))?
            .join(rest)
    } else if trimmed == "~" {
        dirs::home_dir().ok_or_else(|| CsError::internal("cannot resolve home dir"))?
    } else {
        PathBuf::from(trimmed)
    };
    if expanded.is_absolute() {
        Ok(expanded)
    } else if let Some(base) = cwd {
        Ok(base.join(expanded))
    } else if let Some(first_root) = snap.effective_roots().first() {
        Ok(first_root.join(expanded))
    } else {
        Err(CsError::out_of_bounds("no workspace roots configured"))
    }
}

pub fn fs_list(snap: &PolicySnapshot, path: &str, depth: usize, limit: usize) -> CsResult<Value> {
    let target = resolve_and_validate_read(snap, path, None)?;
    if !target.is_dir() {
        return Err(CsError::invalid_args("fs_list requires a directory path"));
    }
    let mut entries = Vec::new();
    let max_depth = depth.clamp(1, 3);
    let max_items = limit.clamp(1, 1000);
    let walker = WalkBuilder::new(&target)
        .max_depth(Some(max_depth))
        .hidden(false)
        .git_ignore(true)
        .build();
    for entry in walker.flatten() {
        let ep = entry.path();
        if ep == target || snap.is_denied_read(ep) {
            continue;
        }
        let rel = ep.strip_prefix(&target).unwrap_or(ep);
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        let size = if is_dir {
            0
        } else {
            entry.metadata().map(|m| m.len()).unwrap_or(0)
        };
        entries.push(json!({
            "path": rel.to_string_lossy(),
            "is_dir": is_dir,
            "size_bytes": size,
        }));
        if entries.len() >= max_items {
            break;
        }
    }
    Ok(json!({ "root": target.to_string_lossy(), "entries": entries }))
}

pub fn fs_glob(
    snap: &PolicySnapshot,
    pattern: &str,
    cwd: Option<&str>,
    limit: usize,
) -> CsResult<Value> {
    let base = match cwd {
        Some(c) => resolve_and_validate_read(snap, c, None)?,
        None => snap
            .effective_roots()
            .first()
            .cloned()
            .ok_or_else(|| CsError::out_of_bounds("no workspace roots configured"))?,
    };
    let matcher: GlobMatcher = Glob::new(pattern)
        .map_err(|e| CsError::invalid_args(format!("invalid glob pattern: {e}")))?
        .compile_matcher();
    let max_items = limit.clamp(1, 500);
    let mut matches = Vec::new();
    let walker = WalkBuilder::new(&base).git_ignore(true).build();
    for entry in walker.flatten() {
        let ep = entry.path();
        if ep == base || snap.is_denied_read(ep) {
            continue;
        }
        let rel = ep.strip_prefix(&base).unwrap_or(ep);
        if matcher.is_match(rel) {
            matches.push(rel.to_string_lossy().to_string());
            if matches.len() >= max_items {
                break;
            }
        }
    }
    Ok(json!({ "cwd": base.to_string_lossy(), "matches": matches }))
}

pub fn fs_grep(
    snap: &PolicySnapshot,
    pattern: &str,
    path: &str,
    include: Option<&str>,
    max_matches: usize,
) -> CsResult<Value> {
    let target = resolve_and_validate_read(snap, path, None)?;
    let re = Regex::new(pattern)
        .map_err(|e| CsError::invalid_args(format!("invalid regex pattern: {e}")))?;
    let inc_matcher = include
        .map(|g| {
            Glob::new(g)
                .map_err(|e| CsError::invalid_args(format!("invalid include glob: {e}")))
                .map(|glob| glob.compile_matcher())
        })
        .transpose()?;
    let limit = max_matches.clamp(1, 500);
    let mut hits = Vec::new();

    let walker = WalkBuilder::new(&target).git_ignore(true).build();
    for entry in walker.flatten() {
        let ep = entry.path();
        if !ep.is_file() || snap.is_denied_read(ep) {
            continue;
        }
        if let Some(ref m) = inc_matcher {
            let name = ep.file_name().unwrap_or_default();
            if !m.is_match(name) {
                continue;
            }
        }
        let Ok(content) = fs::read_to_string(ep) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            if re.is_match(line) {
                hits.push(json!({
                    "path": ep.to_string_lossy(),
                    "line": idx + 1,
                    "text": line.chars().take(240).collect::<String>(),
                }));
                if hits.len() >= limit {
                    return Ok(json!({ "matches": hits, "truncated": true }));
                }
            }
        }
    }
    Ok(json!({ "matches": hits, "truncated": false }))
}

pub fn fs_read(
    snap: &PolicySnapshot,
    path: &str,
    start_line: Option<usize>,
    end_line: Option<usize>,
    max_bytes: usize,
) -> CsResult<Value> {
    let target = resolve_and_validate_read(snap, path, None)?;
    if !target.is_file() {
        return Err(CsError::invalid_args("fs_read requires a file path"));
    }
    let content = fs::read_to_string(&target)?;
    let lines: Vec<&str> = content.lines().collect();
    let total_lines = lines.len();
    let start = start_line.unwrap_or(1).max(1);
    let end = end_line.unwrap_or(total_lines).min(total_lines);
    let cap = max_bytes.clamp(1024, 256 * 1024);

    let mut out = String::new();
    let mut truncated = false;
    for (i, line) in lines
        .iter()
        .enumerate()
        .skip(start.saturating_sub(1))
        .take(end.saturating_sub(start.saturating_sub(1)))
    {
        let formatted = format!("{}: {}\n", i + 1, line);
        if out.len() + formatted.len() > cap {
            truncated = true;
            break;
        }
        out.push_str(&formatted);
    }
    Ok(json!({
        "path": target.to_string_lossy(),
        "total_lines": total_lines,
        "start_line": start,
        "end_line": end,
        "truncated": truncated,
        "content": out,
    }))
}

#[derive(Debug, Clone, Deserialize)]
pub struct TextEdit {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteRecord {
    pub path: String,
    pub trash_path: String,
    pub files: usize,
    pub bytes: u64,
}

/// Produce a lightweight unified-style diff preview for approval dialogs.
pub fn build_simple_diff(path: &Path, old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = old.lines().collect();
    let new_lines: Vec<&str> = new.lines().collect();
    let mut out = format!("--- {}\n+++ {}\n", path.display(), path.display());
    let max_len = old_lines.len().max(new_lines.len());
    let mut shown = 0usize;
    for i in 0..max_len {
        let a = old_lines.get(i).copied();
        let b = new_lines.get(i).copied();
        if a == b {
            continue;
        }
        if let Some(la) = a {
            out.push_str(&format!("-{}: {la}\n", i + 1));
            shown += 1;
        }
        if let Some(lb) = b {
            out.push_str(&format!("+{}: {lb}\n", i + 1));
            shown += 1;
        }
        if shown >= 80 {
            out.push_str("... [diff truncated]\n");
            break;
        }
    }
    out
}

/// Move a file or directory safely into a timestamped trash batch dir (recoverable).
pub fn move_to_trash(trash_root: &Path, targets: &[PathBuf]) -> CsResult<Vec<DeleteRecord>> {
    let stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let batch_dir = trash_root.join(format!(
        "csmcp-{}-{}",
        stamp,
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    ));
    fs::create_dir_all(&batch_dir)?;

    let mut records = Vec::new();
    for (idx, src) in targets.iter().enumerate() {
        let (files, bytes) = measure_path(src);
        let name = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("item");
        let dst = batch_dir.join(format!("{idx:03}-{name}"));
        if fs::rename(src, &dst).is_err() {
            // Cross-device fallback: copy + remove.
            copy_recursive(src, &dst)?;
            if src.is_dir() && !src.is_symlink() {
                fs::remove_dir_all(src)?;
            } else {
                fs::remove_file(src)?;
            }
        }
        records.push(DeleteRecord {
            path: src.to_string_lossy().to_string(),
            trash_path: dst.to_string_lossy().to_string(),
            files,
            bytes,
        });
    }
    Ok(records)
}

/// Permanently remove files or directories from disk (unrecoverable).
pub fn permanent_delete(targets: &[PathBuf]) -> CsResult<Vec<DeleteRecord>> {
    let mut records = Vec::new();
    for src in targets {
        let (files, bytes) = measure_path(src);
        let meta = fs::symlink_metadata(src)?;
        if meta.is_dir() && !meta.file_type().is_symlink() {
            fs::remove_dir_all(src)?;
        } else {
            fs::remove_file(src)?;
        }
        records.push(DeleteRecord {
            path: src.to_string_lossy().to_string(),
            trash_path: String::new(),
            files,
            bytes,
        });
    }
    Ok(records)
}

fn copy_recursive(src: &Path, dst: &Path) -> CsResult<()> {
    if src.is_dir() && !src.is_symlink() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)?;
    }
    Ok(())
}

pub fn measure_path(p: &Path) -> (usize, u64) {
    let Ok(meta) = fs::symlink_metadata(p) else {
        return (0, 0);
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return (1, meta.len());
    }
    let mut files = 0usize;
    let mut bytes = 0u64;
    let walker = WalkBuilder::new(p).hidden(false).git_ignore(false).build();
    for entry in walker.flatten() {
        if let Ok(m) = entry.metadata() {
            if m.is_file() {
                files += 1;
                bytes += m.len();
            }
        }
    }
    (files.max(1), bytes)
}

pub fn apply_edits_preview(old_content: &str, edits: &[TextEdit]) -> CsResult<String> {
    let mut updated = old_content.to_string();
    for e in edits {
        if e.old_text.is_empty() {
            return Err(CsError::invalid_args("edit old_text cannot be empty"));
        }
        let count = updated.matches(&e.old_text).count();
        if count == 0 {
            return Err(CsError::invalid_args("edit old_text not found in file"));
        }
        updated = updated.replacen(&e.old_text, &e.new_text, 1);
    }
    Ok(updated)
}

pub fn atomic_write(path: &Path, content: &str, create_dirs: bool) -> CsResult<()> {
    if create_dirs {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("csmcp-tmp-{}", uuid::Uuid::new_v4().simple()));
    fs::write(&tmp, content.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Validate a directory-access request target (never grant `/`, `$HOME`, system dirs, or deny dirs).
pub fn validate_access_request_path(snap: &PolicySnapshot, raw: &str) -> CsResult<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CsError::invalid_args("path must be a non-empty absolute directory"));
    }
    let expanded = if let Some(rest) = trimmed.strip_prefix("~/") {
        dirs::home_dir()
            .ok_or_else(|| CsError::internal("cannot resolve home dir"))?
            .join(rest)
    } else {
        PathBuf::from(trimmed)
    };
    if !expanded.is_absolute() {
        return Err(CsError::invalid_args("path must be absolute"));
    }
    let canonical = expanded.canonicalize()?;
    if !canonical.is_dir() {
        return Err(CsError::invalid_args("target path is not a directory"));
    }
    if canonical == Path::new("/") || canonical == Path::new("/Users") || canonical == Path::new("/Volumes") {
        return Err(CsError::hard_deny("container/root directory is never grantable"));
    }
    if let Some(home) = dirs::home_dir() {
        let hc = home.canonicalize().unwrap_or(home);
        if canonical == hc || hc.starts_with(&canonical) {
            return Err(CsError::hard_deny("home directory (or ancestor) is never grantable"));
        }
    }
    for sys in ["/System", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/Library", "/Applications"] {
        let sp = Path::new(sys);
        if canonical == sp || canonical.starts_with(sp) || sp.starts_with(&canonical) {
            return Err(CsError::hard_deny(format!("system directory is never grantable: {sys}")));
        }
    }
    for d in snap.all_deny_read_paths().into_iter().chain(snap.all_deny_write_paths()) {
        let dc = d.canonicalize().unwrap_or(d);
        if canonical == dc || canonical.starts_with(&dc) || dc.starts_with(&canonical) {
            return Err(CsError::hard_deny(format!(
                "sensitive directory is never grantable: {}",
                dc.display()
            )));
        }
    }
    Ok(canonical)
}
