use super::types::{AuditEntry, AuditEventInput, GENESIS_HASH};
use chrono::Utc;
use cs_core::{CsResult, RiskLevel, ToolDomain};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

pub(super) struct WriterState {
    audit_dir: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
    next_seq: u64,
    prev_sha256: String,
    active_len: u64,
    active_file: File,
}

pub(super) fn active_file_path(dir: &Path) -> PathBuf {
    dir.join("audit.jsonl")
}

pub(super) fn archive_file_path(dir: &Path, idx: usize) -> PathBuf {
    dir.join(format!("audit.{idx:02}.jsonl"))
}

pub(super) fn compute_entry_hash(prev_hash: &str, entry_without_hash: &AuditEntry) -> String {
    let mut clone = entry_without_hash.clone();
    clone.entry_sha256.clear();
    let canonical = serde_json::to_string(&clone).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn read_last_entry(path: &Path) -> Option<AuditEntry> {
    let file = File::open(path).ok()?;
    let reader = BufReader::new(file);
    let mut last_line: Option<String> = None;
    for line in reader.lines().map_while(Result::ok) {
        if !line.trim().is_empty() {
            last_line = Some(line);
        }
    }
    let line = last_line?;
    serde_json::from_str::<AuditEntry>(&line).ok()
}

fn open_append_private(path: &Path) -> CsResult<File> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

impl WriterState {
    pub(super) fn open(audit_dir: PathBuf, max_file_bytes: u64, max_files: usize) -> CsResult<Self> {
        fs::create_dir_all(&audit_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&audit_dir, fs::Permissions::from_mode(0o700));
        }
        let max_files = max_files.max(2);
        let active_path = active_file_path(&audit_dir);
        let (next_seq, prev_sha256) = if let Some(last) = read_last_entry(&active_path) {
            (last.seq + 1, last.entry_sha256)
        } else {
            (1, GENESIS_HASH.to_string())
        };
        let active_len = fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0);
        let active_file = open_append_private(&active_path)?;
        Ok(Self {
            audit_dir,
            max_file_bytes: max_file_bytes.max(1024),
            max_files,
            next_seq,
            prev_sha256,
            active_len,
            active_file,
        })
    }

    fn rotate(&mut self) -> CsResult<()> {
        self.active_file.flush()?;
        let _ = self.active_file.sync_data();

        let prev_tail_hash = self.prev_sha256.clone();
        let max_archive_idx = self.max_files - 1;

        // Drop the oldest archive beyond `max_files`.
        let oldest = archive_file_path(&self.audit_dir, max_archive_idx);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }
        // Shift archive files up: 08 -> 09, ..., 01 -> 02.
        for idx in (1..max_archive_idx).rev() {
            let src = archive_file_path(&self.audit_dir, idx);
            let dst = archive_file_path(&self.audit_dir, idx + 1);
            if src.exists() {
                fs::rename(&src, &dst)?;
            }
        }
        // Move active audit.jsonl -> audit.01.jsonl.
        let active = active_file_path(&self.audit_dir);
        if active.exists() {
            fs::rename(&active, archive_file_path(&self.audit_dir, 1))?;
        }

        self.active_file = open_append_private(&active)?;
        self.active_len = 0;

        // Write `rotation_anchor` as the first line linking the hash chain across files.
        let mut anchor = AuditEntry {
            seq: self.next_seq,
            ts: Utc::now(),
            trace_id: "rotation".to_string(),
            caller: "system".to_string(),
            peer: "local".to_string(),
            domain: ToolDomain::System,
            tool: "rotation_anchor".to_string(),
            risk: RiskLevel::L0,
            decision: "rotation_anchor".to_string(),
            gate: None,
            target: serde_json::json!({ "rotated_from": "audit.01.jsonl" }),
            args: serde_json::json!({}),
            result: serde_json::json!({ "prev_file_tail_sha256": prev_tail_hash }),
            artifact_id: None,
            prev_sha256: prev_tail_hash,
            entry_sha256: String::new(),
        };
        anchor.entry_sha256 = compute_entry_hash(&anchor.prev_sha256, &anchor);
        let line = serde_json::to_string(&anchor)? + "\n";
        self.active_file.write_all(line.as_bytes())?;
        self.active_file.flush()?;
        self.active_len += line.len() as u64;
        self.prev_sha256 = anchor.entry_sha256;
        self.next_seq += 1;
        Ok(())
    }

    pub(super) fn append(&mut self, input: AuditEventInput) -> CsResult<AuditEntry> {
        let mut entry = AuditEntry {
            seq: self.next_seq,
            ts: Utc::now(),
            trace_id: input.trace_id,
            caller: input.caller,
            peer: input.peer,
            domain: input.domain.unwrap_or(ToolDomain::System),
            tool: input.tool,
            risk: input.risk.unwrap_or(RiskLevel::L0),
            decision: input.decision,
            gate: input.gate,
            target: crate::redact::redact_json(&input.target),
            args: crate::redact::redact_json(&input.args),
            result: crate::redact::redact_json(&input.result),
            artifact_id: input.artifact_id,
            prev_sha256: self.prev_sha256.clone(),
            entry_sha256: String::new(),
        };
        entry.entry_sha256 = compute_entry_hash(&entry.prev_sha256, &entry);
        let line = serde_json::to_string(&entry)? + "\n";
        let line_len = line.len() as u64;

        if self.active_len > 0 && self.active_len.saturating_add(line_len) > self.max_file_bytes {
            self.rotate()?;
            // Re-link the entry against the newly written rotation_anchor.
            entry.seq = self.next_seq;
            entry.prev_sha256 = self.prev_sha256.clone();
            entry.entry_sha256 = String::new();
            entry.entry_sha256 = compute_entry_hash(&entry.prev_sha256, &entry);
            let relinked = serde_json::to_string(&entry)? + "\n";
            self.active_file.write_all(relinked.as_bytes())?;
            self.active_len += relinked.len() as u64;
        } else {
            self.active_file.write_all(line.as_bytes())?;
            self.active_len += line_len;
        }

        self.active_file.flush()?;
        if matches!(entry.risk, RiskLevel::L3 | RiskLevel::L4) {
            let _ = self.active_file.sync_data();
        }
        self.prev_sha256 = entry.entry_sha256.clone();
        self.next_seq += 1;
        Ok(entry)
    }
}
