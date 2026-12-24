use super::types::{
    AuditChainVerifyReport, AuditEntry, AuditFileInfo, AuditQuery, AuditQueryResult,
};
use super::writer::{active_file_path, archive_file_path, compute_entry_hash};
use super::RollingAuditLogger;
use chrono::{DateTime, Utc};
use cs_core::{CsError, CsResult};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

impl RollingAuditLogger {
    pub fn list_files(&self) -> Vec<AuditFileInfo> {
        let mut out = Vec::new();
        let active = active_file_path(&self.audit_dir);
        if active.exists() {
            let meta = fs::metadata(&active).ok();
            out.push(AuditFileInfo {
                name: "audit.jsonl".to_string(),
                size_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                modified_at: meta
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from),
                is_active: true,
            });
        }
        for idx in 1..=99 {
            let p = archive_file_path(&self.audit_dir, idx);
            if !p.exists() {
                break;
            }
            let meta = fs::metadata(&p).ok();
            out.push(AuditFileInfo {
                name: format!("audit.{idx:02}.jsonl"),
                size_bytes: meta.as_ref().map(|m| m.len()).unwrap_or(0),
                modified_at: meta
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from),
                is_active: false,
            });
        }
        out
    }

    pub fn query(&self, q: &AuditQuery) -> CsResult<AuditQueryResult> {
        let files_to_scan: Vec<PathBuf> = if let Some(ref name) = q.file_name {
            if name.contains('/') || name.contains('\\') || name.contains("..") {
                return Err(CsError::invalid_args("invalid audit file name"));
            }
            let p = self.audit_dir.join(name);
            if !p.exists() {
                return Ok(AuditQueryResult {
                    entries: Vec::new(),
                    next_cursor_seq: None,
                });
            }
            vec![p]
        } else {
            self.list_files()
                .into_iter()
                .map(|f| self.audit_dir.join(f.name))
                .collect()
        };

        let limit = q.limit.clamp(1, 500);
        let kw_lower = q.keyword.as_deref().map(|s| s.to_ascii_lowercase());
        let mut matched: Vec<AuditEntry> = Vec::new();

        for path in files_to_scan {
            let Ok(file) = File::open(&path) else { continue };
            let lines: Vec<String> = BufReader::new(file)
                .lines()
                .map_while(Result::ok)
                .collect();
            for line in lines.into_iter().rev() {
                let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
                    continue;
                };
                if let Some(cursor) = q.cursor_seq {
                    if entry.seq >= cursor {
                        continue;
                    }
                }
                if let Some(ref caller) = q.caller {
                    if !caller.is_empty() && entry.caller != *caller {
                        continue;
                    }
                }
                if let Some(domain) = q.domain {
                    if entry.domain != domain {
                        continue;
                    }
                }
                if let Some(risk) = q.risk {
                    if entry.risk != risk {
                        continue;
                    }
                }
                if let Some(ref dec) = q.decision {
                    if !dec.is_empty() && entry.decision != *dec {
                        continue;
                    }
                }
                if let Some(ref kw) = kw_lower {
                    if !kw.is_empty() && !line.to_ascii_lowercase().contains(kw) {
                        continue;
                    }
                }
                matched.push(entry);
                if matched.len() > limit {
                    break;
                }
            }
            if matched.len() > limit {
                break;
            }
        }

        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        let next_cursor_seq = if has_more {
            matched.last().map(|e| e.seq)
        } else {
            None
        };
        Ok(AuditQueryResult {
            entries: matched,
            next_cursor_seq,
        })
    }

    /// Verify SHA-256 hash chain integrity across every retained rolling file (oldest -> newest).
    pub fn verify_chain(&self) -> AuditChainVerifyReport {
        let mut files = self.list_files();
        files.reverse(); // oldest archive first -> active audit.jsonl last

        let mut prev_expected: Option<String> = None;
        let mut entries_checked = 0u64;
        let mut files_checked = 0usize;

        for info in files {
            files_checked += 1;
            let path = self.audit_dir.join(&info.name);
            let Ok(file) = File::open(&path) else {
                return AuditChainVerifyReport {
                    ok: false,
                    files_checked,
                    entries_checked,
                    broken_file: Some(info.name),
                    broken_line: Some(0),
                    reason: Some("cannot open audit file".to_string()),
                };
            };
            for (idx, line_res) in BufReader::new(file).lines().enumerate() {
                let line_no = idx + 1;
                let Ok(line) = line_res else {
                    return AuditChainVerifyReport {
                        ok: false,
                        files_checked,
                        entries_checked,
                        broken_file: Some(info.name),
                        broken_line: Some(line_no),
                        reason: Some("unreadable line".to_string()),
                    };
                };
                if line.trim().is_empty() {
                    continue;
                }
                let Ok(entry) = serde_json::from_str::<AuditEntry>(&line) else {
                    return AuditChainVerifyReport {
                        ok: false,
                        files_checked,
                        entries_checked,
                        broken_file: Some(info.name),
                        broken_line: Some(line_no),
                        reason: Some("corrupted JSON".to_string()),
                    };
                };
                if let Some(ref exp) = prev_expected {
                    if &entry.prev_sha256 != exp {
                        return AuditChainVerifyReport {
                            ok: false,
                            files_checked,
                            entries_checked,
                            broken_file: Some(info.name),
                            broken_line: Some(line_no),
                            reason: Some(format!(
                                "prev_sha256 mismatch at seq {}",
                                entry.seq
                            )),
                        };
                    }
                }
                let recomputed = compute_entry_hash(&entry.prev_sha256, &entry);
                if recomputed != entry.entry_sha256 {
                    return AuditChainVerifyReport {
                        ok: false,
                        files_checked,
                        entries_checked,
                        broken_file: Some(info.name),
                        broken_line: Some(line_no),
                        reason: Some(format!(
                            "entry_sha256 tampered at seq {}",
                            entry.seq
                        )),
                    };
                }
                prev_expected = Some(entry.entry_sha256);
                entries_checked += 1;
            }
        }

        AuditChainVerifyReport {
            ok: true,
            files_checked,
            entries_checked,
            broken_file: None,
            broken_line: None,
            reason: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use cs_core::{RiskLevel, ToolDomain};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn rolling_audit_enforces_file_count_and_verifies_hash_chain() {
        let dir = tempdir().unwrap();
        // Use small threshold (4 KiB) and max 10 files to test rollover deterministically.
        let logger = RollingAuditLogger::open(dir.path().to_path_buf(), 4096, 10).unwrap();

        for i in 0..150 {
            let payload = "x".repeat(400);
            logger
                .log(AuditEventInput {
                    trace_id: format!("tr_{i}"),
                    caller: "muse".into(),
                    peer: "127.0.0.1".into(),
                    domain: Some(ToolDomain::Cli),
                    tool: "shell_exec".into(),
                    risk: Some(RiskLevel::L1),
                    decision: "allow".into(),
                    args: serde_json::json!({ "payload": payload, "password": "secret" }),
                    result: serde_json::json!({ "ok": true }),
                    ..Default::default()
                })
                .unwrap();
        }

        let files = logger.list_files();
        assert_eq!(files.len(), 10, "expected exactly 10 retained rolling files");
        for f in &files {
            assert!(f.size_bytes <= 4096, "{} exceeded threshold: {}", f.name, f.size_bytes);
        }

        let report = logger.verify_chain();
        assert!(report.ok, "hash chain failed: {:?}", report);
        assert!(report.entries_checked > 0);

        // Verify password was redacted.
        let q = logger
            .query(&AuditQuery {
                file_name: None,
                caller: Some("muse".into()),
                domain: None,
                risk: None,
                decision: None,
                keyword: None,
                cursor_seq: None,
                limit: 5,
            })
            .unwrap();
        assert_eq!(q.entries[0].args["password"], "<REDACTED>");

        // Tamper one byte and confirm chain verification detects it.
        let active = dir.path().join("audit.jsonl");
        let text = fs::read_to_string(&active).unwrap();
        let tampered = text.replacen("\"allow\"", "\"ALLOW\"", 1);
        fs::write(&active, tampered).unwrap();
        let report_after = logger.verify_chain();
        assert!(!report_after.ok);
        assert_eq!(report_after.broken_file.as_deref(), Some("audit.jsonl"));
    }
}
