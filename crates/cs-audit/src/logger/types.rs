use async_trait::async_trait;
use chrono::{DateTime, Utc};
use cs_core::{CsResult, RiskLevel, ToolDomain};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Structured audit record persisted as a single JSONL line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub ts: DateTime<Utc>,
    #[serde(default)]
    pub trace_id: String,
    #[serde(default)]
    pub caller: String,
    #[serde(default)]
    pub peer: String,
    pub domain: ToolDomain,
    pub tool: String,
    pub risk: RiskLevel,
    pub decision: String,
    #[serde(default)]
    pub gate: Option<String>,
    #[serde(default)]
    pub target: Value,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub artifact_id: Option<String>,
    pub prev_sha256: String,
    pub entry_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditEventInput {
    pub trace_id: String,
    pub caller: String,
    pub peer: String,
    pub domain: Option<ToolDomain>,
    pub tool: String,
    pub risk: Option<RiskLevel>,
    pub decision: String,
    pub gate: Option<String>,
    pub target: Value,
    pub args: Value,
    pub result: Value,
    pub artifact_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditFileInfo {
    pub name: String,
    pub size_bytes: u64,
    pub modified_at: Option<DateTime<Utc>>,
    pub is_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQuery {
    pub file_name: Option<String>,
    pub caller: Option<String>,
    pub domain: Option<ToolDomain>,
    pub risk: Option<RiskLevel>,
    pub decision: Option<String>,
    pub keyword: Option<String>,
    pub cursor_seq: Option<u64>,
    pub limit: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryResult {
    pub entries: Vec<AuditEntry>,
    pub next_cursor_seq: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainVerifyReport {
    pub ok: bool,
    pub files_checked: usize,
    pub entries_checked: u64,
    pub broken_file: Option<String>,
    pub broken_line: Option<usize>,
    pub reason: Option<String>,
}

/// Pluggable external audit sink (Webhook / Syslog / OTLP / SQLite index).
#[async_trait]
pub trait AuditSink: Send + Sync {
    fn name(&self) -> &str;
    async fn emit(&self, entry: &AuditEntry) -> CsResult<()>;
}
