mod reader;
mod types;
mod writer;

pub use types::*;
use writer::WriterState;
use cs_core::{CsError, CsResult};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

/// Thread-safe 20 MiB × 10 rolling JSONL audit engine with hash-chain integrity.
pub struct RollingAuditLogger {
    state: Mutex<WriterState>,
    pub(super) audit_dir: PathBuf,
    sinks: Mutex<Vec<Arc<dyn AuditSink>>>,
    events_tx: broadcast::Sender<AuditEntry>,
}

impl RollingAuditLogger {
    pub fn open(audit_dir: PathBuf, max_file_bytes: u64, max_files: usize) -> CsResult<Arc<Self>> {
        let state = WriterState::open(audit_dir.clone(), max_file_bytes, max_files)?;
        let (events_tx, _) = broadcast::channel(256);
        Ok(Arc::new(Self {
            state: Mutex::new(state),
            audit_dir,
            sinks: Mutex::new(Vec::new()),
            events_tx,
        }))
    }

    pub fn audit_dir(&self) -> &Path {
        &self.audit_dir
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEntry> {
        self.events_tx.subscribe()
    }

    pub fn register_sink(&self, sink: Arc<dyn AuditSink>) {
        if let Ok(mut list) = self.sinks.lock() {
            list.push(sink);
        }
    }

    pub fn log(&self, input: AuditEventInput) -> CsResult<AuditEntry> {
        let entry = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| CsError::internal("audit lock poisoned"))?;
            guard.append(input)?
        };
        let _ = self.events_tx.send(entry.clone());

        // Fan out to pluggable external sinks asynchronously without blocking local logging.
        let sinks = self
            .sinks
            .lock()
            .map(|l| l.clone())
            .unwrap_or_default();
        if !sinks.is_empty() {
            let entry_clone = entry.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                for sink in sinks {
                    let e = entry_clone.clone();
                    handle.spawn(async move {
                        let _ = sink.emit(&e).await;
                    });
                }
            }
        }
        Ok(entry)
    }
}
