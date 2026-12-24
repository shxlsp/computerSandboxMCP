use base64::Engine as _;
use chrono::{Duration, Utc};
use cs_core::{CsError, CsResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClickOverlay {
    pub x: f64,
    pub y: f64,
    #[serde(default)]
    pub to_x: Option<f64>,
    #[serde(default)]
    pub to_y: Option<f64>,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactBundle {
    pub mime_type: String,
    pub data_base64: String,
    #[serde(default)]
    pub overlay: Option<ClickOverlay>,
}

/// Manages visual evidence screenshots separately from the 20 MiB × 10 JSONL log window.
pub struct ArtifactStore {
    root_dir: PathBuf,
    max_bytes: u64,
    max_days: u64,
}

impl ArtifactStore {
    pub fn new(root_dir: PathBuf, max_bytes: u64, max_days: u64) -> CsResult<Self> {
        fs::create_dir_all(&root_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self {
            root_dir,
            max_bytes,
            max_days,
        })
    }

    pub fn save_jpeg(
        &self,
        artifact_id: &str,
        jpeg_bytes: &[u8],
        overlay: Option<ClickOverlay>,
    ) -> CsResult<PathBuf> {
        let day = Utc::now().format("%Y-%m-%d").to_string();
        let day_dir = self.root_dir.join(day);
        fs::create_dir_all(&day_dir)?;
        let img_path = day_dir.join(format!("{artifact_id}.jpg"));
        fs::write(&img_path, jpeg_bytes)?;
        if let Some(ov) = overlay {
            let meta_path = day_dir.join(format!("{artifact_id}.json"));
            fs::write(&meta_path, serde_json::to_vec(&ov)?)?;
        }
        self.prune_fifo();
        Ok(img_path)
    }

    pub fn load(&self, artifact_id: &str) -> CsResult<ArtifactBundle> {
        if artifact_id.contains('/') || artifact_id.contains('\\') || artifact_id.contains("..") {
            return Err(CsError::invalid_args("invalid artifact_id"));
        }
        for entry in fs::read_dir(&self.root_dir)?.flatten() {
            let day_dir = entry.path();
            if !day_dir.is_dir() {
                continue;
            }
            let img_path = day_dir.join(format!("{artifact_id}.jpg"));
            if img_path.exists() {
                let bytes = fs::read(&img_path)?;
                let meta_path = day_dir.join(format!("{artifact_id}.json"));
                let overlay = fs::read(&meta_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<ClickOverlay>(&b).ok());
                return Ok(ArtifactBundle {
                    mime_type: "image/jpeg".to_string(),
                    data_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
                    overlay,
                });
            }
        }
        Err(CsError::not_found(format!("artifact not found: {artifact_id}")))
    }

    /// Enforce independent retention cap (FIFO by mtime + max age in days).
    pub fn prune_fifo(&self) {
        let cutoff = Utc::now() - Duration::days(self.max_days as i64);
        let mut files: Vec<(PathBuf, u64, std::time::SystemTime)> = Vec::new();
        let mut total_bytes = 0u64;

        let Ok(days) = fs::read_dir(&self.root_dir) else { return };
        for d in days.flatten() {
            let dp = d.path();
            if !dp.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&dp) else { continue };
            for e in entries.flatten() {
                let ep = e.path();
                if let Ok(meta) = fs::metadata(&ep) {
                    if meta.is_file() {
                        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                        let dt = chrono::DateTime::<Utc>::from(mtime);
                        if dt < cutoff {
                            let _ = fs::remove_file(&ep);
                            continue;
                        }
                        total_bytes += meta.len();
                        files.push((ep, meta.len(), mtime));
                    }
                }
            }
        }

        if total_bytes > self.max_bytes {
            files.sort_by_key(|(_, _, t)| *t); // oldest first
            for (path, size, _) in files {
                if total_bytes <= self.max_bytes {
                    break;
                }
                if fs::remove_file(&path).is_ok() {
                    total_bytes = total_bytes.saturating_sub(size);
                }
            }
        }
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}
