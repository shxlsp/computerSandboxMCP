pub mod backend;
pub mod guard;
pub mod platform;

use cs_core::{CsError, CsResult};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

pub use backend::{DesktopBackend, DisplayBounds, NativeDesktopBackend, ScreenshotResult};
pub use guard::{
    ensure_not_self_or_denied, is_coord_in_self_floating_rects, is_coord_in_self_rects,
    is_escape_hotkey, list_installed_apps, set_self_floating_rects, set_self_protected_rects,
    synthetic_event_tag, AppIdentity, Rect,
};

/// Serialized Computer Use actuator with emergency stop & self-protection layers.
pub struct Actuator {
    queue: Arc<Mutex<()>>,
    emergency_stop: Arc<AtomicBool>,
    backend: Arc<dyn DesktopBackend>,
}

impl Default for Actuator {
    fn default() -> Self {
        Self::new()
    }
}

impl Actuator {
    pub fn new() -> Self {
        Self::with_backend(Arc::new(NativeDesktopBackend))
    }

    pub fn with_backend(backend: Arc<dyn DesktopBackend>) -> Self {
        Self {
            queue: Arc::new(Mutex::new(())),
            emergency_stop: Arc::new(AtomicBool::new(false)),
            backend,
        }
    }

    pub fn trigger_emergency_stop(&self) {
        self.emergency_stop.store(true, Ordering::SeqCst);
    }

    pub fn reset_emergency_stop(&self) {
        self.emergency_stop.store(false, Ordering::SeqCst);
    }

    pub fn is_emergency_stopped(&self) -> bool {
        self.emergency_stop.load(Ordering::SeqCst)
    }

    pub fn check_permissions(&self) -> (bool, bool) {
        self.backend.permissions()
    }

    pub fn frontmost_app(&self) -> Option<AppIdentity> {
        self.backend.frontmost_app()
    }

    pub fn is_focused_secure_field(&self) -> bool {
        self.backend.is_focused_secure_field()
    }

    pub async fn capture_ui_tree(&self, max_nodes: usize) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        let app = self
            .backend
            .frontmost_app()
            .ok_or_else(|| CsError::internal("no frontmost application detected"))?;
        ensure_not_self_or_denied(&app)?;
        let mon = self.backend.display_bounds(0)?;
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || {
            backend.ui_tree(&app, max_nodes, mon.x, mon.y, mon.width, mon.height)
        })
        .await
        .map_err(|e| CsError::internal(e.to_string()))?
    }

    /// Capture display or window as compressed JPEG (max width 1280px).
    /// NOTE: Our own windows must set `NSWindow.sharingType = .none` (macOS) and
    /// `WDA_EXCLUDEFROMCAPTURE` (Windows) so OS compositor excludes them from capture.
    /// Additionally, if a self-protected rect overlaps a full-display capture, we
    /// redact the rectangle with solid black as defense-in-depth.
    pub async fn screenshot(&self, display_index: usize) -> CsResult<ScreenshotResult> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.screenshot(display_index))
            .await
            .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn mouse(
        &self,
        action: &str,
        norm_x: f64,
        norm_y: f64,
        to_x: Option<f64>,
        to_y: Option<f64>,
        delta: i32,
        display_index: usize,
    ) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        let mon = self.backend.display_bounds(display_index)?;

        let abs_x = mon.x + (norm_x.clamp(0.0, 1000.0) / 1000.0) * (mon.width - 1.0);
        let abs_y = mon.y + (norm_y.clamp(0.0, 1000.0) / 1000.0) * (mon.height - 1.0);
        let dst_x = mon.x + (to_x.unwrap_or(norm_x).clamp(0.0, 1000.0) / 1000.0) * (mon.width - 1.0);
        let dst_y = mon.y + (to_y.unwrap_or(norm_y).clamp(0.0, 1000.0) / 1000.0) * (mon.height - 1.0);

        let act = action.to_string();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.mouse(&act, abs_x, abs_y, dst_x, dst_y, delta))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;

        Ok(json!({ "ok": true, "action": action, "abs_x": abs_x.round(), "abs_y": abs_y.round() }))
    }

    pub async fn keyboard_type(&self, text: &str) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        if let Some(fg) = self.backend.frontmost_app() {
            ensure_not_self_or_denied(&fg)?;
        }
        let t = text.to_string();
        let len = t.chars().count();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.keyboard_type(&t))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
        Ok(json!({ "ok": true, "typed_chars": len }))
    }

    pub async fn keyboard_hotkey(&self, keys: Vec<String>) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        if is_escape_hotkey(&keys) {
            return Err(CsError::hard_deny(format!(
                "hotkey {:?} is blocked to prevent sandbox escape",
                keys
            )));
        }
        let _guard = self.queue.lock().await;
        if let Some(fg) = self.backend.frontmost_app() {
            ensure_not_self_or_denied(&fg)?;
        }
        let copy = keys.clone();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.keyboard_hotkey(&copy))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
        Ok(json!({ "ok": true, "hotkey": keys }))
    }

    pub async fn clipboard_read(&self) -> CsResult<String> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.clipboard_read())
            .await
            .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn clipboard_write(&self, text: &str) -> CsResult<()> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let owned = text.to_string();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.clipboard_write(&owned))
            .await
            .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn activate_app(&self, app_id: &str, timeout_ms: u64) -> CsResult<bool> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        if cs_core::is_builtin_deny_app(app_id, app_id) {
            return Err(CsError::hard_deny(format!(
                "cannot activate protected app: {app_id}"
            )));
        }
        let id = app_id.to_string();
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.activate_app(&id, timeout_ms))
            .await
            .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn open_app(&self, app_id: &str, url: Option<&str>) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        if cs_core::is_builtin_deny_app(app_id, app_id) {
            return Err(CsError::hard_deny(format!(
                "cannot launch protected app: {app_id}"
            )));
        }
        let clean_url = match url.map(str::trim).filter(|s| !s.is_empty()) {
            Some(u) if u.starts_with("http://") || u.starts_with("https://") => Some(u.to_string()),
            Some(_) => {
                return Err(CsError::invalid_args(
                    "url must start with http:// or https://",
                ))
            }
            None => None,
        };
        let id = app_id.to_string();
        let url_bg = clean_url.clone();
        let backend = Arc::clone(&self.backend);
        let frontmost = tokio::task::spawn_blocking(move || backend.launch_app(&id, url_bg.as_deref()))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
        Ok(json!({ "ok": true, "launched": app_id, "url": clean_url, "frontmost": frontmost }))
    }
}
