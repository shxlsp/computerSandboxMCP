pub mod guard;
pub mod platform;

use cs_core::{CsError, CsResult};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::DynamicImage;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Mutex;

pub use guard::{
    ensure_not_self_or_denied, is_coord_in_self_rects, is_escape_hotkey, list_installed_apps,
    set_self_protected_rects, synthetic_event_tag, AppIdentity, Rect,
};

pub struct ScreenshotResult {
    pub metadata: Value,
    pub jpeg_bytes: Vec<u8>,
}

/// Serialized Computer Use actuator with emergency stop & self-protection layers.
pub struct Actuator {
    queue: Arc<Mutex<()>>,
    emergency_stop: Arc<AtomicBool>,
}

impl Default for Actuator {
    fn default() -> Self {
        Self::new()
    }
}

impl Actuator {
    pub fn new() -> Self {
        Self {
            queue: Arc::new(Mutex::new(())),
            emergency_stop: Arc::new(AtomicBool::new(false)),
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
        platform::permissions()
    }

    pub fn frontmost_app(&self) -> Option<AppIdentity> {
        platform::frontmost_app()
    }

    fn monitor_bounds(display_index: usize) -> CsResult<xcap::Monitor> {
        let monitors = xcap::Monitor::all()
            .map_err(|e| CsError::internal(format!("enumerate displays failed: {e}")))?;
        if monitors.is_empty() {
            return Err(CsError::internal("no displays found"));
        }
        Ok(monitors
            .get(display_index)
            .cloned()
            .unwrap_or_else(|| monitors[0].clone()))
    }

    pub async fn capture_ui_tree(&self, max_nodes: usize) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        let app = platform::frontmost_app()
            .ok_or_else(|| CsError::internal("no frontmost application detected"))?;
        ensure_not_self_or_denied(&app)?;
        let mon = Self::monitor_bounds(0)?;
        let mx = mon.x().unwrap_or(0) as f64;
        let my = mon.y().unwrap_or(0) as f64;
        let mw = mon.width().unwrap_or(1440).max(1) as f64;
        let mh = mon.height().unwrap_or(900).max(1) as f64;
        tokio::task::spawn_blocking(move || platform::ui_tree(&app, max_nodes, mx, my, mw, mh))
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
        let mon = Self::monitor_bounds(display_index)?;
        let mon_x = mon.x().unwrap_or(0) as f64;
        let mon_y = mon.y().unwrap_or(0) as f64;
        let mon_w = mon.width().unwrap_or(1440).max(1) as f64;
        let mon_h = mon.height().unwrap_or(900).max(1) as f64;
        let fg = platform::frontmost_app();

        let (jpeg_bytes, redacted_count) = tokio::task::spawn_blocking(move || -> CsResult<(Vec<u8>, usize)> {
            let mut rgba = mon
                .capture_image()
                .map_err(|e| CsError::internal(format!("screen capture failed: {e}")))?;
            let img_w = rgba.width() as f64;
            let img_h = rgba.height() as f64;
            let scale_x = img_w / mon_w;
            let scale_y = img_h / mon_h;

            // Defense-in-depth redaction over any registered self-protected rects.
            let mut redacted = 0usize;
            for r in guard::get_self_protected_rects() {
                let x0 = ((r.x - mon_x) * scale_x).max(0.0) as u32;
                let y0 = ((r.y - mon_y) * scale_y).max(0.0) as u32;
                let x1 = ((r.x + r.width - mon_x) * scale_x).min(img_w) as u32;
                let y1 = ((r.y + r.height - mon_y) * scale_y).min(img_h) as u32;
                if x1 > x0 && y1 > y0 {
                    for py in y0..y1 {
                        for px in x0..x1 {
                            rgba.put_pixel(px, py, image::Rgba([0, 0, 0, 255]));
                        }
                    }
                    redacted += 1;
                }
            }

            let dyn_img = DynamicImage::ImageRgba8(rgba);
            let resized = if dyn_img.width() > 1280 {
                let nh = (dyn_img.height() as f64 * (1280.0 / dyn_img.width() as f64))
                    .round()
                    .max(1.0) as u32;
                dyn_img.resize_exact(1280, nh, FilterType::Triangle)
            } else {
                dyn_img
            };
            let rgb = resized.to_rgb8();
            let mut buf = Vec::new();
            JpegEncoder::new_with_quality(&mut buf, 72)
                .encode_image(&rgb)
                .map_err(|e| CsError::internal(format!("jpeg encode failed: {e}")))?;
            Ok((buf, redacted))
        })
        .await
        .map_err(|e| CsError::internal(e.to_string()))??;

        Ok(ScreenshotResult {
            metadata: json!({
                "display_index": display_index,
                "logical_width": mon_w,
                "logical_height": mon_h,
                "coord_scale": 1000,
                "redacted_count": redacted_count,
                "jpeg_bytes": jpeg_bytes.len(),
                "foreground_app": fg.map(|a| json!({ "app_id": a.app_id, "name": a.display_name, "pid": a.pid })),
            }),
            jpeg_bytes,
        })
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
        let mon = Self::monitor_bounds(display_index)?;
        let ox = mon.x().unwrap_or(0) as f64;
        let oy = mon.y().unwrap_or(0) as f64;
        let w = mon.width().unwrap_or(1440).max(1) as f64;
        let h = mon.height().unwrap_or(900).max(1) as f64;

        let abs_x = ox + (norm_x.clamp(0.0, 1000.0) / 1000.0) * (w - 1.0);
        let abs_y = oy + (norm_y.clamp(0.0, 1000.0) / 1000.0) * (h - 1.0);
        let dst_x = ox + (to_x.unwrap_or(norm_x).clamp(0.0, 1000.0) / 1000.0) * (w - 1.0);
        let dst_y = oy + (to_y.unwrap_or(norm_y).clamp(0.0, 1000.0) / 1000.0) * (h - 1.0);

        let act = action.to_string();
        tokio::task::spawn_blocking(move || platform::post_mouse(&act, abs_x, abs_y, dst_x, dst_y, delta))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;

        Ok(json!({ "ok": true, "action": action, "abs_x": abs_x.round(), "abs_y": abs_y.round() }))
    }

    pub async fn keyboard_type(&self, text: &str) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let _guard = self.queue.lock().await;
        if let Some(fg) = platform::frontmost_app() {
            ensure_not_self_or_denied(&fg)?;
        }
        let t = text.to_string();
        let len = t.chars().count();
        tokio::task::spawn_blocking(move || platform::post_type_text(&t))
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
        if let Some(fg) = platform::frontmost_app() {
            ensure_not_self_or_denied(&fg)?;
        }
        let copy = keys.clone();
        tokio::task::spawn_blocking(move || platform::post_hotkey(&copy))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
        Ok(json!({ "ok": true, "hotkey": keys }))
    }

    pub async fn clipboard_read(&self) -> CsResult<String> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        tokio::task::spawn_blocking(|| {
            let mut cb = arboard::Clipboard::new()
                .map_err(|e| CsError::internal(format!("clipboard open failed: {e}")))?;
            Ok(cb.get_text().unwrap_or_default())
        })
        .await
        .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn clipboard_write(&self, text: &str) -> CsResult<()> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        let owned = text.to_string();
        tokio::task::spawn_blocking(move || {
            let mut cb = arboard::Clipboard::new()
                .map_err(|e| CsError::internal(format!("clipboard open failed: {e}")))?;
            cb.set_text(owned)
                .map_err(|e| CsError::internal(format!("clipboard write failed: {e}")))
        })
        .await
        .map_err(|e| CsError::internal(e.to_string()))?
    }

    pub async fn open_app(&self, app_id: &str) -> CsResult<Value> {
        if self.is_emergency_stopped() {
            return Err(CsError::emergency("emergency stop active"));
        }
        if cs_core::is_builtin_deny_app(app_id, app_id) {
            return Err(CsError::hard_deny(format!(
                "cannot launch protected app: {app_id}"
            )));
        }
        let id = app_id.to_string();
        tokio::task::spawn_blocking(move || platform::launch_app(&id))
            .await
            .map_err(|e| CsError::internal(e.to_string()))??;
        Ok(json!({ "ok": true, "launched": app_id }))
    }
}
