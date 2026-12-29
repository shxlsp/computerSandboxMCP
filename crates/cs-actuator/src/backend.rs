use crate::guard::{self, AppIdentity};
use crate::platform;
use cs_core::{CsError, CsResult};
use image::codecs::jpeg::JpegEncoder;
use image::imageops::FilterType;
use image::DynamicImage;
use serde_json::{json, Value};

#[derive(Debug, Clone, Copy)]
pub struct DisplayBounds {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

pub struct ScreenshotResult {
    pub metadata: Value,
    pub jpeg_bytes: Vec<u8>,
}

/// Minimal testability seam decoupling `Actuator` from OS-specific `platform::*` calls.
pub trait DesktopBackend: Send + Sync {
    fn permissions(&self) -> (bool, bool);
    fn frontmost_app(&self) -> Option<AppIdentity>;
    fn display_bounds(&self, display_index: usize) -> CsResult<DisplayBounds>;
    fn ui_tree(
        &self,
        app: &AppIdentity,
        max_nodes: usize,
        mon_x: f64,
        mon_y: f64,
        mon_w: f64,
        mon_h: f64,
    ) -> CsResult<Value>;
    fn screenshot(&self, display_index: usize) -> CsResult<ScreenshotResult>;
    fn mouse(
        &self,
        action: &str,
        abs_x: f64,
        abs_y: f64,
        dst_x: f64,
        dst_y: f64,
        delta: i32,
    ) -> CsResult<()>;
    fn keyboard_type(&self, text: &str) -> CsResult<()>;
    fn keyboard_hotkey(&self, keys: &[String]) -> CsResult<()>;
    fn clipboard_read(&self) -> CsResult<String>;
    fn clipboard_write(&self, text: &str) -> CsResult<()>;
    fn launch_app(&self, app_id: &str, url: Option<&str>) -> CsResult<bool>;
    fn activate_app(&self, app_id: &str, timeout_ms: u64) -> CsResult<bool>;
    fn is_focused_secure_field(&self) -> bool {
        false
    }
}

/// Production backend delegating directly to the native platform implementation.
pub struct NativeDesktopBackend;

impl NativeDesktopBackend {
    fn monitor_for(display_index: usize) -> CsResult<xcap::Monitor> {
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
}

impl DesktopBackend for NativeDesktopBackend {
    fn permissions(&self) -> (bool, bool) {
        platform::permissions()
    }

    fn frontmost_app(&self) -> Option<AppIdentity> {
        platform::frontmost_app()
    }

    fn display_bounds(&self, display_index: usize) -> CsResult<DisplayBounds> {
        let mon = Self::monitor_for(display_index)?;
        Ok(DisplayBounds {
            x: mon.x().unwrap_or(0) as f64,
            y: mon.y().unwrap_or(0) as f64,
            width: mon.width().unwrap_or(1440).max(1) as f64,
            height: mon.height().unwrap_or(900).max(1) as f64,
        })
    }

    fn ui_tree(
        &self,
        app: &AppIdentity,
        max_nodes: usize,
        mon_x: f64,
        mon_y: f64,
        mon_w: f64,
        mon_h: f64,
    ) -> CsResult<Value> {
        platform::ui_tree(app, max_nodes, mon_x, mon_y, mon_w, mon_h)
    }

    fn screenshot(&self, display_index: usize) -> CsResult<ScreenshotResult> {
        let mon = Self::monitor_for(display_index)?;
        let mon_x = mon.x().unwrap_or(0) as f64;
        let mon_y = mon.y().unwrap_or(0) as f64;
        let mon_w = mon.width().unwrap_or(1440).max(1) as f64;
        let mon_h = mon.height().unwrap_or(900).max(1) as f64;
        let fg = platform::frontmost_app();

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
        let mut jpeg_bytes = Vec::new();
        JpegEncoder::new_with_quality(&mut jpeg_bytes, 72)
            .encode_image(&rgb)
            .map_err(|e| CsError::internal(format!("jpeg encode failed: {e}")))?;

        Ok(ScreenshotResult {
            metadata: json!({
                "display_index": display_index,
                "logical_width": mon_w,
                "logical_height": mon_h,
                "coord_scale": 1000,
                "redacted_count": redacted,
                "jpeg_bytes": jpeg_bytes.len(),
                "foreground_app": fg.map(|a| json!({ "app_id": a.app_id, "name": a.display_name, "pid": a.pid })),
            }),
            jpeg_bytes,
        })
    }

    fn mouse(
        &self,
        action: &str,
        abs_x: f64,
        abs_y: f64,
        dst_x: f64,
        dst_y: f64,
        delta: i32,
    ) -> CsResult<()> {
        platform::post_mouse(action, abs_x, abs_y, dst_x, dst_y, delta)
    }

    fn keyboard_type(&self, text: &str) -> CsResult<()> {
        platform::post_type_text(text)
    }

    fn keyboard_hotkey(&self, keys: &[String]) -> CsResult<()> {
        platform::post_hotkey(keys)
    }

    fn clipboard_read(&self) -> CsResult<String> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| CsError::internal(format!("clipboard open failed: {e}")))?;
        Ok(cb.get_text().unwrap_or_default())
    }

    fn clipboard_write(&self, text: &str) -> CsResult<()> {
        let mut cb = arboard::Clipboard::new()
            .map_err(|e| CsError::internal(format!("clipboard open failed: {e}")))?;
        cb.set_text(text.to_string())
            .map_err(|e| CsError::internal(format!("clipboard write failed: {e}")))
    }

    fn launch_app(&self, app_id: &str, url: Option<&str>) -> CsResult<bool> {
        platform::launch_app(app_id, url)
    }

    fn activate_app(&self, app_id: &str, timeout_ms: u64) -> CsResult<bool> {
        platform::activate_app(app_id, timeout_ms)
    }
}
