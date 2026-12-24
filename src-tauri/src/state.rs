use cs_core::AppSettings;
use cs_mcp::SandboxService;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex};
use tauri::menu::MenuItem;
use tauri::{AppHandle, Manager, Theme, WebviewWindow};
use tokio_util::sync::CancellationToken;

pub(crate) const ALL_WINDOWS: &[&str] = &["main", "approval", "hud", "popover"];


pub(crate) struct TrayItems {
    pub(crate) open: MenuItem<tauri::Wry>,
    pub(crate) pop: MenuItem<tauri::Wry>,
    pub(crate) pause: MenuItem<tauri::Wry>,
    pub(crate) stop: MenuItem<tauri::Wry>,
    pub(crate) quit: MenuItem<tauri::Wry>,
}

pub(crate) struct AppHandleState {
    pub(crate) svc: Arc<SandboxService>,
    pub(crate) _server_cancel: CancellationToken,
    pub(crate) approval_hide_gen: AtomicU64,
    pub(crate) hud_hide_gen: AtomicU64,
    pub(crate) tray_items: Mutex<Option<TrayItems>>,
}

fn parse_tauri_theme(theme: &str) -> Option<Theme> {
    match theme {
        "dark" => Some(Theme::Dark),
        "light" => Some(Theme::Light),
        _ => None,
    }
}

pub(crate) fn apply_native_theme_to_window(win: &WebviewWindow, theme: &str) {
    let _ = win.set_theme(parse_tauri_theme(theme));
}

pub(crate) fn sync_all_window_themes_and_tray(app: &AppHandle, settings: &AppSettings) {
    for label in ALL_WINDOWS {
        if let Some(w) = app.get_webview_window(label) {
            apply_native_theme_to_window(&w, &settings.theme);
        }
    }
    let is_en = settings.locale == "en-US";
    if let Ok(guard) = app.state::<AppHandleState>().tray_items.lock() {
        if let Some(items) = guard.as_ref() {
            let _ = items.open.set_text(if is_en { "Open Console" } else { "打开主控台" });
            let _ = items.pop.set_text(if is_en { "Quick Control" } else { "快控面板" });
            let _ = items.pause.set_text(if is_en { "Pause / Resume" } else { "全局暂停 / 恢复" });
            let _ = items.stop.set_text(if is_en { "Emergency Stop" } else { "紧急急停" });
            let _ = items.quit.set_text(if is_en { "Quit" } else { "退出" });
        }
    }
}
