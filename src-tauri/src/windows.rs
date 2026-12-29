use crate::state::{apply_native_theme_to_window, AppHandleState, TrayItems, ALL_WINDOWS};
use cs_actuator::Rect;
use cs_core::HudState;
use std::sync::atomic::Ordering;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, PhysicalPosition, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};

///
/// IMPORTANT: this may be called from a tokio worker thread (CoreEvent loop). Never touch
/// `NSWindow` directly here (e.g. raw `msg_send!`): AppKit window APIs are main-thread-only
/// and macOS kills the process with `EXC_BREAKPOINT` ("Must only be used from the main thread").
/// Tauri's `set_content_protected` dispatches to the main thread for us. All builders also set
/// `.content_protected(true)` so protection is applied at creation, before the window is shown.
pub fn apply_window_self_protection(app: &AppHandle, win: &WebviewWindow) {
    if let Err(e) = win.set_content_protected(true) {
        tracing::warn!("failed to enable content protection on {}: {e}", win.label());
    }
    sync_all_protected_rects(app);
}

/// Collect bounds across ALL visible, non-minimized self windows so hit-testing stays accurate.
pub(crate) fn sync_all_protected_rects(app: &AppHandle) {
    let mut all_rects = Vec::new();
    let mut floating_rects = Vec::new();
    for label in ALL_WINDOWS {
        if let Some(w) = app.get_webview_window(label) {
            if !w.is_visible().unwrap_or(false) || w.is_minimized().unwrap_or(false) {
                continue;
            }
            if let (Ok(pos), Ok(size)) = (w.outer_position(), w.outer_size()) {
                let scale = w.scale_factor().unwrap_or(1.0).max(1.0);
                let rect = Rect {
                    x: pos.x as f64 / scale,
                    y: pos.y as f64 / scale,
                    width: size.width as f64 / scale,
                    height: size.height as f64 / scale,
                };
                all_rects.push(rect);
                if *label != "main" {
                    floating_rects.push(rect);
                }
            }
        }
    }
    cs_actuator::set_self_protected_rects(all_rects);
    cs_actuator::set_self_floating_rects(floating_rects);
}

fn attach_lifecycle_hooks(app: AppHandle, win: &WebviewWindow, is_popover: bool) {
    let app_ev = app.clone();
    win.on_window_event(move |ev| match ev {
        WindowEvent::Moved(_) | WindowEvent::Resized(_) | WindowEvent::Destroyed => {
            sync_all_protected_rects(&app_ev);
        }
        WindowEvent::Focused(false) if is_popover => {
            if let Some(p) = app_ev.get_webview_window("popover") {
                let _ = p.destroy();
                sync_all_protected_rects(&app_ev);
            }
        }
        WindowEvent::Focused(_) => {
            sync_all_protected_rects(&app_ev);
        }
        _ => {}
    });
}

/// On-Demand WebView: main console is destroyed on close so idle RSS stays ≤25 MB.
pub fn open_main_console(app: &AppHandle) -> Result<(), String> {
    if let Some(existing) = app.get_webview_window("main") {
        let _ = existing.show();
        let _ = existing.set_focus();
        return Ok(());
    }
    let win = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html?view=main".into()))
        .title("Computer Sandbox MCP")
        .inner_size(1060.0, 700.0)
        .min_inner_size(920.0, 600.0)
        .content_protected(true)
        .build()
        .map_err(|e| e.to_string())?;
    let cur_theme = app.state::<AppHandleState>().svc.get_app_settings().theme;
    apply_native_theme_to_window(&win, &cur_theme);
    apply_window_self_protection(app, &win);
    attach_lifecycle_hooks(app.clone(), &win, false);
    Ok(())
}

pub fn toggle_popover(app: &AppHandle) -> Result<(), String> {
    if let Some(existing) = app.get_webview_window("popover") {
        let _ = existing.destroy();
        sync_all_protected_rects(app);
        return Ok(());
    }
    let mut builder = WebviewWindowBuilder::new(
        app,
        "popover",
        WebviewUrl::App("index.html?view=popover".into()),
    )
    .title("Quick Control")
    .content_protected(true)
    .inner_size(340.0, 412.0)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .skip_taskbar(true);
    if let Ok(Some(mon)) = app.primary_monitor() {
        let scale = mon.scale_factor();
        let mw = mon.size().width as f64 / scale;
        builder = builder.position((mw - 356.0).max(16.0), 34.0);
    }
    let win = builder.build().map_err(|e| e.to_string())?;
    let cur_theme = app.state::<AppHandleState>().svc.get_app_settings().theme;
    apply_native_theme_to_window(&win, &cur_theme);
    apply_window_self_protection(app, &win);
    attach_lifecycle_hooks(app.clone(), &win, true);
    let _ = win.set_focus();
    Ok(())
}

pub fn ensure_approval_window(app: &AppHandle) {
    if let Some(existing) = app.get_webview_window("approval") {
        let _ = existing.show();
        return;
    }
    let mut builder = WebviewWindowBuilder::new(
        app,
        "approval",
        WebviewUrl::App("index.html?view=approval".into()),
    )
    .title("Approval Required")
    .content_protected(true)
    .inner_size(424.0, 340.0)
    .resizable(false)
    .decorations(false)
    .transparent(true)
    .shadow(false)
    .always_on_top(true)
    .skip_taskbar(true)
    .focused(false);
    if let Ok(Some(mon)) = app.primary_monitor() {
        let scale = mon.scale_factor();
        let mw = mon.size().width as f64 / scale;
        builder = builder.position((mw - 440.0).max(16.0), 40.0);
    }
    if let Ok(win) = builder.build() {
        let cur_theme = app.state::<AppHandleState>().svc.get_app_settings().theme;
        apply_native_theme_to_window(&win, &cur_theme);
        apply_window_self_protection(app, &win);
        attach_lifecycle_hooks(app.clone(), &win, false);
    }
}

pub(crate) fn sync_hud_window(app: &AppHandle, state: &AppHandleState, hud: &HudState) {
    if hud.active || hud.emergency {
        state.hud_hide_gen.fetch_add(1, Ordering::SeqCst);
        if app.get_webview_window("hud").is_none() {
            let mut builder = WebviewWindowBuilder::new(
                app,
                "hud",
                WebviewUrl::App("index.html?view=hud".into()),
            )
            .title("Control HUD")
            .content_protected(true)
            .inner_size(560.0, 54.0)
            .resizable(false)
            .decorations(false)
            .transparent(true)
            .shadow(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .focused(false);
            if let Ok(Some(mon)) = app.primary_monitor() {
                let scale = mon.scale_factor();
                let mw = mon.size().width as f64 / scale;
                builder = builder.position(((mw - 560.0) / 2.0).max(16.0), 36.0);
            }
            if let Ok(win) = builder.build() {
                let cur_theme = app.state::<AppHandleState>().svc.get_app_settings().theme;
                apply_native_theme_to_window(&win, &cur_theme);
                apply_window_self_protection(app, &win);
                attach_lifecycle_hooks(app.clone(), &win, false);
                let _ = win.set_ignore_cursor_events(false);
                if let Ok(Some(mon)) = app.primary_monitor() {
                    let mw = mon.size().width;
                    let w = win.outer_size().map(|s| s.width).unwrap_or(560);
                    let _ = win.set_position(PhysicalPosition::new(((mw - w) / 2) as i32, 36));
                }
            }
        }
    } else {
        // Destroy HUD WebView after 3s idle to reclaim memory.
        let gen = state.hud_hide_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let app_bg = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            let cur_gen = app_bg
                .state::<AppHandleState>()
                .hud_hide_gen
                .load(Ordering::SeqCst);
            if cur_gen == gen {
                if let Some(w) = app_bg.get_webview_window("hud") {
                    let _ = w.destroy();
                    sync_all_protected_rects(&app_bg);
                }
            }
        });
    }
}

pub(crate) fn schedule_approval_destroy_if_empty(app: &AppHandle, state: &AppHandleState) {
    if !state.svc.list_pending_approvals().is_empty() {
        return;
    }
    let gen = state.approval_hide_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let app_bg = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let st = app_bg.state::<AppHandleState>();
        if st.approval_hide_gen.load(Ordering::SeqCst) == gen
            && st.svc.list_pending_approvals().is_empty()
        {
            if let Some(w) = app_bg.get_webview_window("approval") {
                let _ = w.destroy();
                sync_all_protected_rects(&app_bg);
            }
        }
    });
}


pub(crate) fn setup_tray(app: &AppHandle, is_en: bool) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open_console", if is_en { "Open Console" } else { "打开主控台" }, true, None::<&str>)?;
    let pop_item = MenuItem::with_id(app, "toggle_popover", if is_en { "Quick Control" } else { "快控面板" }, true, None::<&str>)?;
    let pause_item = MenuItem::with_id(app, "toggle_pause", if is_en { "Pause / Resume" } else { "全局暂停 / 恢复" }, true, None::<&str>)?;
    let stop_item = MenuItem::with_id(app, "emergency_stop", if is_en { "Emergency Stop" } else { "紧急急停" }, true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", if is_en { "Quit" } else { "退出" }, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open_item, &pop_item, &pause_item, &stop_item, &sep, &quit_item])?;

    if let Ok(mut guard) = app.state::<AppHandleState>().tray_items.lock() {
        *guard = Some(TrayItems {
            open: open_item,
            pop: pop_item,
            pause: pause_item,
            stop: stop_item,
            quit: quit_item,
        });
    }

    let mut tray = TrayIconBuilder::new()
        .menu(&menu)
        .tooltip("Computer Sandbox MCP")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| match ev.id.as_ref() {
            "open_console" => {
                let _ = open_main_console(app);
            }
            "toggle_popover" => {
                let _ = toggle_popover(app);
            }
            "toggle_pause" => {
                let st = app.state::<AppHandleState>();
                let cur = st.svc.store.snapshot.load().paused;
                let _ = st.svc.set_global_paused(!cur);
            }
            "emergency_stop" => {
                let st = app.state::<AppHandleState>();
                st.svc.trigger_emergency_stop("tray_menu");
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                let _ = toggle_popover(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    Ok(())
}
