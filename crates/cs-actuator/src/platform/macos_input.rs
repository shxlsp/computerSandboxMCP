use super::macos_ax::verify_click_target_safe;
use crate::guard::synthetic_event_tag;
use cs_core::{CsError, CsResult};
use std::ffi::c_void;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CGPoint { x: f64, y: f64 }

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
        fn CGEventCreateMouseEvent(
            source: *const c_void,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> *mut c_void;
        fn CGEventCreateKeyboardEvent(
            source: *const c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;
        fn CGEventKeyboardSetUnicodeString(
            event: *mut c_void,
            string_length: usize,
            unicode_string: *const u16,
        );
        fn CGEventSetFlags(event: *mut c_void, flags: u64);
        fn CGEventSetIntegerValueField(event: *mut c_void, field: u32, value: i64);
        fn CGEventPost(tap: u32, event: *mut c_void);
        fn CGEventCreateScrollWheelEvent(
            source: *const c_void,
            units: u32,
            wheel_count: u32,
            wheel1: i32,
        ) -> *mut c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(cf: *const c_void);
}

const K_CG_EVENT_SOURCE_USER_DATA: u32 = 42;
const K_CG_HID_EVENT_TAP: u32 = 0;
const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
const K_CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
const K_CG_MOUSE_BUTTON_LEFT: u32 = 0;
const K_CG_MOUSE_BUTTON_RIGHT: u32 = 1;
const K_CG_SCROLL_UNIT_LINE: u32 = 1;

pub fn post_mouse(
    action: &str,
    abs_x: f64,
    abs_y: f64,
    to_x: f64,
    to_y: f64,
    delta: i32,
) -> CsResult<()> {
    verify_click_target_safe(abs_x, abs_y)?;
    if action == "drag" {
        verify_click_target_safe(to_x, to_y)?;
        // Sample midpoint to avoid dragging across protected windows.
        verify_click_target_safe((abs_x + to_x) / 2.0, (abs_y + to_y) / 2.0)?;
    }

    let tag = synthetic_event_tag();
    let post = |ev: *mut c_void| {
        if !ev.is_null() {
            unsafe {
                CGEventSetIntegerValueField(ev, K_CG_EVENT_SOURCE_USER_DATA, tag);
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev);
            }
        }
    };

    let pt = CGPoint { x: abs_x, y: abs_y };
    let mv = unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_MOUSE_MOVED, pt, K_CG_MOUSE_BUTTON_LEFT) };
    post(mv);

    match action {
        "move" => {}
        "click" => {
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_DOWN, pt, K_CG_MOUSE_BUTTON_LEFT) });
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_UP, pt, K_CG_MOUSE_BUTTON_LEFT) });
        }
        "double_click" => {
            for _ in 0..2 {
                post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_DOWN, pt, K_CG_MOUSE_BUTTON_LEFT) });
                post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_UP, pt, K_CG_MOUSE_BUTTON_LEFT) });
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        "right_click" => {
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_RIGHT_MOUSE_DOWN, pt, K_CG_MOUSE_BUTTON_RIGHT) });
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_RIGHT_MOUSE_UP, pt, K_CG_MOUSE_BUTTON_RIGHT) });
        }
        "drag" => {
            let dst = CGPoint { x: to_x, y: to_y };
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_DOWN, pt, K_CG_MOUSE_BUTTON_LEFT) });
            std::thread::sleep(std::time::Duration::from_millis(35));
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_DRAGGED, dst, K_CG_MOUSE_BUTTON_LEFT) });
            std::thread::sleep(std::time::Duration::from_millis(35));
            post(unsafe { CGEventCreateMouseEvent(std::ptr::null(), K_CG_EVENT_LEFT_MOUSE_UP, dst, K_CG_MOUSE_BUTTON_LEFT) });
        }
        "scroll" => {
            let ev = unsafe { CGEventCreateScrollWheelEvent(std::ptr::null(), K_CG_SCROLL_UNIT_LINE, 1, -delta) };
            post(ev);
        }
        other => return Err(CsError::invalid_args(format!("unknown mouse action: {other}"))),
    }
    Ok(())
}

pub fn post_type_text(text: &str) -> CsResult<()> {
    let tag = synthetic_event_tag();
    let utf16: Vec<u16> = text.encode_utf16().collect();
    for chunk in utf16.chunks(20) {
        let down = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, true) };
        if !down.is_null() {
            unsafe {
                CGEventKeyboardSetUnicodeString(down, chunk.len(), chunk.as_ptr());
                CGEventSetIntegerValueField(down, K_CG_EVENT_SOURCE_USER_DATA, tag);
                CGEventPost(K_CG_HID_EVENT_TAP, down);
                CFRelease(down);
            }
        }
        let up = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), 0, false) };
        if !up.is_null() {
            unsafe {
                CGEventSetIntegerValueField(up, K_CG_EVENT_SOURCE_USER_DATA, tag);
                CGEventPost(K_CG_HID_EVENT_TAP, up);
                CFRelease(up);
            }
        }
    }
    Ok(())
}

fn keycode_for(name: &str) -> Option<u16> {
    Some(match name {
        "a" => 0, "s" => 1, "d" => 2, "f" => 3, "h" => 4, "g" => 5, "z" => 6, "x" => 7,
        "c" => 8, "v" => 9, "b" => 11, "q" => 12, "w" => 13, "e" => 14, "r" => 15,
        "y" => 16, "t" => 17, "1" => 18, "2" => 19, "3" => 20, "4" => 21, "6" => 22,
        "5" => 23, "9" => 25, "7" => 26, "8" => 28, "0" => 29, "o" => 31, "u" => 32,
        "i" => 34, "p" => 35, "enter" | "return" => 36, "l" => 37, "j" => 38, "k" => 40,
        "n" => 45, "m" => 46, "tab" => 48, "space" => 49, "backspace" => 51,
        "esc" | "escape" => 53, "left" | "arrowleft" => 123, "right" | "arrowright" => 124,
        "down" | "arrowdown" => 125, "up" | "arrowup" => 126,
        _ => return None,
    })
}

pub fn post_hotkey(keys: &[String]) -> CsResult<()> {
    let mut flags = 0u64;
    let mut main_code = None;
    for raw in keys {
        let k = raw.trim().to_ascii_lowercase();
        match k.as_str() {
            "cmd" | "command" | "meta" | "super" => flags |= 1 << 20,
            "shift" => flags |= 1 << 17,
            "ctrl" | "control" => flags |= 1 << 18,
            "alt" | "option" | "opt" => flags |= 1 << 19,
            other => {
                main_code = Some(
                    keycode_for(other)
                        .ok_or_else(|| CsError::invalid_args(format!("unsupported key: {other}")))?,
                );
            }
        }
    }
    let code = main_code.ok_or_else(|| CsError::invalid_args("hotkey missing main key"))?;
    let tag = synthetic_event_tag();
    for down in [true, false] {
        let ev = unsafe { CGEventCreateKeyboardEvent(std::ptr::null(), code, down) };
        if !ev.is_null() {
            unsafe {
                CGEventSetFlags(ev, flags);
                CGEventSetIntegerValueField(ev, K_CG_EVENT_SOURCE_USER_DATA, tag);
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev);
            }
        }
    }
    Ok(())
}

pub fn activate_app(bundle_id: &str, timeout_ms: u64) -> CsResult<bool> {
    use objc2::rc::Retained;
    use objc2_app_kit::{NSApplicationActivationOptions, NSWorkspace};
    use objc2_foundation::NSString;

    let target = bundle_id.trim();
    if target.is_empty() {
        return Err(CsError::invalid_args("app_id cannot be empty"));
    }

    let matches_target = |app_id: &str, name: &str| {
        app_id.eq_ignore_ascii_case(target) || name.eq_ignore_ascii_case(target)
    };

    if let Some(fg) = super::macos_ax::frontmost_app() {
        if matches_target(&fg.app_id, &fg.display_name) {
            return Ok(true);
        }
    }

    let mut activated_running = false;
    {
        let ws = NSWorkspace::sharedWorkspace();
        let apps = ws.runningApplications();
        for i in 0..apps.count() {
            let app = apps.objectAtIndex(i);
            let bid = app
                .bundleIdentifier()
                .map(|s: Retained<NSString>| s.to_string())
                .unwrap_or_default();
            let name = app
                .localizedName()
                .map(|s: Retained<NSString>| s.to_string())
                .unwrap_or_default();
            if matches_target(&bid, &name) {
                #[allow(deprecated)]
                let opts = NSApplicationActivationOptions::ActivateAllWindows
                    | NSApplicationActivationOptions::ActivateIgnoringOtherApps;
                let _ = app.activateWithOptions(opts);
                activated_running = true;
                break;
            }
        }
    }

    if !activated_running {
        let _ = std::process::Command::new("/usr/bin/open")
            .args(["-b", target])
            .status();
    }

    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(100));
    let mut retried_open = !activated_running;
    while std::time::Instant::now() < deadline {
        if let Some(fg) = super::macos_ax::frontmost_app() {
            if matches_target(&fg.app_id, &fg.display_name) {
                return Ok(true);
            }
        }
        if !retried_open && deadline.saturating_duration_since(std::time::Instant::now()).as_millis() + 250 <= timeout_ms.max(100) as u128 {
            retried_open = true;
            let _ = std::process::Command::new("/usr/bin/open")
                .args(["-b", target])
                .status();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    Ok(super::macos_ax::frontmost_app()
        .is_some_and(|fg| matches_target(&fg.app_id, &fg.display_name)))
}

pub fn launch_app(bundle_id: &str, url: Option<&str>) -> CsResult<bool> {
    let mut cmd = std::process::Command::new("/usr/bin/open");
    cmd.args(["-b", bundle_id]);
    if let Some(u) = url.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg(u);
    }
    let status = cmd.status()?;
    if !status.success() {
        return Err(CsError::internal(format!("failed to open app {bundle_id}")));
    }
    activate_app(bundle_id, 2000)
}
