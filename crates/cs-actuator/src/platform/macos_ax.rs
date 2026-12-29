use crate::guard::{is_coord_in_self_floating_rects, is_coord_in_self_rects, AppIdentity};
use cs_core::{CsError, CsResult};
use objc2::rc::Retained;
use objc2_app_kit::NSWorkspace;
use objc2_foundation::NSString;
use serde_json::{json, Value};
use std::ffi::{c_char, c_void, CString};

type CFTypeRef = *const c_void;
type AXUIElementRef = *const c_void;
type CFIndex = isize;
type AXError = i32;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_AX_VALUE_TYPE_CGPOINT: u32 = 1;
const K_AX_VALUE_TYPE_CGSIZE: u32 = 2;

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CGPoint { x: f64, y: f64 }
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CGSize { width: f64, height: f64 }

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    pub fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFTypeRef;
}

extern "C" {
    fn CFRelease(cf: CFTypeRef);
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithCString(
        alloc: *const c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> CFTypeRef;
    fn CFStringGetLength(s: CFTypeRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(len: CFIndex, encoding: u32) -> CFIndex;
    fn CFStringGetCString(s: CFTypeRef, buf: *mut c_char, size: CFIndex, encoding: u32) -> bool;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(arr: CFTypeRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(arr: CFTypeRef, idx: CFIndex) -> CFTypeRef;
    fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberGetValue(num: CFTypeRef, t: CFIndex, out: *mut c_void) -> bool;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    pub fn AXIsProcessTrusted() -> bool;
    fn AXUIElementCreateApplication(pid: i32) -> AXUIElementRef;
    fn AXUIElementCopyAttributeValue(
        el: AXUIElementRef,
        attr: CFTypeRef,
        value: *mut CFTypeRef,
    ) -> AXError;
    fn AXValueGetTypeID() -> usize;
    fn AXValueGetValue(value: CFTypeRef, vt: u32, out: *mut c_void) -> bool;
}


struct CfOwned(CFTypeRef);
impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn cf_str(s: &str) -> Option<CfOwned> {
    let c = CString::new(s).ok()?;
    let ptr = unsafe {
        CFStringCreateWithCString(std::ptr::null(), c.as_ptr(), K_CF_STRING_ENCODING_UTF8)
    };
    (!ptr.is_null()).then_some(CfOwned(ptr))
}

fn cf_to_string(cf: CFTypeRef) -> Option<String> {
    if cf.is_null() || unsafe { CFGetTypeID(cf) != CFStringGetTypeID() } {
        return None;
    }
    let len = unsafe { CFStringGetLength(cf) };
    let max = unsafe { CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) };
    if !(0..=65536).contains(&max) {
        return None;
    }
    let mut buf = vec![0u8; max as usize + 1];
    let ok = unsafe {
        CFStringGetCString(
            cf,
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len() as CFIndex,
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    if !ok {
        return None;
    }
    let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..nul]).into_owned())
}

fn cf_to_i64(cf: CFTypeRef) -> Option<i64> {
    if cf.is_null() || unsafe { CFGetTypeID(cf) != CFNumberGetTypeID() } {
        return None;
    }
    let mut val = 0i64;
    // kCFNumberSInt64Type = 4
    if unsafe { CFNumberGetValue(cf, 4, (&mut val as *mut i64).cast::<c_void>()) } {
        Some(val)
    } else {
        None
    }
}

fn cf_to_f64(cf: CFTypeRef) -> Option<f64> {
    if cf.is_null() || unsafe { CFGetTypeID(cf) != CFNumberGetTypeID() } {
        return None;
    }
    let mut val = 0f64;
    // kCFNumberFloat64Type = 6
    if unsafe { CFNumberGetValue(cf, 6, (&mut val as *mut f64).cast::<c_void>()) } {
        Some(val)
    } else {
        None
    }
}

fn ax_copy(el: AXUIElementRef, attr: &str) -> Option<CfOwned> {
    let k = cf_str(attr)?;
    let mut out: CFTypeRef = std::ptr::null();
    let err = unsafe { AXUIElementCopyAttributeValue(el, k.0, &mut out) };
    if err == 0 && !out.is_null() {
        Some(CfOwned(out))
    } else {
        None
    }
}

fn ax_str(el: AXUIElementRef, attr: &str) -> Option<String> {
    cf_to_string(ax_copy(el, attr)?.0)
}

pub fn permissions() -> (bool, bool) {
    let screen = unsafe { CGPreflightScreenCaptureAccess() };
    let ax = unsafe { AXIsProcessTrusted() };
    (screen, ax)
}

pub fn frontmost_app() -> Option<AppIdentity> {
    let ws = NSWorkspace::sharedWorkspace();
    let app = ws.frontmostApplication()?;
    let name = app
        .localizedName()
        .map(|s: Retained<NSString>| s.to_string())
        .unwrap_or_default();
    let bid = app
        .bundleIdentifier()
        .map(|s: Retained<NSString>| s.to_string())
        .unwrap_or_default();
    let pid = app.processIdentifier();
    Some(AppIdentity {
        app_id: if bid.is_empty() { name.clone() } else { bid },
        display_name: name,
        pid,
    })
}

/// Z-Order window hit-test returning the topmost visible window owner PID at `(abs_x, abs_y)`.
pub fn window_pid_at(abs_x: f64, abs_y: f64) -> Option<i32> {
    // kCGWindowListOptionOnScreenOnly = 1, kCGWindowListExcludeDesktopElements = 16
    let list_ptr = unsafe { CGWindowListCopyWindowInfo(1 | 16, 0) };
    if list_ptr.is_null() {
        return None;
    }
    let list = CfOwned(list_ptr);
    if unsafe { CFGetTypeID(list.0) != CFArrayGetTypeID() } {
        return None;
    }
    let count = unsafe { CFArrayGetCount(list.0) };
    let k_bounds = cf_str("kCGWindowBounds")?;
    let k_pid = cf_str("kCGWindowOwnerPID")?;
    let k_layer = cf_str("kCGWindowLayer")?;
    let k_alpha = cf_str("kCGWindowAlpha")?;
    let k_x = cf_str("X")?;
    let k_y = cf_str("Y")?;
    let k_w = cf_str("Width")?;
    let k_h = cf_str("Height")?;

    for i in 0..count {
        let dict = unsafe { CFArrayGetValueAtIndex(list.0, i) };
        if dict.is_null() {
            continue;
        }
        let layer = cf_to_i64(unsafe { CFDictionaryGetValue(dict, k_layer.0) }).unwrap_or(0);
        if layer < 0 {
            continue;
        }
        let alpha = cf_to_f64(unsafe { CFDictionaryGetValue(dict, k_alpha.0) }).unwrap_or(1.0);
        if alpha <= 0.01 {
            continue;
        }
        let bounds = unsafe { CFDictionaryGetValue(dict, k_bounds.0) };
        if bounds.is_null() {
            continue;
        }
        let x = cf_to_f64(unsafe { CFDictionaryGetValue(bounds, k_x.0) }).unwrap_or(0.0);
        let y = cf_to_f64(unsafe { CFDictionaryGetValue(bounds, k_y.0) }).unwrap_or(0.0);
        let w = cf_to_f64(unsafe { CFDictionaryGetValue(bounds, k_w.0) }).unwrap_or(0.0);
        let h = cf_to_f64(unsafe { CFDictionaryGetValue(bounds, k_h.0) }).unwrap_or(0.0);
        if w > 1.0 && h > 1.0 && abs_x >= x && abs_x <= x + w && abs_y >= y && abs_y <= y + h {
            if let Some(pid) = cf_to_i64(unsafe { CFDictionaryGetValue(dict, k_pid.0) }) {
                return Some(pid as i32);
            }
        }
    }
    None
}

pub(super) fn verify_click_target_safe(abs_x: f64, abs_y: f64) -> CsResult<()> {
    // Always-on-top self floating windows (approval / hud / popover) are unconditionally protected.
    if is_coord_in_self_floating_rects(abs_x, abs_y) {
        return Err(CsError::self_protected(
            "target coordinate hits ComputerSandboxMCP floating window area",
        ));
    }
    let self_pid = std::process::id() as i32;
    if let Some(pid) = window_pid_at(abs_x, abs_y) {
        if pid == self_pid {
            return Err(CsError::self_protected(
                "topmost window at coordinate belongs to ComputerSandboxMCP",
            ));
        }
        // Also block clicking on any running built-in deny app window (e.g. Terminal, 1Password, System Settings).
        let ws = NSWorkspace::sharedWorkspace();
        let apps = ws.runningApplications();
        for i in 0..apps.count() {
            let app = apps.objectAtIndex(i);
            if app.processIdentifier() == pid {
                let name = app
                    .localizedName()
                    .map(|s: Retained<NSString>| s.to_string())
                    .unwrap_or_default();
                let bid = app
                    .bundleIdentifier()
                    .map(|s: Retained<NSString>| s.to_string())
                    .unwrap_or_default();
                if cs_core::is_builtin_deny_app(&bid, &name) {
                    return Err(CsError::hard_deny(format!(
                        "topmost window at coordinate belongs to protected app '{}' ({bid})",
                        name
                    )));
                }
                break;
            }
        }
        return Ok(());
    }
    // Fail closed if Z-order window lookup returned no owner.
    if is_coord_in_self_rects(abs_x, abs_y) {
        return Err(CsError::self_protected(
            "target coordinate hits ComputerSandboxMCP protected window area",
        ));
    }
    Ok(())
}

fn walk_ax(
    el: AXUIElementRef,
    depth: u8,
    limit: usize,
    mon_x: f64,
    mon_y: f64,
    mon_w: f64,
    mon_h: f64,
    out: &mut Vec<Value>,
) {
    if depth > 6 || out.len() >= limit {
        return;
    }
    let role = ax_str(el, "AXRole").unwrap_or_default();
    // NEVER expose password/secure text field contents.
    let is_secure = role == "AXSecureTextField";
    let title = if is_secure {
        "<SECURE_FIELD>".to_string()
    } else {
        ax_str(el, "AXTitle")
            .or_else(|| ax_str(el, "AXDescription"))
            .unwrap_or_default()
    };
    let value = if is_secure {
        None
    } else {
        ax_str(el, "AXValue").map(|v| v.chars().take(60).collect::<String>())
    };

    if let (Some(pos_cf), Some(size_cf)) = (ax_copy(el, "AXPosition"), ax_copy(el, "AXSize")) {
        let mut pt = CGPoint::default();
        let mut sz = CGSize::default();
        let ok_p = unsafe {
            CFGetTypeID(pos_cf.0) == AXValueGetTypeID()
                && AXValueGetValue(pos_cf.0, K_AX_VALUE_TYPE_CGPOINT, (&mut pt as *mut CGPoint).cast())
        };
        let ok_s = unsafe {
            CFGetTypeID(size_cf.0) == AXValueGetTypeID()
                && AXValueGetValue(size_cf.0, K_AX_VALUE_TYPE_CGSIZE, (&mut sz as *mut CGSize).cast())
        };
        if ok_p && ok_s && sz.width > 2.0 && sz.height > 2.0 {
            let cx = (((pt.x + sz.width / 2.0) - mon_x) / mon_w * 1000.0).round() as i32;
            let cy = (((pt.y + sz.height / 2.0) - mon_y) / mon_h * 1000.0).round() as i32;
            if (0..=1000).contains(&cx)
                && (0..=1000).contains(&cy)
                && (!title.is_empty()
                    || matches!(
                        role.as_str(),
                        "AXButton" | "AXTextField" | "AXTextArea" | "AXLink" | "AXCheckBox" | "AXMenuItem"
                    ))
            {
                let mut node = json!({ "r": role, "t": title.chars().take(60).collect::<String>(), "x": cx, "y": cy });
                if let Some(v) = value {
                    if !v.is_empty() {
                        node["v"] = json!(v);
                    }
                }
                out.push(node);
            }
        }
    }

    if let Some(children_cf) = ax_copy(el, "AXChildren") {
        if unsafe { CFGetTypeID(children_cf.0) == CFArrayGetTypeID() } {
            let count = unsafe { CFArrayGetCount(children_cf.0) };
            for i in 0..count.min(40) {
                if out.len() >= limit {
                    break;
                }
                let child = unsafe { CFArrayGetValueAtIndex(children_cf.0, i) };
                if !child.is_null() {
                    walk_ax(child, depth + 1, limit, mon_x, mon_y, mon_w, mon_h, out);
                }
            }
        }
    }
}

pub fn ui_tree(
    app: &AppIdentity,
    max_nodes: usize,
    mon_x: f64,
    mon_y: f64,
    mon_w: f64,
    mon_h: f64,
) -> CsResult<Value> {
    let el = unsafe { AXUIElementCreateApplication(app.pid) };
    if el.is_null() {
        return Err(CsError::internal("failed to create AXUIElement"));
    }
    let _guard = CfOwned(el);
    let mut nodes = Vec::new();
    let mut window_title = String::new();
    if let Some(win) = ax_copy(el, "AXFocusedWindow") {
        window_title = ax_str(win.0, "AXTitle").unwrap_or_default();
        walk_ax(win.0, 0, max_nodes.clamp(10, 120), mon_x, mon_y, mon_w, mon_h, &mut nodes);
    }
    Ok(json!({
        "app_id": app.app_id,
        "app_name": app.display_name,
        "window": window_title,
        "coord_scale": 1000,
        "elements": nodes,
    }))
}
