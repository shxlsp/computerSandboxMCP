use cs_core::{is_builtin_deny_app, CsError, CsResult, InstalledAppInfo};
use serde::{Deserialize, Serialize};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppIdentity {
    pub app_id: String,
    pub display_name: String,
    pub pid: i32,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Rect {
    pub fn contains(&self, px: f64, py: f64) -> bool {
        px >= self.x && px <= self.x + self.width && py >= self.y && py <= self.y + self.height
    }
}

static PROTECTED_RECTS: OnceLock<Mutex<Vec<Rect>>> = OnceLock::new();
static PROTECTED_FLOATING_RECTS: OnceLock<Mutex<Vec<Rect>>> = OnceLock::new();
static SYNTHETIC_TAG: OnceLock<i64> = OnceLock::new();

pub fn synthetic_event_tag() -> i64 {
    *SYNTHETIC_TAG.get_or_init(cs_core::crypto::generate_synthetic_event_tag)
}

/// Register our own application window rectangles so Z-Order + fallback hit-test blocks blind clicks.
pub fn set_self_protected_rects(rects: Vec<Rect>) {
    let cell = PROTECTED_RECTS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut g) = cell.lock() {
        *g = rects;
    }
}

pub fn get_self_protected_rects() -> Vec<Rect> {
    PROTECTED_RECTS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn is_coord_in_self_rects(abs_x: f64, abs_y: f64) -> bool {
    get_self_protected_rects()
        .iter()
        .any(|r| r.contains(abs_x, abs_y))
}

/// Register always-on-top self floating window rectangles (`approval`, `hud`, `popover`).
pub fn set_self_floating_rects(rects: Vec<Rect>) {
    let cell = PROTECTED_FLOATING_RECTS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut g) = cell.lock() {
        *g = rects;
    }
}

pub fn get_self_floating_rects() -> Vec<Rect> {
    PROTECTED_FLOATING_RECTS
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default()
}

pub fn is_coord_in_self_floating_rects(abs_x: f64, abs_y: f64) -> bool {
    get_self_floating_rects()
        .iter()
        .any(|r| r.contains(abs_x, abs_y))
}

/// Escape/system-switching hotkeys that are hard-denied under L4 to prevent sandbox escape.
pub fn is_escape_hotkey(keys: &[String]) -> bool {
    let norm: Vec<String> = keys
        .iter()
        .map(|k| k.trim().to_ascii_lowercase())
        .collect();
    let has = |targets: &[&str]| norm.iter().any(|k| targets.contains(&k.as_str()));
    let has_meta = has(&["cmd", "command", "meta", "win", "super"]);
    let has_alt = has(&["alt", "option", "opt"]);
    let has_ctrl = has(&["ctrl", "control"]);
    let has_space = has(&["space"]);
    let has_tab = has(&["tab"]);
    let has_esc = has(&["esc", "escape"]);
    let has_q = has(&["q"]);
    let has_f4 = has(&["f4"]);
    let has_del = has(&["del", "delete"]);

    // Spotlight / Start menu / app switcher / force quit / close app
    (has_meta && has_space)
        || (has_meta && has_tab)
        || (has_alt && has_tab)
        || (has_meta && has_alt && has_esc)
        || (has_meta && has_q)
        || (has_alt && has_f4)
        || (has_ctrl && has_alt && has_del)
        || (norm.len() == 1 && has(&["win", "super"]))
}

/// Validate target app identity against self-PID and immutable deny list.
pub fn ensure_not_self_or_denied(app: &AppIdentity) -> CsResult<()> {
    let self_pid = std::process::id() as i32;
    if app.pid == self_pid {
        return Err(CsError::self_protected(
            "cannot inspect or control ComputerSandboxMCP itself",
        ));
    }
    if is_builtin_deny_app(&app.app_id, &app.display_name) {
        return Err(CsError::hard_deny(format!(
            "app '{}' ({}) is in immutable self-protection deny list",
            app.display_name, app.app_id
        )));
    }
    Ok(())
}

/// Enumerate installed desktop apps for the UI permission picker.
pub fn list_installed_apps() -> Vec<InstalledAppInfo> {
    let mut apps = Vec::new();
    #[cfg(target_os = "macos")]
    {
        for base in ["/Applications", "/System/Applications"] {
            let Ok(rd) = std::fs::read_dir(base) else { continue };
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("app") {
                    continue;
                }
                let display = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Unknown")
                    .to_string();
                let app_id = read_macos_bundle_id(&p).unwrap_or_else(|| display.clone());
                let denied = is_builtin_deny_app(&app_id, &display);
                apps.push(InstalledAppInfo {
                    app_id,
                    display_name: display,
                    path: p.to_string_lossy().to_string(),
                    denied_by_policy: denied,
                });
            }
        }
    }
    apps.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
    apps.dedup_by(|a, b| a.app_id == b.app_id);
    apps
}

#[cfg(target_os = "macos")]
fn read_macos_bundle_id(app_path: &std::path::Path) -> Option<String> {
    let plist = app_path.join("Contents").join("Info.plist");
    let out = std::process::Command::new("/usr/libexec/PlistBuddy")
        .args(["-c", "Print :CFBundleIdentifier"])
        .arg(&plist)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_escape_hotkeys_and_self_rects() {
        assert!(is_escape_hotkey(&["cmd".into(), "space".into()]));
        assert!(is_escape_hotkey(&["alt".into(), "tab".into()]));
        assert!(is_escape_hotkey(&["cmd".into(), "q".into()]));
        assert!(!is_escape_hotkey(&["cmd".into(), "c".into()]));

        set_self_protected_rects(vec![Rect {
            x: 1000.0,
            y: 20.0,
            width: 420.0,
            height: 280.0,
        }]);
        assert!(is_coord_in_self_rects(1100.0, 100.0));
        assert!(!is_coord_in_self_rects(200.0, 200.0));
    }
}
