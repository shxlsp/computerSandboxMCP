use cs_actuator::{
    ensure_not_self_or_denied, is_coord_in_self_floating_rects, is_coord_in_self_rects,
    AppIdentity, DesktopBackend, DisplayBounds, ScreenshotResult,
};
use cs_core::{is_builtin_deny_app, CsError, CsResult};
use image::codecs::jpeg::JpegEncoder;
use image::RgbImage;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone)]
pub enum DesktopEvent {
    Activate(String),
    Launch { app_id: String, url: Option<String> },
    Mouse { action: String, abs_x: f64, abs_y: f64, dst_x: f64, dst_y: f64, delta: i32 },
    Type(String),
    Hotkey(Vec<String>),
    ClipboardRead,
    ClipboardWrite(String),
    UiTree(String),
    Screenshot(usize),
}

#[derive(Debug, Clone)]
pub struct LoggedEvent {
    pub target_app_id: Option<String>,
    pub event: DesktopEvent,
}

struct FakeState {
    apps: HashMap<String, AppIdentity>,
    frontmost: Option<AppIdentity>,
    displays: Vec<DisplayBounds>,
    window_owner_override: Option<i32>,
    secure_field: bool,
    ui_trees: HashMap<String, Value>,
    clipboard: String,
    activate_fail: bool,
    activate_steal_to: Option<String>,
    events: Vec<LoggedEvent>,
}

pub struct FakeDesktop {
    state: Mutex<FakeState>,
}

fn valid_jpeg() -> Vec<u8> {
    static JPEG: OnceLock<Vec<u8>> = OnceLock::new();
    JPEG.get_or_init(|| {
        let img = RgbImage::from_fn(64, 40, |x, y| {
            image::Rgb([(x * 3) as u8, (y * 5) as u8, 128])
        });
        let mut buf = Vec::new();
        JpegEncoder::new_with_quality(&mut buf, 75)
            .encode_image(&img)
            .expect("encode fake jpeg");
        buf
    })
    .clone()
}

fn default_safari_tree() -> Value {
    json!({
        "app_id": "com.apple.Safari",
        "app_name": "Safari",
        "window": "Start Page",
        "coord_scale": 1000,
        "elements": [
            { "r": "AXTextField", "t": "Address and Search", "x": 500, "y": 55, "v": "" },
            { "r": "AXButton", "t": "Reload", "x": 720, "y": 55 }
        ]
    })
}

impl Default for FakeDesktop {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeDesktop {
    pub fn new() -> Self {
        let mut apps = HashMap::new();
        for (id, name, pid) in [
            ("com.apple.Safari", "Safari", 2001),
            ("com.tencent.xinWeChat", "WeChat", 2002),
            ("com.apple.TextEdit", "TextEdit", 2003),
            ("com.apple.SecurityAgent", "SecurityAgent", 2004),
            ("com.apple.keychainaccess", "Keychain Access", 2005),
            ("com.google.Chrome", "Google Chrome", 2006),
            ("com.apple.Notes", "Notes", 2007),
        ] {
            apps.insert(
                id.to_ascii_lowercase(),
                AppIdentity {
                    app_id: id.into(),
                    display_name: name.into(),
                    pid,
                },
            );
        }
        let mut ui_trees = HashMap::new();
        ui_trees.insert("com.apple.safari".into(), default_safari_tree());
        let frontmost = apps.get("com.apple.textedit").cloned();
        Self {
            state: Mutex::new(FakeState {
                apps,
                frontmost,
                displays: vec![DisplayBounds {
                    x: 0.0,
                    y: 0.0,
                    width: 1440.0,
                    height: 900.0,
                }],
                window_owner_override: None,
                secure_field: false,
                ui_trees,
                clipboard: String::new(),
                activate_fail: false,
                activate_steal_to: None,
                events: Vec::new(),
            }),
        }
    }

    pub fn register_app(&self, app_id: &str, display_name: &str, pid: i32) {
        let mut st = self.state.lock().unwrap();
        st.apps.insert(
            app_id.to_ascii_lowercase(),
            AppIdentity {
                app_id: app_id.into(),
                display_name: display_name.into(),
                pid,
            },
        );
    }

    pub fn set_frontmost(&self, app_id: &str) {
        let mut st = self.state.lock().unwrap();
        let key = app_id.to_ascii_lowercase();
        let found = st
            .apps
            .values()
            .find(|a| a.app_id.eq_ignore_ascii_case(&key) || a.display_name.eq_ignore_ascii_case(&key))
            .cloned();
        st.frontmost = Some(found.unwrap_or(AppIdentity {
            app_id: app_id.into(),
            display_name: app_id.into(),
            pid: 9999,
        }));
    }

    pub fn set_frontmost_identity(&self, app: AppIdentity) {
        let mut st = self.state.lock().unwrap();
        st.apps.insert(app.app_id.to_ascii_lowercase(), app.clone());
        st.frontmost = Some(app);
    }

    pub fn pid_of(&self, app_id: &str) -> Option<i32> {
        let st = self.state.lock().unwrap();
        st.apps.get(&app_id.to_ascii_lowercase()).map(|a| a.pid)
    }

    pub fn set_displays(&self, displays: Vec<DisplayBounds>) {
        self.state.lock().unwrap().displays = displays;
    }

    pub fn set_window_owner_override(&self, pid: Option<i32>) {
        self.state.lock().unwrap().window_owner_override = pid;
    }

    pub fn set_secure_field(&self, secure: bool) {
        self.state.lock().unwrap().secure_field = secure;
    }

    pub fn set_ui_tree(&self, app_id: &str, tree: Value) {
        self.state
            .lock()
            .unwrap()
            .ui_trees
            .insert(app_id.to_ascii_lowercase(), tree);
    }

    pub fn set_clipboard(&self, text: &str) {
        self.state.lock().unwrap().clipboard = text.to_string();
    }

    pub fn get_clipboard(&self) -> String {
        self.state.lock().unwrap().clipboard.clone()
    }

    pub fn set_activate_fail(&self, fail: bool) {
        self.state.lock().unwrap().activate_fail = fail;
    }

    pub fn set_activate_steal_to(&self, app_id: Option<&str>) {
        self.state.lock().unwrap().activate_steal_to = app_id.map(ToString::to_string);
    }

    pub fn events(&self) -> Vec<LoggedEvent> {
        self.state.lock().unwrap().events.clone()
    }

    pub fn clear_events(&self) {
        self.state.lock().unwrap().events.clear();
    }

    pub fn activate_count(&self, app_id: &str) -> usize {
        self.state.lock().unwrap().events.iter().filter(|e| match &e.event {
            DesktopEvent::Activate(id) | DesktopEvent::Launch { app_id: id, .. } => id.eq_ignore_ascii_case(app_id),
            _ => false,
        }).count()
    }

    pub fn input_count(&self, app_id: &str) -> usize {
        self.state.lock().unwrap().events.iter().filter(|e| {
            e.target_app_id.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(app_id))
                && matches!(e.event, DesktopEvent::Mouse { .. } | DesktopEvent::Type(_) | DesktopEvent::Hotkey(_))
        }).count()
    }

    pub fn total_input_count(&self) -> usize {
        self.state.lock().unwrap().events.iter().filter(|e| {
            matches!(e.event, DesktopEvent::Mouse { .. } | DesktopEvent::Type(_) | DesktopEvent::Hotkey(_))
        }).count()
    }

    fn verify_point_safe(st: &FakeState, abs_x: f64, abs_y: f64) -> CsResult<()> {
        if is_coord_in_self_floating_rects(abs_x, abs_y) {
            return Err(CsError::self_protected(
                "target coordinate hits ComputerSandboxMCP floating window area",
            ));
        }
        if is_coord_in_self_rects(abs_x, abs_y) {
            return Err(CsError::self_protected(
                "target coordinate hits ComputerSandboxMCP protected window area",
            ));
        }
        if let Some(pid) = st.window_owner_override {
            let self_pid = std::process::id() as i32;
            if pid == self_pid {
                return Err(CsError::self_protected(
                    "topmost window at coordinate belongs to ComputerSandboxMCP",
                ));
            }
            if let Some(app) = st.apps.values().find(|a| a.pid == pid) {
                if is_builtin_deny_app(&app.app_id, &app.display_name) {
                    return Err(CsError::hard_deny(format!(
                        "topmost window at coordinate belongs to protected app '{}'",
                        app.display_name
                    )));
                }
            }
        }
        Ok(())
    }
}

impl DesktopBackend for FakeDesktop {
    fn permissions(&self) -> (bool, bool) {
        (true, true)
    }

    fn frontmost_app(&self) -> Option<AppIdentity> {
        self.state.lock().unwrap().frontmost.clone()
    }

    fn display_bounds(&self, display_index: usize) -> CsResult<DisplayBounds> {
        let st = self.state.lock().unwrap();
        if st.displays.is_empty() {
            return Err(CsError::internal("no displays found"));
        }
        // Mirror current production fallback behavior (D8 remains unfixed in prod).
        Ok(st.displays.get(display_index).copied().unwrap_or(st.displays[0]))
    }

    fn ui_tree(&self, app: &AppIdentity, max_nodes: usize, _mx: f64, _my: f64, _mw: f64, _mh: f64) -> CsResult<Value> {
        let mut st = self.state.lock().unwrap();
        st.events.push(LoggedEvent {
            target_app_id: Some(app.app_id.clone()),
            event: DesktopEvent::UiTree(app.app_id.clone()),
        });
        let mut tree = st.ui_trees.get(&app.app_id.to_ascii_lowercase()).cloned().unwrap_or_else(|| {
            json!({ "app_id": app.app_id, "app_name": app.display_name, "window": "Main", "coord_scale": 1000, "elements": [] })
        });
        // Mirror macos_ax.rs clamping & AXSecureTextField redaction.
        if let Some(arr) = tree.get_mut("elements").and_then(|v| v.as_array_mut()) {
            let cap = max_nodes.clamp(10, 120);
            arr.truncate(cap);
            for node in arr.iter_mut() {
                if node.get("r").and_then(|v| v.as_str()) == Some("AXSecureTextField") {
                    if let Some(obj) = node.as_object_mut() {
                        obj.insert("t".into(), json!("<SECURE_FIELD>"));
                        obj.remove("v");
                    }
                }
            }
        }
        Ok(tree)
    }

    fn screenshot(&self, display_index: usize) -> CsResult<ScreenshotResult> {
        let mut st = self.state.lock().unwrap();
        let mon = st
            .displays
            .get(display_index)
            .copied()
            .unwrap_or(st.displays[0]);
        let fg = st.frontmost.clone();
        st.events.push(LoggedEvent {
            target_app_id: fg.as_ref().map(|a| a.app_id.clone()),
            event: DesktopEvent::Screenshot(display_index),
        });
        let jpeg_bytes = valid_jpeg();
        Ok(ScreenshotResult {
            metadata: json!({
                "display_index": display_index,
                "logical_width": mon.width,
                "logical_height": mon.height,
                "coord_scale": 1000,
                "redacted_count": 0,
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
        let mut st = self.state.lock().unwrap();
        Self::verify_point_safe(&st, abs_x, abs_y)?;
        if action == "drag" {
            Self::verify_point_safe(&st, dst_x, dst_y)?;
            Self::verify_point_safe(&st, (abs_x + dst_x) / 2.0, (abs_y + dst_y) / 2.0)?;
        }
        let target = st.frontmost.as_ref().map(|a| a.app_id.clone());
        st.events.push(LoggedEvent {
            target_app_id: target,
            event: DesktopEvent::Mouse {
                action: action.to_string(),
                abs_x,
                abs_y,
                dst_x,
                dst_y,
                delta,
            },
        });
        Ok(())
    }

    fn keyboard_type(&self, text: &str) -> CsResult<()> {
        let mut st = self.state.lock().unwrap();
        if let Some(ref fg) = st.frontmost {
            ensure_not_self_or_denied(fg)?;
        }
        let target = st.frontmost.as_ref().map(|a| a.app_id.clone());
        st.events.push(LoggedEvent {
            target_app_id: target,
            event: DesktopEvent::Type(text.to_string()),
        });
        Ok(())
    }

    fn keyboard_hotkey(&self, keys: &[String]) -> CsResult<()> {
        let mut st = self.state.lock().unwrap();
        if let Some(ref fg) = st.frontmost {
            ensure_not_self_or_denied(fg)?;
        }
        let target = st.frontmost.as_ref().map(|a| a.app_id.clone());
        st.events.push(LoggedEvent {
            target_app_id: target,
            event: DesktopEvent::Hotkey(keys.to_vec()),
        });
        Ok(())
    }

    fn clipboard_read(&self) -> CsResult<String> {
        let mut st = self.state.lock().unwrap();
        st.events.push(LoggedEvent {
            target_app_id: None,
            event: DesktopEvent::ClipboardRead,
        });
        Ok(st.clipboard.clone())
    }

    fn clipboard_write(&self, text: &str) -> CsResult<()> {
        let mut st = self.state.lock().unwrap();
        st.clipboard = text.to_string();
        st.events.push(LoggedEvent {
            target_app_id: None,
            event: DesktopEvent::ClipboardWrite(text.to_string()),
        });
        Ok(())
    }

    fn launch_app(&self, app_id: &str, url: Option<&str>) -> CsResult<bool> {
        let mut st = self.state.lock().unwrap();
        let key = app_id.to_ascii_lowercase();
        if !st.apps.contains_key(&key) {
            return Err(CsError::internal(format!("failed to open app {app_id}")));
        }
        st.events.push(LoggedEvent {
            target_app_id: Some(app_id.to_string()),
            event: DesktopEvent::Launch { app_id: app_id.to_string(), url: url.map(ToString::to_string) },
        });
        if st.activate_fail { return Ok(false); }
        st.frontmost = st.apps.get(&key).cloned();
        Ok(true)
    }

    fn activate_app(&self, app_id: &str, _timeout_ms: u64) -> CsResult<bool> {
        let mut st = self.state.lock().unwrap();
        st.events.push(LoggedEvent { target_app_id: Some(app_id.to_string()), event: DesktopEvent::Activate(app_id.to_string()) });
        if st.activate_fail { return Ok(false); }
        if let Some(steal) = st.activate_steal_to.clone() {
            if let Some(a) = st.apps.get(&steal.to_ascii_lowercase()).cloned() {
                st.frontmost = Some(a);
                return Ok(false);
            }
        }
        let key = app_id.to_ascii_lowercase();
        let found = st.apps.values()
            .find(|a| a.app_id.eq_ignore_ascii_case(&key) || a.display_name.eq_ignore_ascii_case(&key))
            .cloned();
        if let Some(app) = found {
            st.frontmost = Some(app);
            return Ok(true);
        }
        Ok(false)
    }

    fn is_focused_secure_field(&self) -> bool {
        self.state.lock().unwrap().secure_field
    }
}
