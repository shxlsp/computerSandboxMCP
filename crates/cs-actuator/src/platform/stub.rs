use crate::guard::AppIdentity;
use cs_core::{CsError, CsResult};
use serde_json::{json, Value};

pub fn permissions() -> (bool, bool) {
    (true, true)
}
pub fn frontmost_app() -> Option<AppIdentity> {
    None
}
pub fn ui_tree(app: &AppIdentity, _: usize, _: f64, _: f64, _: f64, _: f64) -> CsResult<Value> {
    Ok(json!({ "app_id": app.app_id, "elements": [], "note": "windows UIA backend pending Windows target build" }))
}
pub fn post_mouse(_: &str, _: f64, _: f64, _: f64, _: f64, _: i32) -> CsResult<()> {
    Err(CsError::internal("native mouse backend built on target OS"))
}
pub fn post_type_text(_: &str) -> CsResult<()> {
    Err(CsError::internal("native keyboard backend built on target OS"))
}
pub fn post_hotkey(_: &[String]) -> CsResult<()> {
    Err(CsError::internal("native hotkey backend built on target OS"))
}
pub fn activate_app(_: &str, _: u64) -> CsResult<bool> {
    Ok(false)
}
pub fn launch_app(_: &str, _: Option<&str>) -> CsResult<bool> {
