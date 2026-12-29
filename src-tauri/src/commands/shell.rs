use crate::state::AppHandleState;
use cs_core::{ShellAllowlistRule, ShellApprovalMode, ShellMode};
use tauri::State;

#[tauri::command]
pub(crate) fn set_caller_shell_mode(
    state: State<'_, AppHandleState>,
    caller_id: String,
    mode: ShellMode,
) -> Result<(), String> {
    state
        .svc
        .set_caller_shell_mode(&caller_id, mode)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_shell_rules(state: State<'_, AppHandleState>) -> Vec<ShellAllowlistRule> {
    state.svc.list_shell_rules()
}

#[tauri::command]
pub(crate) fn upsert_shell_rule(
    state: State<'_, AppHandleState>,
    rule: ShellAllowlistRule,
) -> Result<ShellAllowlistRule, String> {
    state.svc.upsert_shell_rule(rule).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_shell_rule_enabled(
    state: State<'_, AppHandleState>,
    rule_id: String,
    enabled: bool,
) -> Result<(), String> {
    state
        .svc
        .set_shell_rule_enabled(&rule_id, enabled)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_all_shell_rules_approval_mode(
    state: State<'_, AppHandleState>,
    mode: ShellApprovalMode,
) -> Result<usize, String> {
    state
        .svc
        .set_all_shell_rules_approval_mode(mode)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn delete_shell_rule(
    state: State<'_, AppHandleState>,
    rule_id: String,
) -> Result<bool, String> {
    state
        .svc
        .delete_shell_rule(&rule_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn export_shell_rules_json(
    state: State<'_, AppHandleState>,
    caller_filter: Option<String>,
) -> Result<String, String> {
    state
        .svc
        .export_shell_rules_json(caller_filter.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn import_shell_rules_json(
    state: State<'_, AppHandleState>,
    json_str: String,
) -> Result<usize, String> {
    state
        .svc
        .import_shell_rules_json(&json_str)
        .map_err(|e| e.to_string())
}
