use crate::state::AppHandleState;
use crate::windows::{open_main_console, schedule_approval_destroy_if_empty};
use cs_core::{
    AppAccessMode, AppPermissionRecord, AppSettings, ApprovalDecision, ApprovalHistoryItem,
    ApprovalItem, EmergencyStopReport, InstalledAppInfo, OverviewState, PermissionMode,
    RevokeReport, SelfCheckReport, WorkspaceRootsState,
};
use std::path::PathBuf;
use tauri::{AppHandle, State};

#[tauri::command]
pub(crate) fn open_console_window(app: AppHandle) -> Result<(), String> {
    open_main_console(&app)
}

#[tauri::command]
pub(crate) fn quit_app(app: AppHandle) {
    app.exit(0);
}

#[tauri::command]
pub(crate) fn get_overview(state: State<'_, AppHandleState>) -> OverviewState {
    state.svc.get_overview()
}

#[tauri::command]
pub(crate) fn set_global_paused(state: State<'_, AppHandleState>, paused: bool) -> Result<(), String> {
    state.svc.set_global_paused(paused).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_permission_mode(state: State<'_, AppHandleState>, mode: PermissionMode) -> Result<(), String> {
    state.svc.set_permission_mode(mode).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_app_access_mode(state: State<'_, AppHandleState>, mode: AppAccessMode) -> Result<(), String> {
    state.svc.set_app_access_mode(mode).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn get_app_settings(state: State<'_, AppHandleState>) -> AppSettings {
    state.svc.get_app_settings()
}

#[tauri::command]
pub(crate) fn update_app_settings(state: State<'_, AppHandleState>, settings: AppSettings) -> Result<AppSettings, String> {
    state.svc.update_app_settings(settings).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_custom_deny_apps(state: State<'_, AppHandleState>) -> Vec<String> {
    state.svc.list_custom_deny_apps()
}

#[tauri::command]
pub(crate) fn update_custom_deny_apps(state: State<'_, AppHandleState>, app_ids: Vec<String>) -> Result<(), String> {
    state.svc.update_custom_deny_apps(app_ids).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn trigger_emergency_stop(
    state: State<'_, AppHandleState>,
    reason: Option<String>,
) -> EmergencyStopReport {
    state
        .svc
        .trigger_emergency_stop(reason.as_deref().unwrap_or("ui_emergency_stop"))
}

#[tauri::command]
pub(crate) fn reset_emergency_stop(state: State<'_, AppHandleState>) {
    state.svc.reset_emergency_stop();
}

#[tauri::command]
pub(crate) fn run_self_check(state: State<'_, AppHandleState>) -> SelfCheckReport {
    state.svc.run_self_check()
}

#[tauri::command]
pub(crate) fn list_pending_approvals(state: State<'_, AppHandleState>) -> Vec<ApprovalItem> {
    state.svc.list_pending_approvals()
}

#[tauri::command]
pub(crate) fn resolve_approval(
    app: AppHandle,
    state: State<'_, AppHandleState>,
    approval_id: String,
    decision: ApprovalDecision,
    lease_minutes: Option<u64>,
    lease_max_steps: Option<u32>,
    ttl_seconds: Option<u64>,
    input_verified_physical: bool,
) -> Result<ApprovalHistoryItem, String> {
    // Host-side 300ms cooldown against clickjacking/race immediately after popup creation.
    if let Some(item) = state
        .svc
        .list_pending_approvals()
        .into_iter()
        .find(|p| p.approval_id == approval_id)
    {
        let age_ms = (chrono::Utc::now() - item.created_at).num_milliseconds();
        if age_ms < 300 && decision != ApprovalDecision::Deny {
            return Err("approval cooldown active (300ms anti-race guard)".to_string());
        }
    }
    let hist = state
        .svc
        .resolve_approval(
            &approval_id,
            decision,
            lease_minutes,
            lease_max_steps,
            ttl_seconds,
            "ui_local",
            input_verified_physical,
        )
        .map_err(|e| e.to_string())?;
    schedule_approval_destroy_if_empty(&app, &state);
    Ok(hist)
}

#[tauri::command]
pub(crate) fn list_approval_history(
    state: State<'_, AppHandleState>,
    limit: usize,
    offset: usize,
) -> Result<Vec<ApprovalHistoryItem>, String> {
    state
        .svc
        .list_approval_history(limit, offset)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_installed_apps(state: State<'_, AppHandleState>) -> Vec<InstalledAppInfo> {
    state.svc.list_installed_apps()
}

#[tauri::command]
pub(crate) fn list_app_permissions(state: State<'_, AppHandleState>) -> Vec<AppPermissionRecord> {
    state.svc.list_app_permissions()
}

#[tauri::command]
pub(crate) fn upsert_app_permission(
    state: State<'_, AppHandleState>,
    record: AppPermissionRecord,
) -> Result<AppPermissionRecord, String> {
    state.svc.upsert_app_permission(record).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn revoke_app_permission(state: State<'_, AppHandleState>, app_id: String) -> Result<RevokeReport, String> {
    state.svc.revoke_app_permission(&app_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn revoke_lease(state: State<'_, AppHandleState>, lease_id: String) {
    state.svc.revoke_lease(&lease_id);
}

#[tauri::command]
pub(crate) fn list_workspace_roots(state: State<'_, AppHandleState>) -> WorkspaceRootsState {
    state.svc.list_workspace_roots()
}

#[tauri::command]
pub(crate) fn add_static_root(state: State<'_, AppHandleState>, path: String) -> Result<(), String> {
    state
        .svc
        .store
        .add_static_root(&PathBuf::from(path))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn remove_static_root(state: State<'_, AppHandleState>, path: String) -> Result<(), String> {
    state
        .svc
        .store
        .remove_static_root(&PathBuf::from(path))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn revoke_temp_root(state: State<'_, AppHandleState>, request_id: String) {
    state.svc.store.revoke_temp_root(&request_id);
}

#[tauri::command]
pub(crate) fn update_custom_deny_rules(
    state: State<'_, AppHandleState>,
    read: Vec<String>,
    write: Vec<String>,
) -> Result<(), String> {
    state
        .svc
        .store
        .update_custom_deny_rules(read, write)
        .map_err(|e| e.to_string())
}

