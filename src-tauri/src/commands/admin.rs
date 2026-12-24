use crate::state::AppHandleState;
use cs_audit::{ArtifactBundle, AuditChainVerifyReport, AuditFileInfo, AuditQuery, AuditQueryResult};
use cs_core::{CallerRecord, ToolDomain};
use cs_plugins::{DiagnosticStep, PluginHealth, PluginSummary};
use std::path::PathBuf;
use tauri::State;

#[tauri::command]
pub(crate) fn list_callers(state: State<'_, AppHandleState>) -> Vec<CallerRecord> {
    state.svc.list_callers()
}

#[tauri::command]
pub(crate) fn create_caller(
    state: State<'_, AppHandleState>,
    name: String,
    note: Option<String>,
    profile_id: String,
) -> Result<serde_json::Value, String> {
    let domains = vec![ToolDomain::Fs, ToolDomain::Cli, ToolDomain::Gui, ToolDomain::Web];
    let (caller, raw_token) = state
        .svc
        .store
        .create_caller_with_note(&name, note.as_deref(), &profile_id, domains)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "caller": caller, "rawTokenOnce": raw_token }))
}

#[tauri::command]
pub(crate) fn update_caller_meta(
    state: State<'_, AppHandleState>,
    caller_id: String,
    name: String,
    note: Option<String>,
) -> Result<(), String> {
    state
        .svc
        .store
        .update_caller_meta(&caller_id, &name, note)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn reveal_caller_token(state: State<'_, AppHandleState>, caller_id: String) -> Result<String, String> {
    state
        .svc
        .store
        .reveal_caller_token(&caller_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn delete_caller(state: State<'_, AppHandleState>, caller_id: String) -> Result<(), String> {
    state
        .svc
        .store
        .delete_caller(&caller_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn set_caller_frozen(state: State<'_, AppHandleState>, caller_id: String, frozen: bool) -> Result<(), String> {
    state
        .svc
        .store
        .set_caller_frozen(&caller_id, frozen)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn rotate_caller_token(state: State<'_, AppHandleState>, caller_id: String) -> Result<serde_json::Value, String> {
    let tok = state
        .svc
        .store
        .rotate_caller_token(&caller_id)
        .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "rawTokenOnce": tok }))
}

#[tauri::command]
pub(crate) fn revoke_caller(state: State<'_, AppHandleState>, caller_id: String) -> Result<(), String> {
    state.svc.store.revoke_caller(&caller_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn list_audit_files(state: State<'_, AppHandleState>) -> Vec<AuditFileInfo> {
    state.svc.list_audit_files()
}

#[tauri::command]
pub(crate) fn query_audit_logs(state: State<'_, AppHandleState>, query: AuditQuery) -> Result<AuditQueryResult, String> {
    state.svc.query_audit_logs(&query).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn get_audit_artifact(state: State<'_, AppHandleState>, artifact_id: String) -> Result<ArtifactBundle, String> {
    state.svc.get_audit_artifact(&artifact_id).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn verify_audit_chain(state: State<'_, AppHandleState>) -> AuditChainVerifyReport {
    state.svc.verify_audit_chain()
}

#[tauri::command]
pub(crate) fn export_audit_bundle(
    state: State<'_, AppHandleState>,
    dest_path: String,
    include_artifacts: bool,
) -> Result<(), String> {
    state
        .svc
        .export_audit_bundle(&PathBuf::from(dest_path), include_artifacts)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn list_plugins(state: State<'_, AppHandleState>) -> Result<Vec<PluginSummary>, String> {
    Ok(state.svc.list_plugins().await)
}

#[tauri::command]
pub(crate) async fn toggle_plugin(
    state: State<'_, AppHandleState>,
    plugin_id: String,
    enabled: bool,
) -> Result<PluginHealth, String> {
    state
        .svc
        .toggle_plugin(&plugin_id, enabled)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn configure_plugin(
    state: State<'_, AppHandleState>,
    plugin_id: String,
    config: serde_json::Value,
) -> Result<PluginHealth, String> {
    state
        .svc
        .configure_plugin(&plugin_id, config)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) async fn diagnose_plugin(
    state: State<'_, AppHandleState>,
    plugin_id: String,
) -> Result<Vec<DiagnosticStep>, String> {
    state
        .svc
        .diagnose_plugin(&plugin_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn generate_mcp_client_snippet(state: State<'_, AppHandleState>, client_kind: String) -> String {
    let endpoint = state
        .svc
        .plugins
        .active_endpoint("tailscale")
        .unwrap_or_else(|| {
            let cfg = state.svc.store.config();
            format!("http://{}:{}/mcp", cfg.bind_addr, cfg.port)
        });
    state.svc.generate_mcp_client_snippet(&endpoint, &client_kind)
}
