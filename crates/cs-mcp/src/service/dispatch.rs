use super::{SandboxService, ToolDispatchResult};
use cs_core::{CallerRecord, CsError, PolicySnapshot, RiskLevel, ToolDomain};
use serde_json::Value;
use std::sync::Arc;

impl SandboxService {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_inner(
        self: &Arc<Self>,
        _trace_id: &str,
        caller: &CallerRecord,
        _peer: &str,
        _domain: ToolDomain,
        tool: &str,
        args: &Value,
        snap: &PolicySnapshot,
    ) -> ToolDispatchResult {
        match tool {
            "fs_list" | "fs_glob" | "fs_grep" | "fs_read" | "fs_edit" | "fs_write"
            | "fs_delete" | "workspace_list_roots" | "workspace_request_access"
            | "workspace_get_access_request" | "app_get_access_request" => {
                self.dispatch_fs_or_shell(caller, tool, args, snap).await
            }
            "shell_exec"
            | "shell_list_allowlist"
            | "shell_request_allowlist"
            | "shell_get_allowlist_request" => {
                self.dispatch_shell(caller, tool, args, snap).await
            }
            "gui_ui_tree" | "gui_screenshot" | "gui_mouse" | "gui_keyboard" | "gui_clipboard"
            | "gui_open_app" | "app_list_authorized" | "app_request_access" | "web_fetch"
            | "web_search" => self.dispatch_gui_or_web(caller, tool, args, snap).await,
            other => Err((
                RiskLevel::L0,
                CsError::invalid_args(format!("unknown tool: {other}")),
            )),
        }
    }
}
