mod commands;
mod state;
mod windows;

pub use windows::{apply_window_self_protection, ensure_approval_window, open_main_console, toggle_popover};
use cs_core::{CoreConfig, CoreEvent};
use cs_mcp::{run_http_server, SandboxService};
use state::{sync_all_window_themes_and_tray, AppHandleState};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{Emitter, Manager};
use tokio_util::sync::CancellationToken;
use windows::{schedule_approval_destroy_if_empty, setup_tray, sync_hud_window};

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cfg = CoreConfig::default();
    let svc = SandboxService::open(cfg).expect("failed to start Computer Sandbox Core");
    let cancel = CancellationToken::new();

    let svc_http = Arc::clone(&svc);
    let cancel_http = cancel.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = run_http_server(svc_http, cancel_http).await {
            tracing::error!("MCP HTTP server exited: {e}");
        }
    });

    tauri::Builder::default()
        .manage(AppHandleState {
            svc: Arc::clone(&svc),
            _server_cancel: cancel,
            approval_hide_gen: AtomicU64::new(0),
            hud_hide_gen: AtomicU64::new(0),
            tray_items: Mutex::new(None),
        })
        .setup(move |app| {
            let init_en = svc.get_app_settings().locale == "en-US";
            setup_tray(app.handle(), init_en)?;

            let app_handle = app.handle().clone();
            let mut rx = svc.subscribe_events();
            tauri::async_runtime::spawn(async move {
                loop {
                    let ev = match rx.recv().await {
                        Ok(ev) => ev,
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                            // Previously `while let Ok(..)` silently ended the loop on lag,
                            // after which approval popups / HUD would never appear again.
                            tracing::warn!("UI event loop lagged, skipped {n} core events");
                            let st = app_handle.state::<AppHandleState>();
                            if !st.svc.list_pending_approvals().is_empty() {
                                st.approval_hide_gen.fetch_add(1, Ordering::SeqCst);
                                ensure_approval_window(&app_handle);
                            }
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    };
                    let st = app_handle.state::<AppHandleState>();
                    match ev {
                        CoreEvent::ApprovalCreated(item) => {
                            st.approval_hide_gen.fetch_add(1, Ordering::SeqCst);
                            ensure_approval_window(&app_handle);
                            let _ = app_handle.emit("approval:created", &item);
                        }
                        CoreEvent::ApprovalResolved {
                            approval_id,
                            decision,
                            resolved_by,
                        } => {
                            let _ = app_handle.emit(
                                "approval:resolved",
                                serde_json::json!({
                                    "approvalId": approval_id,
                                    "decision": decision,
                                    "resolvedBy": resolved_by
                                }),
                            );
                            schedule_approval_destroy_if_empty(&app_handle, &st);
                        }
                        CoreEvent::HudStateChanged(hud) => {
                            sync_hud_window(&app_handle, &st, &hud);
                            let _ = app_handle.emit("hud:state_changed", &hud);
                        }
                        CoreEvent::PermissionRevoked {
                            kind,
                            target_id,
                            killed_tasks,
                        } => {
                            let _ = app_handle.emit(
                                "permission:revoked",
                                serde_json::json!({
                                    "kind": kind,
                                    "targetId": target_id,
                                    "killedTasks": killed_tasks
                                }),
                            );
                        }
                        CoreEvent::EmergencyTriggered(rep) => {
                            let _ = app_handle.emit("emergency:triggered", &rep);
                        }
                        CoreEvent::AuditAppended(entry) => {
                            let _ = app_handle.emit("audit:appended", &entry);
                        }
                        CoreEvent::PluginStatusChanged { plugin_id, health } => {
                            let _ = app_handle.emit(
                                "plugin:status_changed",
                                serde_json::json!({
                                    "pluginId": plugin_id,
                                    "health": health
                                }),
                            );
                        }
                        CoreEvent::SettingsChanged(settings) => {
                            sync_all_window_themes_and_tray(&app_handle, &settings);
                            let _ = app_handle.emit("settings:changed", &settings);
                        }
                    }
                }
            });
            // Keep app alive in tray even after main console WebView is destroyed.
            let _ = open_main_console(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::core::open_console_window,
            commands::core::quit_app,
            commands::core::get_overview,
            commands::core::set_global_paused,
            commands::core::set_permission_mode,
            commands::core::set_app_access_mode,
            commands::core::get_app_settings,
            commands::core::update_app_settings,
            commands::core::list_custom_deny_apps,
            commands::core::update_custom_deny_apps,
            commands::core::trigger_emergency_stop,
            commands::core::reset_emergency_stop,
            commands::core::run_self_check,
            commands::core::list_pending_approvals,
            commands::core::resolve_approval,
            commands::core::list_approval_history,
            commands::core::list_installed_apps,
            commands::core::list_app_permissions,
            commands::core::upsert_app_permission,
            commands::core::revoke_app_permission,
            commands::core::revoke_lease,
            commands::core::list_workspace_roots,
            commands::core::add_static_root,
            commands::core::remove_static_root,
            commands::core::revoke_temp_root,
            commands::core::update_custom_deny_rules,
            commands::admin::list_callers,
            commands::admin::create_caller,
            commands::admin::update_caller_meta,
            commands::admin::reveal_caller_token,
            commands::admin::delete_caller,
            commands::admin::set_caller_frozen,
            commands::admin::rotate_caller_token,
            commands::admin::revoke_caller,
            commands::admin::list_audit_files,
            commands::admin::query_audit_logs,
            commands::admin::get_audit_artifact,
            commands::admin::verify_audit_chain,
            commands::admin::export_audit_bundle,
            commands::admin::list_plugins,
            commands::admin::toggle_plugin,
            commands::admin::configure_plugin,
            commands::admin::diagnose_plugin,
            commands::admin::generate_mcp_client_snippet,
            commands::shell::set_caller_shell_mode,
            commands::shell::list_shell_rules,
            commands::shell::upsert_shell_rule,
            commands::shell::set_shell_rule_enabled,
            commands::shell::set_all_shell_rules_approval_mode,
            commands::shell::delete_shell_rule,
            commands::shell::export_shell_rules_json,
            commands::shell::import_shell_rules_json,
        ])
        .build(tauri::generate_context!())
        .expect("error while building ComputerSandboxMCP")
        .run(|_app, event| {
            // Stay resident in System Tray when the last WebView window is destroyed!
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}
