use super::*;
use crate::types::{
    AppAccessMode, AppCapabilities, AppPermissionRecord, AppSettings, CoreConfig,
    DeletionMode, GrantLifetime, ToolDomain,
};
use chrono::Utc;
use tempfile::tempdir;


    #[test]
    fn store_persists_roots_apps_and_caller_auth_modes_and_reveal() {
        let dir = tempdir().unwrap();
        let root_dir = dir.path().join("proj");
        std::fs::create_dir_all(&root_dir).unwrap();

        let cfg = CoreConfig {
            data_dir: dir.path().join("data"),
            ..CoreConfig::default()
        };
        let store = StateStore::open(cfg).unwrap();

        let added = store.add_static_root(&root_dir).unwrap();
        assert!(store.snapshot.load().is_inside_roots(&added.join("src/main.rs")));

        let (caller, raw_tok) = store
            .create_caller_with_note(
                "Claude Desktop",
                Some("本机 Coding 助手"),
                "default",
                vec![ToolDomain::Fs, ToolDomain::Cli],
            )
            .unwrap();
        assert!(store.snapshot.load().authenticate_caller(&raw_tok).is_some());
        assert_eq!(store.reveal_caller_token(&caller.caller_id).unwrap(), raw_tok);

        store
            .update_caller_meta(&caller.caller_id, "Cursor IDE", Some("工作区专用".into()))
            .unwrap();
        let updated = store
            .list_callers()
            .into_iter()
            .find(|c| c.caller_id == caller.caller_id)
            .unwrap();
        assert_eq!(updated.name, "Cursor IDE");
        assert_eq!(updated.note.as_deref(), Some("工作区专用"));

        store.set_caller_frozen(&caller.caller_id, true).unwrap();
        assert!(store.snapshot.load().authenticate_caller(&raw_tok).is_none());

        store.set_caller_frozen(&caller.caller_id, false).unwrap();
        let rotated = store.rotate_caller_token(&caller.caller_id).unwrap();
        assert!(store.snapshot.load().authenticate_caller(&raw_tok).is_none());
        assert!(store.snapshot.load().authenticate_caller(&rotated).is_some());
        assert_eq!(store.reveal_caller_token(&caller.caller_id).unwrap(), rotated);

        store.revoke_caller(&caller.caller_id).unwrap();
        store.delete_caller(&caller.caller_id).unwrap();
        assert!(store.list_callers().is_empty());

        // App access mode checks: built-in deny ALWAYS blocked in every mode!
        store.set_app_access_mode(AppAccessMode::AllowAll).unwrap();
        assert!(store
            .snapshot
            .load()
            .check_app_capability("com.apple.Terminal", "Terminal", "input")
            .is_err());
        assert!(store
            .snapshot
            .load()
            .check_app_capability("com.example.SafeApp", "SafeApp", "input")
            .is_ok());

        store.set_app_access_mode(AppAccessMode::Denylist).unwrap();
        store.update_custom_deny_apps(vec!["com.example.Blocked".into()]).unwrap();
        assert!(store
            .snapshot
            .load()
            .check_app_capability("com.example.Blocked", "Blocked", "input")
            .is_err());
        assert!(store
            .snapshot
            .load()
            .check_app_capability("com.example.SafeApp", "SafeApp", "input")
            .is_ok());

        // Whitelist mode denies unlisted apps.
        store.set_app_access_mode(AppAccessMode::Allowlist).unwrap();
        assert!(store
            .snapshot
            .load()
            .check_app_capability("com.example.SafeApp", "SafeApp", "input")
            .is_err());

        // Built-in deny app cannot be authorized.
        let bad = AppPermissionRecord {
            app_id: "com.apple.Terminal".into(),
            display_name: "Terminal".into(),
            team_or_signer: None,
            capabilities: AppCapabilities::all(),
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            created_at: Utc::now(),
            reason: None,
        };
        assert!(store.upsert_app_permission(bad).is_err());

        // Normal app works and revokes immediately.
        let ok_app = AppPermissionRecord {
            app_id: "com.tencent.xinWeChat".into(),
            display_name: "WeChat".into(),
            team_or_signer: None,
            capabilities: AppCapabilities::all(),
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            created_at: Utc::now(),
            reason: Some("test".into()),
        };
        store.upsert_app_permission(ok_app).unwrap();
        assert!(store.snapshot.load().find_app_permission("com.tencent.xinWeChat").is_some());
        assert!(store.remove_app_permission("com.tencent.xinWeChat").unwrap());
        assert!(store.snapshot.load().find_app_permission("com.tencent.xinWeChat").is_none());

        // AppSettings exact camelCase JSON round-trip & durable reload across reopen.
        // Also verify missing new fields default safely for backwards compatibility.
        let legacy_payload = r#"{
            "locale": "en-US",
            "theme": "light",
            "appAccessMode": "denylist",
            "approvalTimeoutSecs": 90,
            "deletionConfirmTimeoutSecs": 180,
            "defaultDelaySecs": 0,
            "defaultLeaseMinutes": 10,
            "defaultLeaseMaxSteps": 30,
            "auditMaxFileMb": 20,
            "auditMaxFiles": 10,
            "artifactMaxDays": 14,
            "sandboxEnabled": true
        }"#;
        let legacy_parsed: AppSettings = serde_json::from_str(legacy_payload).unwrap();
        assert!(legacy_parsed.approval_timeout_auto_approve);
        assert_eq!(legacy_parsed.deletion_mode, DeletionMode::Trash);
        assert!(!legacy_parsed.deletion_timeout_auto_approve);

        let js_payload = r#"{
            "locale": "en-US",
            "theme": "light",
            "appAccessMode": "denylist",
            "approvalTimeoutSecs": 90,
            "approvalTimeoutAutoApprove": false,
            "deletionConfirmTimeoutSecs": 180,
            "deletionMode": "permanent",
            "deletionTimeoutAutoApprove": true,
            "defaultDelaySecs": 0,
            "defaultLeaseMinutes": 10,
            "defaultLeaseMaxSteps": 30,
            "auditMaxFileMb": 20,
            "auditMaxFiles": 10,
            "artifactMaxDays": 14,
            "sandboxEnabled": true
        }"#;
        let parsed: AppSettings = serde_json::from_str(js_payload).unwrap();
        let saved = store.update_app_settings(parsed).unwrap();
        assert_eq!(saved.locale, "en-US");
        assert_eq!(saved.theme, "light");
        assert_eq!(saved.app_access_mode, AppAccessMode::Denylist);
        assert!(!saved.approval_timeout_auto_approve);
        assert_eq!(saved.deletion_mode, DeletionMode::Permanent);
        assert!(saved.deletion_timeout_auto_approve);
        assert_eq!(saved.default_delay_secs, 0);

        let store2 = StateStore::open(CoreConfig {
            data_dir: dir.path().join("data"),
            ..CoreConfig::default()
        })
        .unwrap();
        let reloaded = store2.get_app_settings();
        assert_eq!(reloaded.locale, "en-US");
        assert_eq!(reloaded.theme, "light");
        assert_eq!(reloaded.app_access_mode, AppAccessMode::Denylist);
        assert_eq!(reloaded.approval_timeout_secs, 90);
        assert!(!reloaded.approval_timeout_auto_approve);
        assert_eq!(reloaded.deletion_mode, DeletionMode::Permanent);
        assert!(reloaded.deletion_timeout_auto_approve);
        assert_eq!(reloaded.artifact_max_days, 14);
        assert!(!store2.snapshot.load().config.approval_timeout_auto_approve);
        assert_eq!(store2.snapshot.load().config.deletion_mode, DeletionMode::Permanent);
        assert!(store2.snapshot.load().config.deletion_timeout_auto_approve);
    }
