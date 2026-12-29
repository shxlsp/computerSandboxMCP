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

    #[test]
    fn store_migrates_legacy_callers_and_persists_shell_rules() {
        use crate::types::{
            ShellAllowlistExport, ShellAllowlistRule, ShellApprovalMode, ShellMode,
            ShellNetworkMode,
        };
        use rusqlite::Connection;

        let dir = tempdir().unwrap();
        let data_dir = dir.path().join("legacy_data");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("state.db");
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE callers (
                    caller_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    profile_id TEXT NOT NULL,
                    token_sha256 TEXT NOT NULL,
                    allowed_domains_json TEXT NOT NULL,
                    frozen INTEGER NOT NULL DEFAULT 0,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    last_seen_at TEXT
                );
                INSERT INTO callers VALUES ('legacy_1', 'Legacy', 'default', 'deadbeef', '["fs","cli"]', 0, 0, '2026-01-01T00:00:00Z', NULL);
                "#,
            )
            .unwrap();
        }

        let store = StateStore::open(CoreConfig {
            data_dir: data_dir.clone(),
            ..CoreConfig::default()
        })
        .unwrap();

        let legacy = store
            .list_callers()
            .into_iter()
            .find(|c| c.caller_id == "legacy_1")
            .unwrap();
        assert_eq!(legacy.shell_mode, ShellMode::Sandboxed);

        store
            .set_caller_shell_mode("legacy_1", ShellMode::TrustedHost)
            .unwrap();
        assert_eq!(
            store.snapshot.load().callers["legacy_1"].shell_mode,
            ShellMode::TrustedHost
        );

        let rule_active = ShellAllowlistRule {
            rule_id: "sr_active".into(),
            description: "Portal ops".into(),
            caller_ids: vec!["legacy_1".into()],
            cwd: "/tmp/portal".into(),
            program: "node".into(),
            argv_prefix: vec!["run.cjs".into()],
            argv_next_enum: vec!["report-sync".into()],
            allow_extra_args: true,
            extra_read_paths: vec!["~/Library/Application Support/Dia/User Data/Default".into()],
            allow_keychain_read: true,
            network_mode: ShellNetworkMode::Direct,
            allowed_domains: vec![],
            allow_rfc1918: false,
            approval_mode: ShellApprovalMode::L3EachTime,
            require_clean_git_files: vec!["run.cjs".into()],
            enabled: true,
            lifetime: GrantLifetime::Permanent,
            expires_at: None,
            reason: Some("ops".into()),
            created_at: Utc::now(),
        };
        let rule_expired = ShellAllowlistRule {
            rule_id: "sr_expired".into(),
            expires_at: Some(Utc::now() - chrono::Duration::seconds(60)),
            lifetime: GrantLifetime::TemporaryTtl,
            ..rule_active.clone()
        };
        let rule_global = ShellAllowlistRule {
            rule_id: "sr_global".into(),
            caller_ids: vec![],
            ..rule_active.clone()
        };

        store.upsert_shell_rule(rule_active).unwrap();
        store.upsert_shell_rule(rule_expired).unwrap();
        store.upsert_shell_rule(rule_global).unwrap();

        let snap = store.snapshot.load();
        let active_for_legacy = snap.active_shell_rules_for_caller("legacy_1");
        assert_eq!(active_for_legacy.len(), 2);
        let active_for_other = snap.active_shell_rules_for_caller("other_agent");
        assert_eq!(active_for_other.len(), 1);
        assert_eq!(active_for_other[0].rule_id, "sr_global");

        store.set_shell_rule_enabled("sr_active", false).unwrap();
        assert_eq!(
            store
                .snapshot
                .load()
                .active_shell_rules_for_caller("legacy_1")
                .len(),
            1
        );

        let exported = store.export_shell_rules(Some("global"));
        assert_eq!(exported.rules.len(), 1);
        assert_eq!(exported.rules[0].rule_id, "sr_global");

        // Import round-trip without createdAt field
        let import_json = r#"{"version":1,"rules":[{"ruleId":"sr_imported","description":"Imp","callerIds":[],"cwd":"/tmp","program":"echo","argvPrefix":["hi"],"argvNextEnum":[],"allowExtraArgs":false,"extraReadPaths":[],"allowKeychainRead":false,"networkMode":"none","allowedDomains":[],"allowRfc1918":false,"approvalMode":"l3_each_time","requireCleanGitFiles":[],"enabled":true,"lifetime":"permanent","expiresAt":null,"reason":"test"}]}"#;
        let parsed: ShellAllowlistExport = serde_json::from_str(import_json).unwrap();
        assert_eq!(store.import_shell_rules(parsed.rules).unwrap(), 1);
        assert!(store.list_shell_rules().iter().any(|r| r.rule_id == "sr_imported"));

        assert!(store.delete_shell_rule("sr_expired").unwrap());
        assert!(!store.list_shell_rules().iter().any(|r| r.rule_id == "sr_expired"));

        let updated_auto = store
            .set_all_shell_rules_approval_mode(ShellApprovalMode::Auto)
            .unwrap();
        assert_eq!(updated_auto, 3);
        assert!(store
            .snapshot
            .load()
            .shell_allowlist_rules
            .iter()
            .all(|r| r.approval_mode == ShellApprovalMode::Auto));
        let updated_each = store
            .set_all_shell_rules_approval_mode(ShellApprovalMode::L3EachTime)
            .unwrap();
        assert_eq!(updated_each, 3);
        assert!(store
            .snapshot
            .load()
            .shell_allowlist_rules
            .iter()
            .all(|r| r.approval_mode == ShellApprovalMode::L3EachTime));
    }
