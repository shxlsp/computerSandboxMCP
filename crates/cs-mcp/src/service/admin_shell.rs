use super::SandboxService;
use cs_audit::AuditEventInput;
use cs_core::{
    is_protected_extra_read_path, CoreEvent, CsError, CsResult, RiskLevel, ShellAllowlistExport,
    ShellAllowlistRule, ShellMode, ToolDomain,
};
use serde_json::json;

impl SandboxService {
    pub fn set_caller_shell_mode(&self, caller_id: &str, mode: ShellMode) -> CsResult<()> {
        self.store.set_caller_shell_mode(caller_id, mode)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "set_caller_shell_mode".into(),
            risk: Some(if mode == ShellMode::TrustedHost {
                RiskLevel::L3
            } else {
                RiskLevel::L2
            }),
            decision: "allow".into(),
            target: json!({ "caller_id": caller_id, "shell_mode": mode.as_str() }),
            ..Default::default()
        });
        self.emit(CoreEvent::SettingsChanged(self.store.get_app_settings()));
        Ok(())
    }

    pub fn list_shell_rules(&self) -> Vec<ShellAllowlistRule> {
        self.store.list_shell_rules()
    }

    pub fn upsert_shell_rule(&self, rule: ShellAllowlistRule) -> CsResult<ShellAllowlistRule> {
        let data_dir = &self.store.config().data_dir;
        for p in &rule.extra_read_paths {
            if is_protected_extra_read_path(p, data_dir) {
                return Err(CsError::self_protected(format!(
                    "extra_read_paths entry '{p}' references a protected path"
                )));
            }
        }
        let saved = self.store.upsert_shell_rule(rule)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "upsert_shell_rule".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "rule_id": saved.rule_id, "program": saved.program }),
            ..Default::default()
        });
        Ok(saved)
    }

    pub fn set_shell_rule_enabled(&self, rule_id: &str, enabled: bool) -> CsResult<()> {
        self.store.set_shell_rule_enabled(rule_id, enabled)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "set_shell_rule_enabled".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "rule_id": rule_id, "enabled": enabled }),
            ..Default::default()
        });
        Ok(())
    }

    pub fn set_all_shell_rules_approval_mode(
        &self,
        mode: cs_core::ShellApprovalMode,
    ) -> CsResult<usize> {
        let count = self.store.set_all_shell_rules_approval_mode(mode)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "set_all_shell_rules_approval_mode".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "approval_mode": mode.as_str(), "count": count }),
            ..Default::default()
        });
        Ok(count)
    }

    pub fn delete_shell_rule(&self, rule_id: &str) -> CsResult<bool> {
        let removed = self.store.delete_shell_rule(rule_id)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "delete_shell_rule".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "rule_id": rule_id, "removed": removed }),
            ..Default::default()
        });
        Ok(removed)
    }

    pub fn export_shell_rules_json(&self, caller_filter: Option<&str>) -> CsResult<String> {
        let export = self.store.export_shell_rules(caller_filter);
        Ok(serde_json::to_string_pretty(&export)?)
    }

    pub fn import_shell_rules_json(&self, json_str: &str) -> CsResult<usize> {
        let trimmed = json_str.trim();
        if trimmed.is_empty() {
            return Err(CsError::invalid_args("JSON payload cannot be empty"));
        }
        let rules: Vec<ShellAllowlistRule> = if let Ok(env) =
            serde_json::from_str::<ShellAllowlistExport>(trimmed)
        {
            env.rules
        } else if let Ok(list) = serde_json::from_str::<Vec<ShellAllowlistRule>>(trimmed) {
            list
        } else {
            let single: ShellAllowlistRule = serde_json::from_str(trimmed)
                .map_err(|e| CsError::invalid_args(format!("invalid shell rule JSON: {e}")))?;
            vec![single]
        };
        let data_dir = &self.store.config().data_dir;
        for r in &rules {
            for p in &r.extra_read_paths {
                if is_protected_extra_read_path(p, data_dir) {
                    return Err(CsError::self_protected(format!(
                        "extra_read_paths entry '{p}' references a protected path"
                    )));
                }
            }
        }
        let n = self.store.import_shell_rules(rules)?;
        let _ = self.audit.log(AuditEventInput {
            caller: "local_user".into(),
            domain: Some(ToolDomain::System),
            tool: "import_shell_rules".into(),
            risk: Some(RiskLevel::L2),
            decision: "allow".into(),
            target: json!({ "count": n }),
            ..Default::default()
        });
        Ok(n)
    }
}
