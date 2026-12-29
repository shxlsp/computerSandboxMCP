(function (CS) {
  "use strict";
  const { invoke, t, runAction, copyText, showToast } = CS;

  function splitCsv(id) {
    const el = document.getElementById(id);
    if (!el) return [];
    return el.value.split(",").map((s) => s.trim()).filter(Boolean);
  }

  function splitSpaces(id) {
    const el = document.getElementById(id);
    if (!el) return [];
    return el.value.split(/\s+/).map((s) => s.trim()).filter(Boolean);
  }

  CS.bindShellEvents = function bindShellEvents(root, state, refreshAll, render) {
    const revertBtn = document.getElementById("ov-revert-trusted");
    if (revertBtn) {
      revertBtn.onclick = async () => {
        const trusted = (state.callers || []).filter((c) => !c.revoked && c.shellMode === "trusted_host");
        for (const c of trusted) {
          await runAction(invoke("set_caller_shell_mode", { callerId: c.callerId, mode: "sandboxed" }));
        }
        showToast(t("shellReverted"));
        refreshAll();
      };
    }

    root.querySelectorAll("[data-caller-shell-toggle]").forEach((el) => {
      el.onclick = async () => {
        const cid = el.dataset.callerShellToggle;
        const c = (state.callers || []).find((x) => x.callerId === cid);
        if (!c) return;
        if (c.shellMode === "trusted_host") {
          await runAction(invoke("set_caller_shell_mode", { callerId: cid, mode: "sandboxed" }), t("shellReverted"));
          refreshAll();
        } else {
          state.modal = { kind: "confirm_trusted_host", callerId: cid, name: c.name };
          render();
        }
      };
    });

    const confirmTrusted = document.getElementById("md-confirm-trusted");
    if (confirmTrusted && state.modal && state.modal.kind === "confirm_trusted_host") {
      confirmTrusted.onclick = async () => {
        const cid = state.modal.callerId;
        const ok = await runAction(invoke("set_caller_shell_mode", { callerId: cid, mode: "trusted_host" }));
        if (ok !== undefined) {
          state.modal = null;
          refreshAll();
        }
      };
    }

    const copyJsonBtn = document.getElementById("shell-copy-json");
    if (copyJsonBtn) {
      copyJsonBtn.onclick = async () => {
        const filter = state.shellFilter || "all";
        const apFilter = state.shellApprovalFilter || "all";
        if (apFilter !== "all") {
          const filtered = (state.shellRules || []).filter((r) => {
            const matchCaller = filter === "all"
              || (filter === "global" ? (!r.callerIds || r.callerIds.length === 0) : (!r.callerIds || r.callerIds.length === 0 || r.callerIds.includes(filter)));
            return matchCaller && r.approvalMode === apFilter;
          });
          copyText(JSON.stringify({ version: 1, rules: filtered }, null, 2), t("copied"));
          return;
        }
        const txt = await runAction(invoke("export_shell_rules_json", { callerFilter: filter }));
        if (txt) copyText(txt, t("copied"));
      };
    }

    const batchApBtn = document.getElementById("shell-batch-ap");
    if (batchApBtn) {
      batchApBtn.onclick = async () => {
        const mode = batchApBtn.dataset.targetMode;
        if (!mode) return;
        const n = await runAction(invoke("set_all_shell_rules_approval_mode", { mode }));
        if (n != null) {
          showToast(`${t("shellBatchUpdatedPrefix")} ${n}`);
          refreshAll();
        }
      };
    }

    const addBtn = document.getElementById("shell-open-add");
    if (addBtn) {
      addBtn.onclick = () => {
        state.modal = {
          kind: "shell_rule_editor",
          tab: "form",
          rule: {
            ruleId: "",
            description: "",
            callerIds: (state.shellFilter && state.shellFilter !== "all" && state.shellFilter !== "global") ? [state.shellFilter] : [],
            cwd: "",
            program: "",
            argvPrefix: [],
            argvNextEnum: [],
            allowExtraArgs: false,
            extraReadPaths: [],
            allowKeychainRead: false,
            networkMode: "none",
            allowedDomains: [],
            allowRfc1918: false,
            approvalMode: "auto",
            requireCleanGitFiles: [],
            enabled: true,
            lifetime: "permanent",
            expiresAt: null,
          },
          jsonText: "",
        };
        render();
      };
    }

    root.querySelectorAll("[data-sr-toggle]").forEach((el) => {
      el.onchange = async () => {
        await runAction(invoke("set_shell_rule_enabled", { ruleId: el.dataset.srToggle, enabled: el.checked }));
        refreshAll();
      };
    });

    root.querySelectorAll("[data-sr-ap-toggle]").forEach((el) => {
      el.onclick = async () => {
        const rule = (state.shellRules || []).find((r) => r.ruleId === el.dataset.srApToggle);
        if (!rule) return;
        const nextMode = rule.approvalMode === "auto" ? "l3_each_time" : "auto";
        const updated = { ...rule, approvalMode: nextMode };
        const saved = await runAction(invoke("upsert_shell_rule", { rule: updated }), t("saved"));
        if (saved) refreshAll();
      };
    });

    root.querySelectorAll("[data-sr-copy]").forEach((el) => {
      el.onclick = () => {
        const rule = (state.shellRules || []).find((r) => r.ruleId === el.dataset.srCopy);
        if (!rule) return;
        copyText(JSON.stringify({ version: 1, rules: [rule] }, null, 2), t("copied"));
      };
    });

    root.querySelectorAll("[data-sr-edit]").forEach((el) => {
      el.onclick = () => {
        const rule = (state.shellRules || []).find((r) => r.ruleId === el.dataset.srEdit);
        if (!rule) return;
        state.modal = { kind: "shell_rule_editor", tab: "form", rule: JSON.parse(JSON.stringify(rule)), jsonText: "" };
        render();
      };
    });

    root.querySelectorAll("[data-sr-del]").forEach((el) => {
      el.onclick = async () => {
        await runAction(invoke("delete_shell_rule", { ruleId: el.dataset.srDel }), t("deleted"));
        refreshAll();
      };
    });

    root.querySelectorAll("[data-sr-mtab]").forEach((el) => {
      el.onclick = () => {
        if (!state.modal || state.modal.kind !== "shell_rule_editor") return;
        state.modal.tab = el.dataset.srMtab;
        render();
      };
    });

    const saveFormBtn = document.getElementById("sr-save-form");
    if (saveFormBtn && state.modal && state.modal.kind === "shell_rule_editor") {
      saveFormBtn.onclick = async () => {
        const base = state.modal.rule || {};
        const cwd = (document.getElementById("sr-cwd").value || "").trim();
        const program = (document.getElementById("sr-prog").value || "").trim();
        if (!cwd || !program) {
          showToast(t("shellRequiredFields"));
          return;
        }
        const callerVal = (document.getElementById("sr-caller").value || "").trim();
        const payload = {
          ruleId: base.ruleId || "",
          description: (document.getElementById("sr-desc").value || "").trim() || program,
          callerIds: callerVal ? [callerVal] : [],
          cwd,
          program,
          argvPrefix: splitSpaces("sr-prefix"),
          argvNextEnum: splitCsv("sr-enum"),
          allowExtraArgs: !!document.getElementById("sr-extra-args").checked,
          extraReadPaths: splitCsv("sr-extra-read"),
          allowKeychainRead: !!document.getElementById("sr-keychain").checked,
          networkMode: document.getElementById("sr-net").value || "none",
          allowedDomains: splitCsv("sr-domains"),
          allowRfc1918: !!document.getElementById("sr-rfc1918").checked,
          approvalMode: document.getElementById("sr-approval").value || "auto",
          requireCleanGitFiles: splitCsv("sr-git"),
          enabled: base.enabled !== false,
          lifetime: base.lifetime || "permanent",
          expiresAt: base.expiresAt || null,
          reason: base.reason || null,
          createdAt: base.createdAt || new Date().toISOString(),
        };
        const saved = await runAction(invoke("upsert_shell_rule", { rule: payload }), t("saved"));
        if (saved) {
          state.modal = null;
          refreshAll();
        }
      };
    }

    const importBtn = document.getElementById("sr-import-json");
    if (importBtn && state.modal && state.modal.kind === "shell_rule_editor") {
      importBtn.onclick = async () => {
        const raw = (document.getElementById("sr-json-input").value || "").trim();
        if (!raw) {
          showToast(t("shellJsonEmpty"));
          return;
        }
        const n = await runAction(invoke("import_shell_rules_json", { jsonStr: raw }));
        if (n != null) {
          showToast(`${t("shellImportedPrefix")} ${n}`);
          state.modal = null;
          refreshAll();
        }
      };
    }
  };
})(window.CS = window.CS || {});
