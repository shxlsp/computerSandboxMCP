(function (CS) {
  "use strict";
  const { invoke, t, getLocale, applySettingsMeta, runAction, copyText, showToast, bindCustomSelects, defaultTtlForApproval, getMcpEndpoint, buildPromptRulesDoc, buildIntegrationDoc, buildUsageDoc } = CS;

  CS.bindEvents = function bindEvents(root, state, refreshAll, loadAuditLogs, render) {
    root.querySelectorAll("[data-nav]").forEach((el) => {
      el.onclick = () => { state.page = el.dataset.nav; refreshAll(); };
    });
    const sbStop = document.getElementById("sb-stop");
    if (sbStop) sbStop.onclick = async () => { await runAction(invoke("trigger_emergency_stop", { reason: "sidebar" }), t("emergencyActive")); refreshAll(); };

    const ovRef = document.getElementById("ov-refresh");
    if (ovRef) ovRef.onclick = refreshAll;
    const ovPause = document.getElementById("ov-pause");
    if (ovPause) ovPause.onclick = async () => { await runAction(invoke("set_global_paused", { paused: !(state.overview && state.overview.paused) })); refreshAll(); };
    const ovReset = document.getElementById("ov-reset");
    if (ovReset) ovReset.onclick = async () => { await runAction(invoke("reset_emergency_stop")); refreshAll(); };
    const ovReset2 = document.getElementById("ov-reset-2");
    if (ovReset2) ovReset2.onclick = async () => { await runAction(invoke("reset_emergency_stop")); refreshAll(); };
    root.querySelectorAll("[data-goto-perm]").forEach((el) => {
      el.onclick = () => { state.page = "permissions"; state.permTab = el.dataset.gotoPerm; refreshAll(); };
    });
    root.querySelectorAll("[data-kill-lease]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("revoke_lease", { leaseId: el.dataset.killLease })); refreshAll(); };
    });
    const apGuideBtn = document.getElementById("ap-guide-btn");
    if (apGuideBtn) apGuideBtn.onclick = () => { state.modal = { kind: "approval_guide" }; render(); };
    root.querySelectorAll("[data-set-mode]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("set_permission_mode", { mode: el.dataset.setMode })); refreshAll(); };
    });
    root.querySelectorAll("[data-set-app-mode]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("set_app_access_mode", { mode: el.dataset.setAppMode })); refreshAll(); };
    });
    root.querySelectorAll("[data-ap-q-pill]").forEach((pill) => {
      pill.onclick = () => {
        const apId = pill.dataset.apQPill;
        const val = Number(pill.dataset.ttlVal);
        state.apTtlById = state.apTtlById || {};
        state.apTtlById[apId] = val;
        root.querySelectorAll(`[data-ap-q-pill="${apId}"]`).forEach((p) => {
          const act = p === pill;
          p.classList.toggle("active", act);
          p.setAttribute("aria-pressed", act ? "true" : "false");
        });
        const btn = document.getElementById(`ap-q-ok-${apId}`);
        if (btn) btn.textContent = val === 0 ? t("apApprovePermanent") : t("apApproveTtl");
      };
    });
    root.querySelectorAll("[data-ap-act]").forEach((el) => {
      el.onclick = async () => {
        const decision = el.dataset.apAct;
        const apId = el.dataset.apId;
        const item = state.pending.find((p) => p.approvalId === apId);
        const ttl = decision === "approve_ttl"
          ? ((state.apTtlById && state.apTtlById[apId] != null) ? Number(state.apTtlById[apId]) : defaultTtlForApproval(item))
          : null;
        await runAction(invoke("resolve_approval", {
          approvalId: apId,
          decision,
          leaseMinutes: decision === "allow_lease" ? 5 : null,
          leaseMaxSteps: decision === "allow_lease" ? 20 : null,
          ttlSeconds: ttl,
          inputVerifiedPhysical: true,
        }));
        refreshAll();
      };
    });

    root.querySelectorAll("[data-ptab]").forEach((el) => {
      el.onclick = () => { state.permTab = el.dataset.ptab; render(); };
    });
    const addAppBtn = document.getElementById("perm-add-app");
    if (addAppBtn) addAppBtn.onclick = async () => {
      state.installedApps = (await runAction(invoke("list_installed_apps"))) || [];
      state.modal = { kind: "add_app" };
      render();
    };
    const addDenyBtn = document.getElementById("perm-add-deny");
    if (addDenyBtn) addDenyBtn.onclick = async () => {
      state.installedApps = (await runAction(invoke("list_installed_apps"))) || [];
      state.modal = { kind: "add_deny_app" };
      render();
    };
    root.querySelectorAll("[data-rm-deny-app]").forEach((el) => {
      el.onclick = async () => {
        const next = state.customDenyApps.filter((x) => x !== el.dataset.rmDenyApp);
        await runAction(invoke("update_custom_deny_apps", { appIds: next }));
        refreshAll();
      };
    });
    root.querySelectorAll("[data-revoke-app]").forEach((el) => {
      el.onclick = async () => {
        const rep = await runAction(invoke("revoke_app_permission", { appId: el.dataset.revokeApp }));
        if (rep) showToast(`${t("revoke")} (leases: ${rep.revokedLeases}, tasks: ${rep.cancelledTasks})`);
        refreshAll();
      };
    });
    root.querySelectorAll("[data-app-cap]").forEach((el) => {
      el.onchange = async () => {
        const app = state.apps.find((a) => a.appId === el.dataset.appId);
        if (!app) return;
        const updated = JSON.parse(JSON.stringify(app));
        updated.capabilities[el.dataset.appCap] = el.checked;
        await runAction(invoke("upsert_app_permission", { record: updated }));
        refreshAll();
      };
    });

    const submitRoot = async () => {
      const inp = document.getElementById("root-input");
      const p = inp ? inp.value.trim() : "";
      if (!p) return;
      const ok = await runAction(invoke("add_static_root", { path: p }));
      if (ok !== undefined) refreshAll();
    };
    const rootAdd = document.getElementById("root-add");
    if (rootAdd) rootAdd.onclick = submitRoot;
    const rootInput = document.getElementById("root-input");
    if (rootInput) rootInput.onkeydown = (e) => { if (e.key === "Enter") submitRoot(); };
    root.querySelectorAll("[data-rm-root]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("remove_static_root", { path: el.dataset.rmRoot })); refreshAll(); };
    });
    root.querySelectorAll("[data-rm-temp]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("revoke_temp_root", { requestId: el.dataset.rmTemp })); refreshAll(); };
    });

    const openCreateCaller = document.getElementById("caller-open-create");
    if (openCreateCaller) openCreateCaller.onclick = () => {
      state.modal = { kind: "create_caller", name: "", note: "", error: "" };
      render();
      const inp = document.getElementById("md-new-cname");
      if (inp) inp.focus();
    };
    root.querySelectorAll("[data-caller-reveal]").forEach((el) => {
      el.onclick = async () => {
        const cid = el.dataset.callerReveal;
        if (state.revealedTokens[cid]) {
          delete state.revealedTokens[cid];
          render();
          return;
        }
        const tok = await runAction(invoke("reveal_caller_token", { callerId: cid }));
        if (tok) {
          state.revealedTokens[cid] = tok;
          render();
        }
      };
    });
    root.querySelectorAll("[data-caller-copy]").forEach((el) => {
      el.onclick = () => copyText(state.revealedTokens[el.dataset.callerCopy] || "");
    });
    root.querySelectorAll("[data-caller-edit]").forEach((el) => {
      el.onclick = () => {
        const c = state.callers.find((x) => x.callerId === el.dataset.callerEdit);
        if (!c) return;
        state.modal = { kind: "edit_caller", callerId: c.callerId, name: c.name, note: c.note || "" };
        render();
        const inp = document.getElementById("md-cname");
        if (inp) inp.focus();
      };
    });
    root.querySelectorAll("[data-caller-freeze]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("set_caller_frozen", { callerId: el.dataset.callerFreeze, frozen: el.dataset.val === "1" })); refreshAll(); };
    });
    root.querySelectorAll("[data-caller-rotate]").forEach((el) => {
      el.onclick = async () => {
        const cid = el.dataset.callerRotate;
        const res = await runAction(invoke("rotate_caller_token", { callerId: cid }));
        if (!res) return;
        state.revealedTokens[cid] = res.rawTokenOnce;
        state.modal = { kind: "token", token: res.rawTokenOnce };
        refreshAll();
      };
    });
    root.querySelectorAll("[data-caller-revoke]").forEach((el) => {
      el.onclick = async () => { await runAction(invoke("revoke_caller", { callerId: el.dataset.callerRevoke })); refreshAll(); };
    });
    root.querySelectorAll("[data-caller-delete]").forEach((el) => {
      el.onclick = () => {
        const cid = el.dataset.callerDelete;
        const c = state.callers.find((x) => x.callerId === cid);
        state.modal = { kind: "confirm_delete_caller", callerId: cid, name: c ? c.name : cid };
        render();
      };
    });

    const audVerify = document.getElementById("aud-verify");
    if (audVerify) audVerify.onclick = async () => {
      const rep = await runAction(invoke("verify_audit_chain"));
      if (rep) { state.chainReport = rep; render(); }
    };
    const audRefresh = document.getElementById("aud-refresh");
    if (audRefresh) audRefresh.onclick = () => refreshAll();
    const runAuditFilter = async () => {
      state.auditFilter = {
        fileName: document.getElementById("aud-file").value,
        domain: document.getElementById("aud-domain").value,
        risk: document.getElementById("aud-risk").value,
        keyword: document.getElementById("aud-kw").value.trim(),
        caller: "",
        decision: "",
      };
      await loadAuditLogs();
      render();
    };
    const audSearch = document.getElementById("aud-search");
    if (audSearch) audSearch.onclick = runAuditFilter;
    const audKw = document.getElementById("aud-kw");
    if (audKw) audKw.onkeydown = (e) => { if (e.key === "Enter") runAuditFilter(); };
    root.querySelectorAll("[data-aud-seq]").forEach((el) => {
      el.onclick = async () => {
        const seq = Number(el.dataset.audSeq);
        state.selectedAudit = state.auditEntries.find((x) => x.seq === seq) || null;
        state.selectedArtifact = null;
        render();
        if (state.selectedAudit && state.selectedAudit.artifact_id) {
          state.selectedArtifact = await invoke("get_audit_artifact", { artifactId: state.selectedAudit.artifact_id }).catch(() => null);
          render();
        }
      };
    });

    const plDiag = document.getElementById("pl-diag");
    if (plDiag) plDiag.onclick = async () => {
      state.pluginDiag["tailscale"] = (await runAction(invoke("diagnose_plugin", { pluginId: "tailscale" }))) || [];
      render();
    };
    const plToggle = document.getElementById("pl-toggle");
    if (plToggle) plToggle.onclick = async () => {
      const ts = state.plugins.find((p) => p.manifest.id === "tailscale");
      await runAction(invoke("toggle_plugin", { pluginId: "tailscale", enabled: !(ts && ts.enabled) }));
      refreshAll();
    };
    const plCopyEp = document.getElementById("pl-copy-ep");
    if (plCopyEp) plCopyEp.onclick = () => {
      const ts = state.plugins.find((p) => p.manifest.id === "tailscale");
      if (ts && ts.health && ts.health.endpointUrl) copyText(ts.health.endpointUrl, t("copied"));
    };
    root.querySelectorAll("[data-snip]").forEach((el) => {
      el.onclick = async () => {
        const kind = el.dataset.snip;
        const text = await runAction(invoke("generate_mcp_client_snippet", { clientKind: kind }));
        if (text) {
          state.modal = { kind: "snippet", label: kind, text };
          render();
        }
      };
    });

    const markDocCopied = (key) => {
      state.docCopied = key;
      clearTimeout(window.__csDocCopyTimer);
      render();
      window.__csDocCopyTimer = setTimeout(() => {
        if (state.docCopied === key) {
          state.docCopied = "";
          if (state.page === "docs") render();
        }
      }, 1800);
    };
    const handleDocCopy = async (key) => {
      const endpoint = getMcpEndpoint(state);
      if (key === "endpoint") {
        if (await copyText(endpoint, t("copied"))) markDocCopied("endpoint");
      } else if (key === "prompt") {
        if (await copyText(buildPromptRulesDoc(getLocale()), t("docCopiedPrompt"))) markDocCopied("prompt");
      } else if (key === "integration") {
        if (await copyText(buildIntegrationDoc(state, endpoint, getLocale()), t("docCopiedIntegration"))) markDocCopied("integration");
      } else if (key === "usage") {
        if (await copyText(buildUsageDoc(getLocale()), t("docCopiedUsage"))) markDocCopied("usage");
      } else if (key === "all") {
        const combined = `${buildIntegrationDoc(state, endpoint, getLocale())}\n\n---\n\n${buildUsageDoc(getLocale())}`;
        if (await copyText(combined, t("docCopiedAll"))) markDocCopied("all");
      }
    };
    root.querySelectorAll("[data-doc-tab]").forEach((el) => {
      el.onclick = (e) => {
        if (e.target.closest("[data-doc-copy]")) return;
        if (state.docTab !== el.dataset.docTab) {
          state.docTab = el.dataset.docTab;
          render();
        }
      };
      el.onkeydown = (e) => {
        if ((e.key === "Enter" || e.key === " ") && !e.target.closest("[data-doc-copy]")) {
          e.preventDefault();
          state.docTab = el.dataset.docTab;
          render();
        }
      };
    });
    root.querySelectorAll("[data-doc-copy]").forEach((el) => {
      el.onclick = (e) => {
        e.stopPropagation();
        handleDocCopy(el.dataset.docCopy);
      };
    });
    const docCopyAll = document.getElementById("doc-copy-all");
    if (docCopyAll) docCopyAll.onclick = () => handleDocCopy("all");
    const docCopyEp = document.getElementById("doc-copy-ep");
    if (docCopyEp) docCopyEp.onclick = () => handleDocCopy("endpoint");

    const collectSettingsFromForm = () => {
      const cur = state.settings || {};
      const numVal = (id, fallback) => {
        const el = document.getElementById(id);
        if (!el || String(el.value).trim() === "") return fallback;
        const n = Number(el.value);
        return Number.isFinite(n) ? n : fallback;
      };
      const apAutoEl = document.getElementById("st-ap-to-auto");
      const delModeEl = document.getElementById("st-del-mode");
      const delAutoEl = document.getElementById("st-del-to-auto");
      const delMode = delModeEl
        ? (delModeEl.value === "permanent" ? "permanent" : "trash")
        : (cur.deletionMode === "permanent" ? "permanent" : "trash");
      return {
        locale: (document.getElementById("st-locale") && document.getElementById("st-locale").value) || cur.locale || getLocale(),
        theme: (document.getElementById("st-theme") && document.getElementById("st-theme").value) || cur.theme || "system",
        appAccessMode: (state.overview && state.overview.appAccessMode) || cur.appAccessMode || "allowlist",
        approvalTimeoutSecs: Math.max(10, Math.round(numVal("st-ap-to", cur.approvalTimeoutSecs || 120))),
        approvalTimeoutAutoApprove: apAutoEl ? !!apAutoEl.checked : cur.approvalTimeoutAutoApprove !== false,
        deletionConfirmTimeoutSecs: Math.max(15, Math.round(numVal("st-del-to", cur.deletionConfirmTimeoutSecs || 180))),
        deletionMode: delMode,
        deletionTimeoutAutoApprove: delAutoEl ? !!delAutoEl.checked : cur.deletionTimeoutAutoApprove === true,
        defaultDelaySecs: Math.max(0, Math.round(numVal("st-delay", cur.defaultDelaySecs != null ? cur.defaultDelaySecs : 5))),
        defaultLeaseMinutes: Math.max(1, Math.round(numVal("st-lease-m", cur.defaultLeaseMinutes || 5))),
        defaultLeaseMaxSteps: Math.max(1, Math.round(numVal("st-lease-s", cur.defaultLeaseMaxSteps || 20))),
        auditMaxFileMb: Math.max(1, Math.round(numVal("st-aud-mb", cur.auditMaxFileMb || 20))),
        auditMaxFiles: Math.max(2, Math.round(numVal("st-aud-files", cur.auditMaxFiles || 10))),
        artifactMaxDays: Math.max(1, Math.round(numVal("st-art-days", cur.artifactMaxDays || 7))),
        sandboxEnabled: cur.sandboxEnabled !== false,
      };
    };

    const persistSettings = async (next, msg) => {
      // Apply optimistically for instant visual feedback, then persist to SQLite.
      state.settings = next;
      applySettingsMeta(next);
      render();
      const saved = await runAction(invoke("update_app_settings", { settings: next }), msg);
      if (saved) {
        state.settings = saved;
        applySettingsMeta(saved);
        render();
      }
    };

    const stSave = document.getElementById("st-save");
    if (stSave) stSave.onclick = () => persistSettings(collectSettingsFromForm(), t("saved"));

    ["st-ap-to-auto", "st-del-to-auto"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.onchange = () => persistSettings(collectSettingsFromForm(), t("stInstantApplied"));
    });

    bindCustomSelects(root, {
      "aud-file": runAuditFilter,
      "aud-domain": runAuditFilter,
      "aud-risk": runAuditFilter,
      "shell-filter": (val) => { state.shellFilter = val || "all"; render(); },
      "shell-ap-filter": (val) => { state.shellApprovalFilter = val || "all"; render(); },
      "st-locale": () => persistSettings(collectSettingsFromForm(), t("stInstantApplied")),
      "st-theme": () => persistSettings(collectSettingsFromForm(), t("stInstantApplied")),
      "st-del-mode": () => persistSettings(collectSettingsFromForm(), t("stInstantApplied")),
    });
    if (CS.bindShellEvents) CS.bindShellEvents(root, state, refreshAll, render);

    const backdrop = root.querySelector("[data-close-modal='1']");
    if (backdrop) backdrop.onclick = (e) => {
      if (e.target === backdrop) { state.modal = null; render(); }
    };
    const mdClose = document.getElementById("md-close");
    if (mdClose) mdClose.onclick = () => { state.modal = null; render(); };
    const mdCopy = document.getElementById("md-copy");
    if (mdCopy) mdCopy.onclick = () => copyText(state.modal.token || state.modal.text || "");

    const submitCreateCaller = async () => {
      const nameEl = document.getElementById("md-new-cname");
      const noteEl = document.getElementById("md-new-cnote");
      const name = nameEl ? nameEl.value.trim() : "";
      const note = noteEl && noteEl.value.trim() ? noteEl.value.trim() : null;
      if (!name) {
        state.modal = { kind: "create_caller", name: "", note: note || "", error: t("callerNameRequired") };
        render();
        const inp = document.getElementById("md-new-cname");
        if (inp) inp.focus();
        return;
      }
      const res = await runAction(invoke("create_caller", { name, note, profileId: "default" }));
      if (!res) return;
      state.revealedTokens[res.caller.callerId] = res.rawTokenOnce;
      state.modal = { kind: "token", token: res.rawTokenOnce };
      refreshAll();
    };
    const mdCreateCaller = document.getElementById("md-create-caller");
    if (mdCreateCaller) mdCreateCaller.onclick = submitCreateCaller;
    ["md-new-cname", "md-new-cnote"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.onkeydown = (e) => { if (e.key === "Enter") submitCreateCaller(); };
    });

    const mdConfirmDel = document.getElementById("md-confirm-del");
    if (mdConfirmDel) mdConfirmDel.onclick = async () => {
      const cid = state.modal.callerId;
      const ok = await runAction(invoke("delete_caller", { callerId: cid }));
      if (ok !== undefined) {
        delete state.revealedTokens[cid];
        state.modal = null;
        refreshAll();
      }
    };
    const submitEditCaller = async () => {
      const name = document.getElementById("md-cname").value.trim();
      const note = document.getElementById("md-cnote").value.trim() || null;
      if (!name) { showToast(t("callerNameRequired")); return; }
      const ok = await runAction(invoke("update_caller_meta", { callerId: state.modal.callerId, name, note }));
      if (ok !== undefined) {
        state.modal = null;
        refreshAll();
      }
    };
    const mdSaveCaller = document.getElementById("md-save-caller");
    if (mdSaveCaller) mdSaveCaller.onclick = submitEditCaller;
    ["md-cname", "md-cnote"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.onkeydown = (e) => { if (e.key === "Enter") submitEditCaller(); };
    });
    root.querySelectorAll("[data-pick-app]").forEach((el) => {
      el.onclick = async () => {
        const isDeny = el.dataset.pickDeny === "1";
        if (isDeny) {
          const next = Array.from(new Set([...state.customDenyApps, el.dataset.pickApp]));
          await runAction(invoke("update_custom_deny_apps", { appIds: next }));
        } else {
          await runAction(invoke("upsert_app_permission", {
            record: {
              appId: el.dataset.pickApp,
              displayName: el.dataset.pickName,
              teamOrSigner: null,
              capabilities: { canObserve: true, canInput: true, canClipboard: false, canLaunch: true },
              lifetime: "permanent",
              expiresAt: null,
              createdAt: new Date().toISOString(),
              reason: "authorized via UI",
            },
          }));
        }
        state.modal = null;
        refreshAll();
      };
    });
  }

})(window.CS = window.CS || {});
