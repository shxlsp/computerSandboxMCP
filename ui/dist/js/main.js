(function (CS) {
  "use strict";
  const { ICONS, BG_WATERMARK, invoke, listen, t, getLocale, applySettingsMeta, runAction, copyText, showToast, closeAllSelects, bindCustomSelects, defaultTtlForApproval, getMcpEndpoint, buildIntegrationDoc, buildUsageDoc, initFloatingView, renderSidebar, renderOverview, renderApprovals, renderPermissions, renderAudit, renderPlugins, renderDocs, renderSettings, renderModal } = CS;

  const params = new URLSearchParams(window.location.search);
  const VIEW = params.get("view") || "main";
  const root = document.getElementById("app");
  if (initFloatingView(VIEW, root)) return;

  const state = {
    page: "overview",
    permTab: "apps",
    docTab: "prompt",
    docCopied: "",
    lastRenderedKey: "",
    lastModalKey: "",
    overview: null,
    settings: null,
    selfCheck: null,
    pending: [],
    history: [],
    apps: [],
    customDenyApps: [],
    installedApps: [],
    roots: null,
    shellRules: [],
    shellFilter: "all",
    shellApprovalFilter: "all",
    callers: [],
    revealedTokens: {},
    auditFiles: [],
    auditEntries: [],
    auditFilter: { fileName: "", caller: "", domain: "", risk: "", decision: "", keyword: "" },
    selectedAudit: null,
    selectedArtifact: null,
    chainReport: null,
    plugins: [],
    pluginDiag: {},
    modal: null,
  };

  async function refreshAll() {
    const [overview, settings, selfCheck, pending, apps, customDenyApps, roots, shellRules, callers, plugins, auditFiles] = await Promise.all([
      invoke("get_overview").catch(() => null),
      invoke("get_app_settings").catch(() => null),
      invoke("run_self_check").catch(() => null),
      invoke("list_pending_approvals").catch(() => []),
      invoke("list_app_permissions").catch(() => []),
      invoke("list_custom_deny_apps").catch(() => []),
      invoke("list_workspace_roots").catch(() => null),
      invoke("list_shell_rules").catch(() => []),
      invoke("list_callers").catch(() => []),
      invoke("list_plugins").catch(() => []),
      invoke("list_audit_files").catch(() => []),
    ]);
    state.overview = overview;
    state.settings = settings;
    if (settings) applySettingsMeta(settings);
    else if (overview) applySettingsMeta(overview);
    state.selfCheck = selfCheck;
    state.pending = pending;
    state.apps = apps;
    state.customDenyApps = customDenyApps;
    state.roots = roots;
    state.shellRules = shellRules || [];
    state.callers = callers;
    state.plugins = plugins;
    state.auditFiles = auditFiles;
    if (state.page === "approvals") {
      state.history = await invoke("list_approval_history", { limit: 40, offset: 0 }).catch(() => []);
    }
    if (state.page === "audit") {
      await loadAuditLogs();
    }
    render();
  }

  async function loadAuditLogs() {
    const f = state.auditFilter;
    const res = await invoke("query_audit_logs", {
      query: {
        fileName: f.fileName || null,
        caller: f.caller || null,
        domain: f.domain || null,
        risk: f.risk || null,
        decision: f.decision || null,
        keyword: f.keyword || null,
        cursorSeq: null,
        limit: 120,
      },
    }).catch(() => ({ entries: [] }));
    state.auditEntries = res.entries || [];
  }


  function render() {
    let body = "";
    if (state.page === "overview") body = renderOverview(state);
    else if (state.page === "approvals") body = renderApprovals(state);
    else if (state.page === "permissions") body = renderPermissions(state);
    else if (state.page === "audit") body = renderAudit(state);
    else if (state.page === "plugins") body = renderPlugins(state);
    else if (state.page === "docs") body = renderDocs(state);
    else if (state.page === "settings") body = renderSettings(state);

    const viewKey = state.page === "permissions"
      ? `permissions:${state.permTab}`
      : state.page === "docs"
        ? `docs:${state.docTab}`
        : state.page;
    const shouldAnimPage = viewKey !== state.lastRenderedKey;
    state.lastRenderedKey = viewKey;

    const modalKey = state.modal ? `${state.modal.kind}:${state.modal.callerId || state.modal.label || ""}` : "";
    const shouldAnimModal = Boolean(modalKey) && modalKey !== state.lastModalKey;
    state.lastModalKey = modalKey;

    let modalHtml = renderModal(state);
    if (shouldAnimModal && modalHtml) {
      modalHtml = modalHtml.replace('class="modal-backdrop"', 'class="modal-backdrop anim-open"');
    }

    root.innerHTML = `<div class="app-shell">${renderSidebar(state)}<div class="content-stage">${BG_WATERMARK}<main class="content"><div class="content-inner${shouldAnimPage ? " anim-enter" : ""}">${body}</div></main></div></div>${modalHtml}`;
    CS.bindEvents(root, state, refreshAll, loadAuditLogs, render);
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && document.querySelector(".cs-select.open")) {
      closeAllSelects(null);
      return;
    }
    if (e.key === "Escape" && state.modal) {
      state.modal = null;
      render();
    }
  });

  listen("settings:changed", (e) => {
    if (e.payload) {
      state.settings = e.payload;
      applySettingsMeta(e.payload);
    }
    refreshAll();
  });
  listen("approval:created", refreshAll);
  listen("approval:resolved", refreshAll);
  listen("permission:revoked", refreshAll);
  listen("emergency:triggered", refreshAll);
  listen("plugin:status_changed", refreshAll);
  listen("audit:appended", () => { if (state.page === "audit") loadAuditLogs().then(render); });
  refreshAll();

})(window.CS = window.CS || {});
