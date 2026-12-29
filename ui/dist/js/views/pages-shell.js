(function (CS) {
  "use strict";
  const { ICONS, t, esc, fmtCountdown, renderSelect } = CS;

  function callerNameById(state, id) {
    const c = (state.callers || []).find((x) => x.callerId === id);
    return c ? c.name : id;
  }

  function ruleAppliesToFilter(rule, filter) {
    if (!filter || filter === "all") return true;
    if (filter === "global") return !rule.callerIds || rule.callerIds.length === 0;
    return !rule.callerIds || rule.callerIds.length === 0 || rule.callerIds.includes(filter);
  }

  function countRulesForCaller(state, callerId) {
    const now = Date.now();
    return (state.shellRules || []).filter((r) => {
      if (!r.enabled) return false;
      if (r.expiresAt && new Date(r.expiresAt).getTime() <= now) return false;
      return !r.callerIds || r.callerIds.length === 0 || r.callerIds.includes(callerId);
    }).length;
  }

  function renderTrustedHostBanner(state) {
    const list = (state.overview && state.overview.trustedHostCallers) || [];
    if (!list.length) return "";
    return `<div class="trusted-banner">
      <div class="trusted-banner-info">
        ${ICONS.alert}
        <span><strong>${esc(t("trustedBannerTitle"))}</strong> · ${esc(list.join(", "))}</span>
      </div>
      <button class="btn btn-danger btn-sm" id="ov-revert-trusted">${ICONS.lock}<span>${esc(t("trustedRevertAll"))}</span></button>
    </div>`;
  }

  function renderShellRulesTab(state) {
    const filter = state.shellFilter || "all";
    const apFilter = state.shellApprovalFilter || "all";
    const allRules = state.shellRules || [];
    const rules = allRules.filter((r) => ruleAppliesToFilter(r, filter) && (apFilter === "all" || r.approvalMode === apFilter));
    const allAuto = allRules.length > 0 && allRules.every((r) => r.approvalMode === "auto");
    const options = [
      { value: "all", label: t("shellFilterAll") },
      { value: "global", label: t("shellFilterGlobal") },
      ...(state.callers || []).filter((c) => !c.revoked).map((c) => ({
        value: c.callerId,
        label: `${c.name}${c.shellMode === "trusted_host" ? ` (${t("shellModeTrusted")})` : ""}`,
      })),
    ];
    const apOptions = [
      { value: "all", label: t("shellApFilterAll") },
      { value: "auto", label: t("shellApFilterAuto") },
      { value: "l3_each_time", label: t("shellApFilterEach") },
      { value: "l3_with_lease", label: t("shellApFilterLease") },
    ];
    const selectedCaller = (filter !== "all" && filter !== "global")
      ? (state.callers || []).find((c) => c.callerId === filter)
      : null;

    return `
      <div class="card" style="padding:14px 16px;">
        <div class="shell-toolbar">
          <div class="shell-toolbar-left">
            <span class="muted" style="font-size:12px;">${esc(t("shellFilterLabel"))}</span>
            ${renderSelect("shell-filter", filter, options, "compact shell-filter-select")}
            <span class="muted" style="font-size:12px;">${esc(t("shellApFilterLabel"))}</span>
            ${renderSelect("shell-ap-filter", apFilter, apOptions, "compact shell-ap-filter-select")}
            <span class="badge badge-muted">${rules.length}</span>
          </div>
          <div class="row">
            <button class="btn btn-sm ${allAuto ? "" : "btn-safe"}" id="shell-batch-ap" data-target-mode="${allAuto ? "l3_each_time" : "auto"}" ${allRules.length ? "" : "disabled"}>${esc(allAuto ? t("shellBatchAllConfirm") : t("shellBatchAllAuto"))}</button>
            <button class="btn btn-sm" id="shell-copy-json">${ICONS.copy}<span>${esc(t("shellCopyJson"))}</span></button>
            <button class="btn btn-primary btn-sm" id="shell-open-add">${ICONS.plus}<span>${esc(t("shellAddImport"))}</span></button>
          </div>
        </div>
        ${selectedCaller && selectedCaller.shellMode === "trusted_host" ? `
          <div class="trusted-banner-mini">
            ${ICONS.alert}
            <span>${esc(t("shellTrustedFilterHint"))}</span>
          </div>` : ""}
      </div>
      <div class="shell-cards">
        ${rules.length ? rules.map((r) => renderShellCard(state, r)).join("") : `
          <div class="card"><div class="muted">${esc(t("shellEmpty"))}</div></div>`}
      </div>
    `;
  }

  function renderShellCard(state, r) {
    const expired = r.expiresAt && new Date(r.expiresAt).getTime() <= Date.now();
    const isGlobal = !r.callerIds || r.callerIds.length === 0;
    const netLabel = r.networkMode === "direct"
      ? t("shellNetDirect")
      : r.networkMode === "proxy"
        ? t("shellNetProxy")
        : t("shellNetNone");
    const apLabel = r.approvalMode === "auto"
      ? t("shellApAuto")
      : r.approvalMode === "l3_with_lease"
        ? t("shellApLease")
        : t("shellApEach");

    const displayPrefix = (r.argvPrefix && r.argvPrefix.length && r.argvPrefix[0] === r.program)
      ? r.argvPrefix.slice(1)
      : (r.argvPrefix || []);
    return `<div class="shell-card ${!r.enabled || expired ? "disabled" : ""}">
      <div class="shell-card-head">
        <div style="min-width:0;">
          <div class="shell-card-title">${esc(r.description || r.program)}</div>
          <div class="shell-card-meta">
            <span class="mono muted" style="font-size:10.5px;">${esc(r.ruleId)}</span>
            ${r.networkMode === "direct" ? `<span class="badge badge-L3">${esc(t("shellBadgeDirect"))}</span>` : ""}
            ${r.networkMode === "proxy" ? `<span class="badge badge-L2">${esc(t("shellBadgeNet"))}</span>` : ""}
            ${r.allowKeychainRead ? `<span class="badge badge-L2">${esc(t("shellBadgeKeychain"))}</span>` : ""}
            ${r.allowRfc1918 ? `<span class="badge badge-L2">${esc(t("shellBadgeLan"))}</span>` : ""}
            ${expired
              ? `<span class="badge badge-L3">${esc(t("shellExpired"))}</span>`
              : r.expiresAt
                ? `<span class="badge badge-L1 mono">${esc(fmtCountdown(r.expiresAt))}</span>`
                : `<span class="badge badge-muted">${esc(t("permanent"))}</span>`}
          </div>
        </div>
        <label class="cs-switch" title="${esc(t("shellToggleRule"))}">
          <input type="checkbox" ${r.enabled ? "checked" : ""} data-sr-toggle="${esc(r.ruleId)}" />
          <span class="cs-switch-track"><span class="cs-switch-thumb"></span></span>
        </label>
      </div>

      <div class="shell-scope">
        <div class="shell-scope-row">
          <span class="shell-scope-label">${esc(t("shellColAgents"))}</span>
          <div class="row" style="gap:5px;">
            ${isGlobal
              ? `<span class="badge badge-L1">${esc(t("shellScopeAllAgents"))}</span>`
              : r.callerIds.map((id) => `<span class="badge badge-muted">${esc(callerNameById(state, id))}</span>`).join("")}
          </div>
        </div>
        <div class="shell-scope-row">
          <span class="shell-scope-label">${esc(t("shellColCwd"))}</span>
          <span class="mono">${esc(r.cwd)}</span>
        </div>
        <div class="shell-scope-row">
          <span class="shell-scope-label">${esc(t("shellColCmd"))}</span>
          <span class="shell-cmd-line">
            <strong class="mono">${esc(r.program)}</strong>
            ${displayPrefix.map((a) => `<span class="mono">${esc(a)}</span>`).join("")}
            ${(r.argvNextEnum || []).map((sub) => `<span class="shell-subcmd">${esc(sub)}</span>`).join("")}
            ${r.allowExtraArgs ? `<span class="muted mono">[...]</span>` : ""}
          </span>
        </div>
      </div>

      <div class="shell-caps">
        <span class="shell-pill ${r.networkMode === "direct" ? "danger" : r.networkMode === "proxy" ? "warn" : ""}">${ICONS.globe}<span>${esc(netLabel)}</span></span>
        <span class="shell-pill ${r.approvalMode === "auto" ? "warn" : "safe"}">${ICONS.lock}<span>${esc(apLabel)}</span></span>
        ${r.allowKeychainRead ? `<span class="shell-pill warn">${ICONS.key}<span>${esc(t("shellKeychainRo"))}</span></span>` : ""}
        ${(r.extraReadPaths || []).map((p) => `<span class="shell-pill warn" title="${esc(p)}">${ICONS.folder}<span>${esc(t("shellExtraRo"))}: ${esc(p)}</span></span>`).join("")}
        ${(r.allowedDomains || []).length ? `<span class="shell-pill">${ICONS.globe}<span>${esc(r.allowedDomains.join(", "))}</span></span>` : ""}
        ${(r.requireCleanGitFiles || []).length ? `<span class="shell-pill safe">${ICONS.check}<span>${esc(t("shellGitClean"))}: ${esc(r.requireCleanGitFiles.join(", "))}</span></span>` : ""}
      </div>

      <div class="shell-card-foot">
        <span class="muted" style="font-size:11px;">${r.reason ? esc(r.reason) : ""}</span>
        <div class="row">
          <button class="btn btn-sm ${r.approvalMode === "auto" ? "" : "btn-safe"}" data-sr-ap-toggle="${esc(r.ruleId)}">${esc(r.approvalMode === "auto" ? t("shellSetConfirm") : t("shellSetAuto"))}</button>
          <button class="btn btn-sm" data-sr-copy="${esc(r.ruleId)}">${ICONS.copy}<span>${esc(t("shellCopyOne"))}</span></button>
          <button class="btn btn-sm" data-sr-edit="${esc(r.ruleId)}">${ICONS.edit}<span>${esc(t("edit"))}</span></button>
          <button class="btn btn-ghost-danger btn-sm" data-sr-del="${esc(r.ruleId)}">${ICONS.trash}<span>${esc(t("delete"))}</span></button>
        </div>
      </div>
    </div>`;
  }

  function renderShellModal(state) {
    const m = state.modal;
    if (!m) return "";
    if (m.kind === "confirm_trusted_host") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong class="row" style="color:var(--danger);">${ICONS.alert}<span>${esc(t("trustedConfirmTitle"))}</span></strong>
          <div class="switch-warn">${esc(t("trustedConfirmBody"))}</div>
          <div class="list-item"><span style="font-weight:600;">${esc(m.name)}</span><span class="muted mono">${esc(m.callerId)}</span></div>
          <div class="row-between">
            <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
            <button class="btn btn-danger btn-sm" id="md-confirm-trusted">${esc(t("trustedConfirmBtn"))}</button>
          </div>
        </div>
      </div>`;
    }
    if (m.kind === "shell_rule_editor") {
      const tab = m.tab || "form";
      const r = m.rule || {};
      const callerOpts = [
        { value: "", label: t("shellScopeAllAgents") },
        ...(state.callers || []).filter((c) => !c.revoked).map((c) => ({ value: c.callerId, label: `${c.name} (${c.callerId})` })),
      ];
      const netOpts = [
        { value: "none", label: t("shellNetNone") },
        { value: "proxy", label: t("shellNetProxy") },
        { value: "direct", label: t("shellNetDirect") },
      ];
      const apOpts = [
        { value: "l3_each_time", label: t("shellApEach") },
        { value: "l3_with_lease", label: t("shellApLease") },
        { value: "auto", label: t("shellApAuto") },
      ];
      const curCaller = (r.callerIds && r.callerIds.length) ? r.callerIds[0] : "";
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal modal-wide">
          <div class="row-between">
            <strong class="row">${ICONS.terminal}<span>${esc(r.ruleId ? t("shellEditTitle") : t("shellAddTitle"))}</span></strong>
            <div class="tabs">
              <button class="tab ${tab === "form" ? "active" : ""}" data-sr-mtab="form">${esc(t("shellTabForm"))}</button>
              <button class="tab ${tab === "json" ? "active" : ""}" data-sr-mtab="json">${esc(t("shellTabJson"))}</button>
            </div>
          </div>
          ${tab === "form" ? `
            <div class="form-stack">
              <div class="shell-form-grid">
                <div class="field"><label>${esc(t("shellFDesc"))} *</label><input class="input" id="sr-desc" value="${esc(r.description || "")}" placeholder="Portal ops" /></div>
                <div class="field"><label>${esc(t("shellFCaller"))}</label>${renderSelect("sr-caller", curCaller, callerOpts)}</div>
              </div>
              <div class="shell-form-grid">
                <div class="field"><label>${esc(t("shellFCwd"))} *</label><input class="input mono" id="sr-cwd" value="${esc(r.cwd || "")}" placeholder="/path/to/project" /></div>
                <div class="field"><label>${esc(t("shellFProg"))} *</label><input class="input mono" id="sr-prog" value="${esc(r.program || "")}" placeholder="node" /></div>
              </div>
              <div class="shell-form-grid">
                <div class="field"><label>${esc(t("shellFPrefix"))}</label><input class="input mono" id="sr-prefix" value="${esc((r.argvPrefix || []).join(" "))}" placeholder="run.cjs" /></div>
                <div class="field"><label>${esc(t("shellFEnum"))}</label><input class="input mono" id="sr-enum" value="${esc((r.argvNextEnum || []).join(", "))}" placeholder="report-sync, release" /></div>
              </div>
              <div class="field"><label>${esc(t("shellFExtraRead"))}</label><input class="input mono" id="sr-extra-read" value="${esc((r.extraReadPaths || []).join(", "))}" placeholder="~/Library/Application Support/Dia/User Data/Default" /></div>
              <div class="shell-form-grid">
                <div class="field"><label>${esc(t("shellFNet"))}</label>${renderSelect("sr-net", r.networkMode || "none", netOpts)}</div>
                <div class="field"><label>${esc(t("shellFApproval"))}</label>${renderSelect("sr-approval", r.approvalMode || "auto", apOpts)}</div>
              </div>
              <div class="shell-form-grid">
                <div class="field"><label>${esc(t("shellFDomains"))}</label><input class="input mono" id="sr-domains" value="${esc((r.allowedDomains || []).join(", "))}" placeholder="api.example.com" /></div>
                <div class="field"><label>${esc(t("shellFGit"))}</label><input class="input mono" id="sr-git" value="${esc((r.requireCleanGitFiles || []).join(", "))}" placeholder="run.cjs" /></div>
              </div>
              <div class="shell-check-row">
                <label class="shell-check"><input type="checkbox" id="sr-extra-args" ${r.allowExtraArgs ? "checked" : ""} /><span>${esc(t("shellFAllowExtra"))}</span></label>
                <label class="shell-check"><input type="checkbox" id="sr-keychain" ${r.allowKeychainRead ? "checked" : ""} /><span>${esc(t("shellFKeychain"))}</span></label>
                <label class="shell-check"><input type="checkbox" id="sr-rfc1918" ${r.allowRfc1918 ? "checked" : ""} /><span>${esc(t("shellFRfc1918"))}</span></label>
              </div>
            </div>
            <div class="row-between">
              <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
              <button class="btn btn-primary btn-sm" id="sr-save-form">${esc(t("save"))}</button>
            </div>
          ` : `
            <div class="field">
              <label>${esc(t("shellJsonHint"))}</label>
              <textarea class="textarea mono" id="sr-json-input" style="min-height:240px;" placeholder='{"version":1,"rules":[...]}'>${esc(m.jsonText || "")}</textarea>
            </div>
            <div class="row-between">
              <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
              <button class="btn btn-primary btn-sm" id="sr-import-json">${esc(t("shellImportBtn"))}</button>
            </div>
          `}
        </div>
      </div>`;
    }
    return "";
  }

  CS.countRulesForCaller = countRulesForCaller;
  CS.renderTrustedHostBanner = renderTrustedHostBanner;
  CS.renderShellRulesTab = renderShellRulesTab;
  CS.renderShellModal = renderShellModal;
})(window.CS = window.CS || {});
