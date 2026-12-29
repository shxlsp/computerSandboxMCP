(function (CS) {
  "use strict";
  const { ICONS, t, esc, fmtTime, fmtCountdown, riskBadge, renderDiff, renderTtlPills, defaultTtlForApproval, renderTrustedHostBanner, renderShellRulesTab, countRulesForCaller } = CS;

  function renderSidebar(state) {
    const pendingN = state.pending.length;
    const mode = state.overview ? state.overview.permissionMode : "standard";
    const modeLabel = mode === "strict" ? t("modeStrict") : mode === "relaxed" ? t("modeRelaxed") : t("modeStandard");
    const items = [
      ["overview", ICONS.overview, t("navOverview")],
      ["approvals", ICONS.approvals, t("navApprovals"), pendingN],
      ["permissions", ICONS.permissions, t("navPermissions")],
      ["audit", ICONS.audit, t("navAudit")],
      ["plugins", ICONS.plugins, t("navPlugins")],
      ["docs", ICONS.docs, t("navDocs")],
      ["settings", ICONS.settings, t("navSettings")],
    ];
    return `<aside class="sidebar">
      <div class="brand">
        <div class="brand-logo">${ICONS.fishLogo}</div>
        <div>
          <div class="brand-title">${esc(t("appName"))}</div>
          <div class="brand-sub">${esc(t("appSub"))}</div>
        </div>
      </div>
      <nav class="nav">
        ${items.map(([id, icon, label, count]) => `
          <button class="nav-item ${state.page === id ? "active" : ""}" data-nav="${id}">
            <span class="nav-label">${icon}<span>${esc(label)}</span></span>
            ${count ? `<span class="nav-count">${count}</span>` : ""}
          </button>`).join("")}
      </nav>
      <div class="sidebar-footer">
        <div class="row-between"><span class="muted">${esc(t("permMode"))}</span><span class="badge badge-L1">${esc(modeLabel)}</span></div>
        <button class="btn btn-danger btn-sm" id="sb-stop">${ICONS.stop}<span>${esc(t("emergencyStop"))}</span></button>
      </div>
    </aside>`;
  }

  function renderOverview(state) {
    const ov = state.overview;
    const sc = state.selfCheck;
    const ts = state.plugins.find((p) => p.manifest.id === "tailscale");
    const tsReady = ts && ts.health && ts.health.state === "ready";
    const needsOnboard = ov && (ov.staticRootsCount === 0 || ov.callersCount === 0);

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">${esc(t("ovTitle"))}</h1>
          <div class="muted">${esc(t("ovSub"))}</div>
        </div>
        <div class="row">
          <button class="btn" id="ov-refresh">${ICONS.refresh}<span>${esc(t("refresh"))}</span></button>
          <button class="btn" id="ov-pause">${ov && ov.paused ? ICONS.play : ICONS.pause}<span>${esc(ov && ov.paused ? t("resume") : t("pause"))}</span></button>
          ${ov && ov.emergencyStopped ? `<button class="btn btn-safe" id="ov-reset">${esc(t("resetEmergency"))}</button>` : ""}
        </div>
      </div>
      ${ov && ov.emergencyStopped ? `<div class="emergency-banner">
        <strong class="row">${ICONS.stop}<span>${esc(t("emergencyActive"))}</span></strong>
        <button class="btn btn-danger btn-sm" id="ov-reset-2">${esc(t("resetEmergency"))}</button>
      </div>` : ""}
      ${renderTrustedHostBanner(state)}
      ${needsOnboard ? `<div class="info-banner">
        <strong>${esc(t("ovQuickStart"))}</strong>
        <div class="row muted">
          <span class="row"><span class="dot ${sc && sc.ok ? "dot-ok" : "dot-warn"}"></span>1. ${esc(t("ovStep1"))}</span>
          <span class="row"><span class="dot ${ov.staticRootsCount > 0 ? "dot-ok" : "dot-off"}"></span>2. ${esc(t("ovStep2"))}</span>
          <span class="row"><span class="dot ${ov.callersCount > 0 ? "dot-ok" : "dot-off"}"></span>3. ${esc(t("ovStep3"))}</span>
        </div>
        <div class="row">
          <button class="btn btn-primary btn-sm" data-goto-perm="roots">${ICONS.folder}<span>${esc(t("ovGoRoots"))}</span></button>
          <button class="btn btn-primary btn-sm" data-goto-perm="callers">${ICONS.key}<span>${esc(t("ovGoCallers"))}</span></button>
        </div>
      </div>` : ""}
      <div class="grid-4">
        <div class="card">
          <div class="stat-label"><span class="dot dot-ok"></span>${esc(t("ovGateway"))}</div>
          <div class="stat-value mono">${ov ? `${esc(ov.bindAddr)}:${ov.port}` : "-"}</div>
          <div class="muted">${esc(t("ovGatewaySub"))}</div>
        </div>
        <div class="card">
          <div class="stat-label"><span class="dot ${sc && sc.ok ? "dot-ok" : "dot-warn"}"></span>${esc(t("ovHealth"))}</div>
          <div class="stat-value">${sc ? esc(sc.ok ? t("ovHealthOk") : t("ovHealthWarn")) : "-"}</div>
          <div class="muted">${sc ? `${esc(sc.platform)}/${esc(sc.arch)}` : ""}</div>
        </div>
        <div class="card">
          <div class="stat-label"><span class="dot dot-ok"></span>${esc(t("ovAuthorized"))}</div>
          <div class="stat-value">${ov ? `${ov.authorizedAppsCount} App · ${ov.staticRootsCount} Root` : "-"}</div>
          <div class="muted">${ov ? `${ov.callersCount} Agents` : ""}</div>
        </div>
        <div class="card">
          <div class="stat-label"><span class="dot ${tsReady ? "dot-ok" : "dot-off"}"></span>${esc(t("ovPlugin"))}</div>
          <div class="stat-value">${esc(tsReady ? t("ovPluginReady") : t("ovPluginOff"))}</div>
          <div class="muted truncate">${tsReady ? esc(ts.health.endpointUrl) : esc(t("ovPluginSub"))}</div>
        </div>
      </div>
      <div class="grid-2">
        <div class="card">
          <div class="row-between"><strong>${esc(t("ovLeases"))}</strong><span class="badge badge-L2">${ov ? ov.activeLeases.length : 0}</span></div>
          ${ov && ov.activeLeases.length ? ov.activeLeases.map((l) => `
            <div class="list-item">
              <div>
                <div><strong>${esc(l.callerId)}</strong> → <span class="mono">${esc(l.appId)}</span></div>
                <div class="muted mono">${fmtCountdown(l.expiresAt)} · ${l.maxSteps - l.remainingSteps}/${l.maxSteps}</div>
              </div>
              <button class="btn btn-ghost-danger btn-sm" data-kill-lease="${esc(l.leaseId)}">${esc(t("ovKillLease"))}</button>
            </div>`).join("") : `<div class="muted">${esc(t("ovNoLeases"))}</div>`}
        </div>
        <div class="card">
          <strong>${esc(t("ovSelfCheck"))}</strong>
          ${sc ? sc.items.map((it) => `
            <div class="row-between">
              <span class="row"><span class="dot ${it.ok ? "dot-ok" : "dot-err"}"></span>${esc(it.name)}</span>
              <span class="muted mono truncate" style="max-width:220px;">${esc(it.detail)}</span>
            </div>`).join("") : `<div class="muted">...</div>`}
        </div>
      </div>
    `;
  }

  function renderApprovals(state) {
    const mode = state.overview ? state.overview.permissionMode : "standard";
    const modes = [
      ["strict", "modeStrict", "modeStrictBadge", "badge-L4"],
      ["standard", "modeStandard", "modeStandardBadge", "badge-L1"],
      ["relaxed", "modeRelaxed", "modeRelaxedBadge", "badge-L2"],
    ];
    return `
      <div class="page-header">
        <div><h1 class="page-title">${esc(t("apTitle"))}</h1><div class="muted">${esc(t("apSub"))}</div></div>
        <button class="btn btn-sm" id="ap-guide-btn">${ICONS.help}<span>${esc(t("apGuideBtn"))}</span></button>
      </div>
      <div class="card" style="padding:12px;">
        <div class="grid-3">
          ${modes.map(([id, titleKey, badgeKey, bcls]) => `
            <button class="mode-card ${mode === id ? "active" : ""}" data-set-mode="${id}" style="padding:12px 14px;">
              <div class="mode-card-head">
                <span>${esc(t(titleKey))}</span>
                <span class="badge ${bcls}">${esc(t(badgeKey))}</span>
              </div>
            </button>`).join("")}
        </div>
        <div class="muted" style="font-size:11px;">${esc(t("apGuideHint"))}</div>
      </div>
      <div class="card">
        <strong>${esc(t("apQueue"))} (${state.pending.length})</strong>
        ${state.pending.length ? state.pending.map((item) => {
          const isTtl = item.kind === "workspace_access" || item.kind === "app_access" || item.kind === "shell_allowlist";
          const timeoutDeny = item.risk === "L4" || item.kind === "shell_allowlist" || (item.argsSanitized && item.argsSanitized.timeoutAutoDeny);
          const selTtl = String((state.apTtlById && state.apTtlById[item.approvalId] != null) ? state.apTtlById[item.approvalId] : defaultTtlForApproval(item));
          return `
          <div class="card" style="background:var(--bg-elev);${item.risk === "L4" ? "border-color:rgba(173,90,90,0.75);" : ""}">
            <div class="row-between">
              <div class="row">${riskBadge(item.risk)} <strong>${esc(item.tool)}</strong> <span class="muted mono">(${esc(item.callerId)})</span>${timeoutDeny ? `<span class="timeout-deny-note">${ICONS.alert}<span>${esc(t("apTimeoutAutoDeny"))}</span></span>` : ""}</div>
              <span class="muted mono">${esc(t("apLeft"))} ${fmtCountdown(item.expiresAt)}</span>
            </div>
            <div>${esc(item.summary)}</div>
            ${item.detailLines && item.detailLines.length ? `<div class="code-box">${item.detailLines.map(esc).join("\n")}</div>` : ""}
            ${item.diffPreview ? renderDiff(item.diffPreview) : ""}
            <div class="row" style="flex-wrap:wrap;">
              ${isTtl ? `<span class="muted">TTL:</span>${renderTtlPills(`data-ap-q-pill="${esc(item.approvalId)}"`, selTtl)}` : ""}
              <button class="btn btn-ghost-danger btn-sm" data-ap-act="deny" data-ap-id="${esc(item.approvalId)}">${esc(t("apDeny"))}</button>
              ${isTtl
                ? `<button class="btn btn-safe btn-sm" data-ap-act="approve_ttl" data-ap-id="${esc(item.approvalId)}" id="ap-q-ok-${esc(item.approvalId)}">${esc(selTtl === "0" ? t("apApprovePermanent") : t("apApproveTtl"))}</button>`
                : `<button class="btn btn-safe btn-sm" data-ap-act="allow_once" data-ap-id="${esc(item.approvalId)}">${esc(t("apAllowOnce"))}</button>`}
              ${item.allowLease ? `<button class="btn btn-primary btn-sm" data-ap-act="allow_lease" data-ap-id="${esc(item.approvalId)}">${esc(t("apAllowLease"))}</button>` : ""}
            </div>
          </div>`;
        }).join("") : `<div class="muted">${esc(t("apEmpty"))}</div>`}
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>${esc(t("colTime"))}</th><th>${esc(t("colCaller"))}</th><th>${esc(t("colTier"))}</th><th>${esc(t("colTool"))}</th><th>${esc(t("colSummary"))}</th><th>${esc(t("colDecision"))}</th><th>${esc(t("colBy"))}</th></tr></thead>
          <tbody>
            ${state.history.length ? state.history.map((h) => `<tr>
              <td class="mono">${fmtTime(h.resolvedAt)}</td>
              <td class="mono">${esc(h.callerId)}</td>
              <td>${riskBadge(h.risk)}</td>
              <td class="mono">${esc(h.tool)}</td>
              <td class="truncate" style="max-width:240px;">${esc(h.summary)}</td>
              <td>${esc(h.decision)}</td>
              <td class="muted">${esc(h.resolvedBy)}</td>
            </tr>`).join("") : `<tr><td colspan="7" class="muted">${esc(t("apHistoryEmpty"))}</td></tr>`}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderPermissions(state) {
    const r = state.roots;
    const appMode = state.overview ? state.overview.appAccessMode : "allowlist";
    const appModes = [
      ["allowlist", "appModeAllowlist", "appModeAllowlistDesc"],
      ["denylist", "appModeDenylist", "appModeDenylistDesc"],
      ["allow_all", "appModeAllowAll", "appModeAllowAllDesc"],
    ];

    return `
      <div class="page-header">
        <div><h1 class="page-title">${esc(t("pmTitle"))}</h1><div class="muted">${esc(t("pmSub"))}</div></div>
        <div class="tabs">
          <button class="tab ${state.permTab === "apps" ? "active" : ""}" data-ptab="apps">${esc(t("tabApps"))}</button>
          <button class="tab ${state.permTab === "roots" ? "active" : ""}" data-ptab="roots">${esc(t("tabRoots"))}</button>
          <button class="tab ${state.permTab === "shell" ? "active" : ""}" data-ptab="shell">${esc(t("tabShell"))}</button>
          <button class="tab ${state.permTab === "callers" ? "active" : ""}" data-ptab="callers">${esc(t("tabCallers"))}</button>
        </div>
      </div>
      ${state.permTab === "apps" ? `
        <div class="card">
          <strong>${esc(t("appModeTitle"))}</strong>
          <div class="grid-3">
            ${appModes.map(([id, tk, dk]) => `
              <button class="mode-card ${appMode === id ? "active" : ""}" data-set-app-mode="${id}">
                <div class="mode-card-head"><span>${esc(t(tk))}</span></div>
                <div class="mode-card-desc">${esc(t(dk))}</div>
              </button>`).join("")}
          </div>
        </div>
        ${appMode === "allowlist" ? `
          <div class="row-between">
            <strong>${esc(t("appModeAllowlist"))} (${state.apps.length})</strong>
            <button class="btn btn-primary btn-sm" id="perm-add-app">${ICONS.plus}<span>${esc(t("addLocalApp"))}</span></button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>${esc(t("colApp"))}</th><th>${esc(t("colObserve"))}</th><th>${esc(t("colInput"))}</th><th>${esc(t("colClipboard"))}</th><th>${esc(t("colLaunch"))}</th><th>${esc(t("colExpiry"))}</th><th>${esc(t("colAction"))}</th></tr></thead>
              <tbody>
                ${state.apps.length ? state.apps.map((a) => `<tr>
                  <td><div style="font-weight:600;">${esc(a.displayName)}</div><div class="muted mono">${esc(a.appId)}</div></td>
                  <td><input type="checkbox" ${a.capabilities.canObserve ? "checked" : ""} data-app-cap="canObserve" data-app-id="${esc(a.appId)}" /></td>
                  <td><input type="checkbox" ${a.capabilities.canInput ? "checked" : ""} data-app-cap="canInput" data-app-id="${esc(a.appId)}" /></td>
                  <td><input type="checkbox" ${a.capabilities.canClipboard ? "checked" : ""} data-app-cap="canClipboard" data-app-id="${esc(a.appId)}" /></td>
                  <td><input type="checkbox" ${a.capabilities.canLaunch ? "checked" : ""} data-app-cap="canLaunch" data-app-id="${esc(a.appId)}" /></td>
                  <td class="mono muted">${a.expiresAt ? fmtCountdown(a.expiresAt) : esc(t("permanent"))}</td>
                  <td><button class="btn btn-ghost-danger btn-sm" data-revoke-app="${esc(a.appId)}">${esc(t("revoke"))}</button></td>
                </tr>`).join("") : `<tr><td colspan="7" class="muted">${esc(t("noApps"))}</td></tr>`}
              </tbody>
            </table>
          </div>
        ` : appMode === "denylist" ? `
          <div class="card">
            <div class="row-between">
              <strong>${esc(t("customDenyApps"))} (${state.customDenyApps.length})</strong>
              <button class="btn btn-primary btn-sm" id="perm-add-deny">${ICONS.plus}<span>${esc(t("addDenyApp"))}</span></button>
            </div>
            ${state.customDenyApps.length ? state.customDenyApps.map((id) => `
              <div class="list-item"><span class="mono">${esc(id)}</span><button class="btn btn-ghost-danger btn-sm" data-rm-deny-app="${esc(id)}">${esc(t("remove"))}</button></div>
            `).join("") : `<div class="muted">${esc(t("customDenyEmpty"))}</div>`}
          </div>
        ` : ``}
        <div class="card">
          <div class="row"><span class="badge badge-L4">${ICONS.lock}<span>${esc(t("builtinDenyTitle"))}</span></span></div>
          <div class="muted mono">ComputerSandboxMCP, Diehao, Terminal, iTerm2, Warp, Alacritty, Kitty, 1Password, Bitwarden, Keychain Access, System Settings, Activity Monitor, Spotlight, Raycast, Alfred, cmd.exe, powershell.exe, regedit.exe, Taskmgr.exe</div>
        </div>
      ` : state.permTab === "roots" ? `
        <div class="card">
          <strong>${esc(t("staticRoots"))}</strong>
          <div class="row">
            <input class="input mono" id="root-input" placeholder="${esc(t("addRootPlaceholder"))}" style="flex:1;" />
            <button class="btn btn-primary btn-sm" id="root-add">${ICONS.plus}<span>${esc(t("addRootBtn"))}</span></button>
          </div>
          ${r && r.staticRoots.length ? r.staticRoots.map((p) => `
            <div class="list-item"><span class="mono">${esc(p)}</span><button class="btn btn-ghost-danger btn-sm" data-rm-root="${esc(p)}">${esc(t("remove"))}</button></div>
          `).join("") : `<div class="muted">${esc(t("noRoots"))}</div>`}
        </div>
        <div class="card">
          <strong>${esc(t("tempRoots"))}</strong>
          ${r && r.tempGrants.length ? r.tempGrants.map((g) => `
            <div class="list-item">
              <div><div class="mono">${esc(g.path)}</div><div class="muted">${esc(g.reason)} · ${fmtCountdown(g.expiresAt)}</div></div>
              <button class="btn btn-ghost-danger btn-sm" data-rm-temp="${esc(g.requestId)}">${esc(t("revoke"))}</button>
            </div>`).join("") : `<div class="muted">${esc(t("noTempRoots"))}</div>`}
        </div>
        <div class="card">
          <div class="row"><span class="badge badge-L4">${ICONS.lock}<span>${esc(t("denyRulesTitle"))}</span></span></div>
          <div class="muted mono">${esc(t("denyRead"))}: ${r ? r.builtinDenyRead.map(esc).join(", ") : ""}</div>
          <div class="muted mono">${esc(t("denyWrite"))}: ${r ? r.builtinDenyWrite.map(esc).join(", ") : ""}</div>
        </div>
      ` : state.permTab === "shell" ? renderShellRulesTab(state) : `
        <div class="row-between">
          <div class="muted">${esc(t("callerHint"))}</div>
          <button class="btn btn-primary btn-sm" id="caller-open-create">${ICONS.plus}<span>${esc(t("callerCreate"))}</span></button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>${esc(t("colIdentity"))}</th><th>${esc(t("colStatus"))}</th><th>${esc(t("colShellMode"))}</th><th>${esc(t("colKey"))}</th><th>${esc(t("colLastSeen"))}</th><th>${esc(t("colAction"))}</th></tr></thead>
            <tbody>
              ${state.callers.length ? state.callers.map((c) => {
                const revealed = state.revealedTokens[c.callerId];
                const canReveal = Boolean(revealed || c.hasRecoverableToken);
                const isTrusted = c.shellMode === "trusted_host";
                const ruleCount = countRulesForCaller(state, c.callerId);
                return `<tr>
                  <td>
                    <div style="font-weight:600;">${esc(c.name)}</div>
                    ${c.note ? `<div class="muted" style="font-size:11px;">${esc(c.note)}</div>` : ""}
                    <div class="muted mono" style="font-size:10.5px;">${esc(c.callerId)}</div>
                  </td>
                  <td>${c.revoked ? `<span class="badge badge-L3">${esc(t("statusRevoked"))}</span>` : c.frozen ? `<span class="badge badge-L2">${esc(t("statusFrozen"))}</span>` : `<span class="badge badge-L0">${esc(t("statusOk"))}</span>`}</td>
                  <td>
                    <div class="row" style="gap:6px;">
                      ${isTrusted
                        ? `<span class="badge badge-L3">${ICONS.alert}<span>${esc(t("shellModeTrusted"))}</span></span>`
                        : `<span class="badge badge-L1">${esc(t("shellModeSandboxed"))} · ${ruleCount} ${esc(t("shellRulesCountUnit"))}</span>`}
                      ${!c.revoked ? `<button class="btn btn-sm ${isTrusted ? "btn-safe" : "btn-ghost-danger"}" data-caller-shell-toggle="${esc(c.callerId)}">${esc(isTrusted ? t("shellSwitchSandboxed") : t("shellSwitchTrusted"))}</button>` : ""}
                    </div>
                  </td>
                  <td>
                    <div class="row">
                      <span class="mono" style="max-width:165px;overflow:hidden;text-overflow:ellipsis;">${revealed ? esc(revealed) : "csmcp_••••••••"}</span>
                      <button class="btn btn-sm btn-icon" ${canReveal ? "" : "disabled"} title="${esc(revealed ? t("hideKey") : canReveal ? t("viewKey") : t("callerLegacyNoKey"))}" data-caller-reveal="${esc(c.callerId)}">${revealed ? ICONS.eyeOff : ICONS.eye}</button>
                      ${revealed ? `<button class="btn btn-sm btn-icon" title="${esc(t("copy"))}" data-caller-copy="${esc(c.callerId)}">${ICONS.copy}</button>` : ""}
                    </div>
                  </td>
                  <td class="mono muted">${fmtTime(c.lastSeenAt)}</td>
                  <td><div class="row">
                    <button class="btn btn-sm btn-icon" title="${esc(t("edit"))}" data-caller-edit="${esc(c.callerId)}">${ICONS.edit}</button>
                    ${!c.revoked ? `
                      <button class="btn btn-sm" data-caller-freeze="${esc(c.callerId)}" data-val="${c.frozen ? "0" : "1"}">${esc(c.frozen ? t("unfreeze") : t("freeze"))}</button>
                      <button class="btn btn-sm" data-caller-rotate="${esc(c.callerId)}">${esc(t("rotate"))}</button>
                      <button class="btn btn-ghost-danger btn-sm" data-caller-revoke="${esc(c.callerId)}">${esc(t("revokeToken"))}</button>
                    ` : `
                      <button class="btn btn-ghost-danger btn-sm" data-caller-delete="${esc(c.callerId)}">${ICONS.trash}<span>${esc(t("delete"))}</span></button>
                    `}
                  </div></td>
                </tr>`;
              }).join("") : `<tr><td colspan="6" class="muted">${esc(t("noCallers"))}</td></tr>`}
            </tbody>
          </table>
        </div>
      `}
    `;
  }


  CS.renderSidebar = renderSidebar;
  CS.renderOverview = renderOverview;
  CS.renderApprovals = renderApprovals;
  CS.renderPermissions = renderPermissions;
})(window.CS = window.CS || {});
