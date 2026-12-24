(function (CS) {
  "use strict";
  const { ICONS, t, esc, fmtBytes, fmtTime, riskBadge, renderSelect, getLocale, getMcpEndpoint, buildPromptRulesDoc, buildIntegrationDoc, buildUsageDoc } = CS;

  function renderAudit(state) {
    const sel = state.selectedAudit;
    const art = state.selectedArtifact;
    const f = state.auditFilter;
    return `
      <div class="page-header">
        <div><h1 class="page-title">${esc(t("auTitle"))}</h1><div class="muted">20 MiB × 10 Rolling JSONL (200 MiB) · SHA-256 Chain</div></div>
        <div class="row">
          <button class="btn btn-sm" id="aud-verify">${ICONS.check}<span>${esc(t("auVerify"))}</span></button>
          <button class="btn btn-sm" id="aud-refresh">${ICONS.refresh}<span>${esc(t("refresh"))}</span></button>
        </div>
      </div>
      ${state.chainReport ? `<div class="${state.chainReport.ok ? "info-banner" : "emergency-banner"}">
        <span>${state.chainReport.ok
          ? `${esc(t("chainOk"))} · ${state.chainReport.filesChecked} files / ${state.chainReport.entriesChecked} entries`
          : `${esc(t("chainFail"))} · ${esc(state.chainReport.brokenFile)}:${state.chainReport.brokenLine} — ${esc(state.chainReport.reason)}`}</span>
      </div>` : ""}
      <div class="row">
        ${renderSelect("aud-file", f.fileName, [
          { value: "", label: `${t("auAllFiles")} (${state.auditFiles.length}/10)` },
          ...state.auditFiles.map((af) => ({ value: af.name, label: `${af.name} (${fmtBytes(af.sizeBytes)})` })),
        ], "compact")}
        ${renderSelect("aud-domain", f.domain, [
          { value: "", label: t("auAllDomains") },
          ...["fs", "cli", "gui", "web", "system"].map((d) => ({ value: d, label: d.toUpperCase() })),
        ], "compact")}
        ${renderSelect("aud-risk", f.risk, [
          { value: "", label: t("auAllRisks") },
          ...["L0", "L1", "L2", "L3", "L4"].map((r) => ({ value: r, label: r })),
        ], "compact")}
        <input class="input" id="aud-kw" placeholder="${esc(t("auSearchPh"))}" value="${esc(f.keyword)}" style="flex:1;height:34px;" />
        <button class="btn btn-primary" id="aud-search" style="height:34px;">${esc(t("auFilter"))}</button>
      </div>
      <div class="audit-split">
        <div class="table-wrap" style="max-height:540px;overflow-y:auto;">
          <table>
            <thead><tr><th>#</th><th>${esc(t("colTime"))}</th><th>${esc(t("colCaller"))}</th><th>${esc(t("colDomain"))}</th><th>${esc(t("colTier"))}</th><th>${esc(t("colTool"))}</th><th>${esc(t("colDecision"))}</th></tr></thead>
            <tbody>
              ${state.auditEntries.length ? state.auditEntries.map((e) => `
                <tr class="${sel && sel.seq === e.seq ? "selected" : ""}" data-aud-seq="${e.seq}" style="cursor:pointer;">
                  <td class="mono muted">${e.seq}</td>
                  <td class="mono">${fmtTime(e.ts)}</td>
                  <td class="mono">${esc(e.caller)}</td>
                  <td class="mono muted">${esc(e.domain)}</td>
                  <td>${riskBadge(e.risk)}</td>
                  <td class="mono">${esc(e.tool)}</td>
                  <td>${esc(e.decision)}</td>
                </tr>`).join("") : `<tr><td colspan="7" class="muted">${esc(t("auNoLogs"))}</td></tr>`}
            </tbody>
          </table>
        </div>
        <div class="drawer">
          ${sel ? `
            <div class="row-between"><strong>${esc(t("auDetail"))} #${sel.seq}</strong>${riskBadge(sel.risk)}</div>
            <div class="muted mono">${esc(sel.ts)}</div>
            <div><span class="mono">${esc(sel.tool)}</span> · ${esc(sel.decision)}</div>
            <div class="muted mono">${esc(sel.peer)}</div>
            ${art ? `<div class="shot-canvas">
              <img src="data:${esc(art.mimeType)};base64,${art.dataBase64}" alt="artifact" />
              ${art.overlay ? `<div class="crosshair" style="left:${art.overlay.x / 10}%;top:${art.overlay.y / 10}%;"></div>` : ""}
            </div>` : sel.artifact_id ? `<div class="muted">...</div>` : ""}
            <div class="stat-label">${esc(t("auArgs"))}</div>
            <div class="code-box">${esc(JSON.stringify(sel.args, null, 2))}</div>
            <div class="stat-label">${esc(t("auResult"))}</div>
            <div class="code-box">${esc(JSON.stringify(sel.result, null, 2))}</div>
            <div class="muted mono" style="font-size:10px;word-break:break-all;">prev: ${esc(sel.prev_sha256)}<br/>hash: ${esc(sel.entry_sha256)}</div>
          ` : `<div class="muted">${esc(t("auSelectTip"))}</div>`}
        </div>
      </div>
    `;
  }

  function renderPlugins(state) {
    const ts = state.plugins.find((p) => p.manifest.id === "tailscale");
    const tsEnabled = ts ? ts.enabled : false;
    const tsHealth = ts ? ts.health : { state: "disabled" };
    const diag = state.pluginDiag["tailscale"] || [];

    return `
      <div class="page-header">
        <div><h1 class="page-title">${esc(t("plTitle"))}</h1><div class="muted">${esc(t("plSub"))}</div></div>
      </div>
      <div class="card">
        <div class="row-between">
          <div>
            <div class="row"><strong>${esc(t("plTsName"))}</strong><span class="badge ${tsHealth.state === "ready" ? "badge-L0" : "badge-muted"}">${esc(tsHealth.state)}</span></div>
            <div class="muted">${esc(t("plTsDesc"))}</div>
          </div>
          <div class="row">
            <button class="btn btn-sm" id="pl-diag">${esc(t("plDiagnose"))}</button>
            <button class="btn ${tsEnabled ? "btn-ghost-danger" : "btn-primary"} btn-sm" id="pl-toggle">${esc(tsEnabled ? t("plDisable") : t("plEnable"))}</button>
          </div>
        </div>
        ${tsHealth.endpointUrl ? `<div class="list-item"><span class="mono">${esc(tsHealth.endpointUrl)}</span><button class="btn btn-sm" id="pl-copy-ep">${ICONS.copy}<span>${esc(t("copy"))}</span></button></div>` : ""}
        ${diag.length ? `<div class="card" style="background:var(--bg-elev);padding:10px;">
          ${diag.map((s) => `<div class="row-between"><span class="row"><span class="dot ${s.ok ? "dot-ok" : "dot-err"}"></span>${esc(s.name)}</span><span class="muted mono truncate" style="max-width:300px;">${esc(s.detail)}</span></div>`).join("")}
        </div>` : ""}
      </div>
      <div class="card">
        <strong>${esc(t("plSnippets"))}</strong>
        <div class="row">
          <button class="btn btn-sm" data-snip="claude">Claude Desktop</button>
          <button class="btn btn-sm" data-snip="cursor">Cursor</button>
          <button class="btn btn-sm" data-snip="generic">HTTP MCP</button>
        </div>
      </div>
    `;
  }


  function renderDocs(state) {
    const loc = getLocale();
    const endpoint = getMcpEndpoint(state);
    const promptMd = buildPromptRulesDoc(loc);
    const integrationMd = buildIntegrationDoc(state, endpoint, loc);
    const usageMd = buildUsageDoc(loc);
    const tab = state.docTab || "prompt";
    const meta = {
      prompt: { md: promptMd, title: t("docPromptTitle"), badge: t("docPromptBadge"), bcls: "badge-L2" },
      integration: { md: integrationMd, title: t("docPart1Title"), badge: t("docPart1Badge"), bcls: "badge-L1" },
      usage: { md: usageMd, title: t("docPart2Title"), badge: t("docPart2Badge"), bcls: "badge-L0" },
    }[tab] || { md: promptMd, title: t("docPromptTitle"), badge: t("docPromptBadge"), bcls: "badge-L2" };
    const linesOf = (s) => s.split("\n").length;
    const copyLabel = (key, defaultKey) => (state.docCopied === key ? t("docCopiedBtn") : t(defaultKey));
    const copyIcon = (key) => (state.docCopied === key ? ICONS.check : ICONS.copy);
    const copyCls = (key, base) => `${base}${state.docCopied === key ? " btn-copied" : ""}`;

    return `
      <div class="page-header">
        <div>
          <h1 class="page-title">${esc(t("docTitle"))}</h1>
          <div class="muted">${esc(t("docSub"))}</div>
        </div>
        <div class="row">
          <button class="${copyCls("all", "btn btn-sm")}" id="doc-copy-all">
            ${copyIcon("all")}<span>${esc(copyLabel("all", "docCopyAll"))}</span>
          </button>
          <button class="${copyCls("prompt", "btn btn-primary btn-sm")}" data-doc-copy="prompt">
            ${copyIcon("prompt")}<span>${esc(copyLabel("prompt", "docCopyPrompt"))}</span>
          </button>
        </div>
      </div>
      <div class="doc-endpoint-bar">
        <div class="row" style="min-width:0;">
          <span class="muted">${esc(t("docEndpointLabel"))}</span>
          <span class="mono truncate" style="font-weight:600;">${esc(endpoint)}</span>
        </div>
        <button class="${copyCls("endpoint", "btn btn-sm")}" id="doc-copy-ep">
          ${copyIcon("endpoint")}<span>${esc(copyLabel("endpoint", "docEndpointCopy"))}</span>
        </button>
      </div>
      <div class="grid-3">
        <div class="doc-part-card ${tab === "prompt" ? "active" : ""}" data-doc-tab="prompt" role="button" tabindex="0">
          <div class="doc-part-head">
            <span class="badge badge-L2">${esc(t("docPromptBadge"))}</span>
            <span class="muted mono">${promptMd.length} ${esc(t("docCharsUnit"))}</span>
          </div>
          <div class="doc-part-title">${esc(t("docPromptTitle"))}</div>
          <div class="doc-part-desc">${esc(t("docPromptDesc"))}</div>
          <div class="doc-part-foot">
            <span class="muted" style="font-size:11px;">System Prompt</span>
            <button type="button" class="${copyCls("prompt", "btn btn-sm")}" data-doc-copy="prompt">
              ${copyIcon("prompt")}<span>${esc(copyLabel("prompt", "docCopyPrompt"))}</span>
            </button>
          </div>
        </div>
        <div class="doc-part-card ${tab === "integration" ? "active" : ""}" data-doc-tab="integration" role="button" tabindex="0">
          <div class="doc-part-head">
            <span class="badge badge-L1">${esc(t("docPart1Badge"))}</span>
            <span class="muted mono">${integrationMd.length} ${esc(t("docCharsUnit"))}</span>
          </div>
          <div class="doc-part-title">${esc(t("docPart1Title"))}</div>
          <div class="doc-part-desc">${esc(t("docPart1Desc"))}</div>
          <div class="doc-part-foot">
            <span class="muted" style="font-size:11px;">HTTP · Stdio · Auth</span>
            <button type="button" class="${copyCls("integration", "btn btn-sm")}" data-doc-copy="integration">
              ${copyIcon("integration")}<span>${esc(copyLabel("integration", "docCopyIntegration"))}</span>
            </button>
          </div>
        </div>
        <div class="doc-part-card ${tab === "usage" ? "active" : ""}" data-doc-tab="usage" role="button" tabindex="0">
          <div class="doc-part-head">
            <span class="badge badge-L0">${esc(t("docPart2Badge"))}</span>
            <span class="muted mono">${usageMd.length} ${esc(t("docCharsUnit"))}</span>
          </div>
          <div class="doc-part-title">${esc(t("docPart2Title"))}</div>
          <div class="doc-part-desc">${esc(t("docPart2Desc"))}</div>
          <div class="doc-part-foot">
            <span class="muted" style="font-size:11px;">L0–L4 · 22 Tools</span>
            <button type="button" class="${copyCls("usage", "btn btn-sm")}" data-doc-copy="usage">
              ${copyIcon("usage")}<span>${esc(copyLabel("usage", "docCopyUsage"))}</span>
            </button>
          </div>
        </div>
      </div>
      <div class="doc-viewer">
        <div class="doc-toolbar">
          <div class="doc-meta">
            <span class="badge ${meta.bcls}">${esc(meta.badge)}</span>
            <strong class="truncate">${esc(meta.title)}</strong>
            <span class="muted mono" style="font-size:11px;">${meta.md.length} ${esc(t("docCharsUnit"))} · ${linesOf(meta.md)} ${esc(t("docLinesUnit"))}</span>
          </div>
          <button class="${copyCls(tab, "btn btn-sm")}" data-doc-copy="${tab}">
            ${copyIcon(tab)}<span>${esc(copyLabel(tab, "docCopyCurrent"))}</span>
          </button>
        </div>
        <pre class="doc-pre" id="doc-pre">${esc(meta.md)}</pre>
      </div>
    `;
  }

  function renderSettings(state) {
    const s = state.settings || {
      locale: getLocale(),
      theme: "system",
      appAccessMode: "allowlist",
      approvalTimeoutSecs: 120,
      approvalTimeoutAutoApprove: true,
      deletionConfirmTimeoutSecs: 180,
      deletionMode: "trash",
      deletionTimeoutAutoApprove: false,
      defaultDelaySecs: 5,
      defaultLeaseMinutes: 5,
      defaultLeaseMaxSteps: 20,
      auditMaxFileMb: 20,
      auditMaxFiles: 10,
      artifactMaxDays: 7,
      sandboxEnabled: true,
    };
    return `
      <div class="page-header">
        <div><h1 class="page-title">${esc(t("stTitle"))}</h1><div class="muted">${esc(t("stSub"))}</div></div>
        <button class="btn btn-primary" id="st-save">${ICONS.check}<span>${esc(t("save"))}</span></button>
      </div>
      <div class="grid-2">
        <div class="card">
          <strong>${esc(t("stGeneral"))}</strong>
          <div class="form-stack">
            <div class="field">
              <label>${esc(t("stLang"))}</label>
              ${renderSelect("st-locale", s.locale, [
                { value: "zh-CN", label: "简体中文 (zh-CN)" },
                { value: "en-US", label: "English (en-US)" },
              ])}
            </div>
            <div class="field">
              <label>${esc(t("stTheme"))}</label>
              ${renderSelect("st-theme", s.theme, [
                { value: "system", label: t("stThemeSystem") },
                { value: "dark", label: t("stThemeDark") },
                { value: "light", label: t("stThemeLight") },
              ])}
            </div>
          </div>
        </div>
        <div class="card">
          <strong>${esc(t("stSelfProt"))}</strong>
          <div class="row-between"><span>${esc(t("stCapExcl"))}</span><span class="badge badge-L0">${esc(t("stEnabled"))}</span></div>
          <div class="row-between"><span>${esc(t("stHitTest"))}</span><span class="badge badge-L0">${esc(t("stEnabled"))}</span></div>
          <div class="row-between"><span>${esc(t("stAntiSynth"))}</span><span class="badge badge-L0">${esc(t("stEnabled"))}</span></div>
        </div>
        <div class="card">
          <strong>${esc(t("stApproval"))}</strong>
          <div class="field"><label>${esc(t("stApTimeout"))}</label><input class="input mono" type="number" id="st-ap-to" min="10" max="600" value="${s.approvalTimeoutSecs}" /></div>
          <label class="switch-row" for="st-ap-to-auto">
            <span class="switch-meta">
              <span class="switch-title">${esc(t("stApTimeoutAuto"))}</span>
              <span class="muted switch-desc">${esc(t("stApTimeoutAutoDesc"))}</span>
            </span>
            <span class="cs-switch">
              <input type="checkbox" id="st-ap-to-auto" ${s.approvalTimeoutAutoApprove !== false ? "checked" : ""} />
              <span class="cs-switch-track"><span class="cs-switch-thumb"></span></span>
            </span>
          </label>
          <div class="settings-divider"></div>
          <div class="field"><label>${esc(t("stDelTimeout"))}</label><input class="input mono" type="number" id="st-del-to" min="15" max="900" value="${s.deletionConfirmTimeoutSecs}" /></div>
          <div class="field">
            <label>${esc(t("stDelMode"))}</label>
            ${renderSelect("st-del-mode", s.deletionMode === "permanent" ? "permanent" : "trash", [
              { value: "trash", label: t("stDelModeTrash") },
              { value: "permanent", label: t("stDelModePermanent") },
            ])}
          </div>
          ${s.deletionMode === "permanent"
            ? `<div class="switch-warn">${esc(t("stDelModePermWarn"))}</div>`
            : `<label class="switch-row" for="st-del-to-auto">
            <span class="switch-meta">
              <span class="switch-title">${esc(t("stDelTimeoutAuto"))}</span>
              <span class="muted switch-desc">${esc(t("stDelTimeoutAutoDesc"))}</span>
            </span>
            <span class="cs-switch">
              <input type="checkbox" id="st-del-to-auto" ${s.deletionTimeoutAutoApprove === true ? "checked" : ""} />
              <span class="cs-switch-track"><span class="cs-switch-thumb"></span></span>
            </span>
          </label>`}
          <div class="settings-divider"></div>
          <div class="field"><label>${esc(t("stDelaySecs"))}</label><input class="input mono" type="number" id="st-delay" min="0" max="60" value="${s.defaultDelaySecs}" /></div>
          <div class="grid-2">
            <div class="field"><label>${esc(t("stLeaseMins"))}</label><input class="input mono" type="number" id="st-lease-m" min="1" max="120" value="${s.defaultLeaseMinutes}" /></div>
            <div class="field"><label>${esc(t("stLeaseSteps"))}</label><input class="input mono" type="number" id="st-lease-s" min="1" max="200" value="${s.defaultLeaseMaxSteps}" /></div>
          </div>
        </div>
        <div class="card">
          <strong>${esc(t("stAudit"))}</strong>
          <div class="field"><label>${esc(t("stAuditMb"))}</label><input class="input mono" type="number" id="st-aud-mb" min="1" max="100" value="${s.auditMaxFileMb}" /></div>
          <div class="field"><label>${esc(t("stAuditFiles"))}</label><input class="input mono" type="number" id="st-aud-files" min="2" max="50" value="${s.auditMaxFiles}" /></div>
          <div class="field"><label>${esc(t("stArtDays"))}</label><input class="input mono" type="number" id="st-art-days" min="1" max="90" value="${s.artifactMaxDays}" /></div>
          <div class="muted" style="font-size:11px;">${esc(t("stAuditHint"))}</div>
        </div>
      </div>
    `;
  }


  CS.renderAudit = renderAudit;
  CS.renderPlugins = renderPlugins;
  CS.renderDocs = renderDocs;
  CS.renderSettings = renderSettings;
})(window.CS = window.CS || {});
