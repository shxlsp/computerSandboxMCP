(function (CS) {
  "use strict";
  const { ICONS, t, esc, riskBadge } = CS;

  function renderModal(state) {
    if (!state.modal) return "";
    if (state.modal.kind === "approval_guide") {
      const mode = state.overview ? state.overview.permissionMode : "standard";
      const modes = [
        ["strict", "modeStrict", "modeStrictBadge", "modeStrictDesc", "badge-L4"],
        ["standard", "modeStandard", "modeStandardBadge", "modeStandardDesc", "badge-L1"],
        ["relaxed", "modeRelaxed", "modeRelaxedBadge", "modeRelaxedDesc", "badge-L2"],
      ];
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal modal-wide">
          <div class="row-between">
            <strong class="row">${ICONS.help}<span>${esc(t("apGuideTitle"))}</span></strong>
            <button class="btn btn-sm" id="md-close">${esc(t("close"))}</button>
          </div>
          <div class="grid-3">
            ${modes.map(([id, tk, bk, dk, bcls]) => `
              <div class="card" style="padding:12px;border-color:${mode === id ? "var(--accent)" : "var(--border)"};background:${mode === id ? "var(--bg-active)" : "var(--bg-elev)"};gap:6px;">
                <div class="row-between">
                  <span style="font-weight:600;font-size:12.5px;">${esc(t(tk))}</span>
                  <span class="badge ${bcls}">${esc(t(bk))}</span>
                </div>
                <div class="muted" style="font-size:11px;line-height:1.45;">${esc(t(dk))}</div>
              </div>`).join("")}
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>${esc(t("matLevel"))}</th><th>${esc(t("matExample"))}</th><th class="matrix-cell">${esc(t("matStrict"))}</th><th class="matrix-cell">${esc(t("matStandard"))}</th><th class="matrix-cell">${esc(t("matRelaxed"))}</th></tr></thead>
              <tbody>
                <tr><td>${riskBadge("L0")}</td><td class="muted">fs_read / fs_grep / git status / ui_tree</td><td class="matrix-cell">${esc(t("actConfirm"))}</td><td class="matrix-cell"><span class="badge badge-L0">${esc(t("actAuto"))}</span></td><td class="matrix-cell"><span class="badge badge-L0">${esc(t("actAuto"))}</span></td></tr>
                <tr><td>${riskBadge("L1")}</td><td class="muted">fs_edit / fs_write / cargo test</td><td class="matrix-cell">${esc(t("actConfirm"))}</td><td class="matrix-cell">${esc(t("actDelay"))}</td><td class="matrix-cell"><span class="badge badge-L0">${esc(t("actAuto"))}</span></td></tr>
                <tr><td>${riskBadge("L2")}</td><td class="muted">gui_mouse / gui_keyboard / screenshot / network</td><td class="matrix-cell">${esc(t("actConfirm"))}</td><td class="matrix-cell"><span class="badge badge-L2">${esc(t("actLease"))}</span></td><td class="matrix-cell">${esc(t("actDelay"))}</td></tr>
                <tr><td>${riskBadge("L3")}</td><td class="muted">fs_delete / overwrite / root or app request</td><td class="matrix-cell"><span class="badge badge-L3">${esc(t("actForce"))}</span></td><td class="matrix-cell"><span class="badge badge-L3">${esc(t("actForce"))}</span></td><td class="matrix-cell"><span class="badge badge-L3">${esc(t("actForce"))}</span></td></tr>
                <tr><td>${riskBadge("L4")}</td><td class="muted">~/.ssh / self-click / Terminal / escape hotkey</td><td class="matrix-cell"><span class="badge badge-L4">${esc(t("actDeny"))}</span></td><td class="matrix-cell"><span class="badge badge-L4">${esc(t("actDeny"))}</span></td><td class="matrix-cell"><span class="badge badge-L4">${esc(t("actDeny"))}</span></td></tr>
              </tbody>
            </table>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "create_caller") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong class="row">${ICONS.key}<span>${esc(t("callerCreateTitle"))}</span></strong>
          <div class="field">
            <label>${esc(t("callerNamePh"))} *</label>
            <input class="input" id="md-new-cname" placeholder="Claude Desktop / Cursor / Muse" value="${esc(state.modal.name || "")}" />
            ${state.modal.error ? `<div class="field-error">${esc(state.modal.error)}</div>` : ""}
          </div>
          <div class="field">
            <label>${esc(t("callerNotePh"))}</label>
            <input class="input" id="md-new-cnote" placeholder="${esc(t("callerNotePh"))}" value="${esc(state.modal.note || "")}" />
          </div>
          <div class="row-between">
            <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
            <button class="btn btn-primary btn-sm" id="md-create-caller">${ICONS.plus}<span>${esc(t("callerCreateSubmit"))}</span></button>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "token") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong class="row">${ICONS.key}<span>${esc(t("tokenModalTitle"))}</span></strong>
          <div class="code-box">${esc(state.modal.token)}</div>
          <div class="row-between">
            <button class="btn btn-primary btn-sm" id="md-copy">${ICONS.copy}<span>${esc(t("copy"))}</span></button>
            <button class="btn btn-sm" id="md-close">${esc(t("close"))}</button>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "edit_caller") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong>${esc(t("editCallerTitle"))}</strong>
          <div class="field"><label>${esc(t("callerNamePh"))}</label><input class="input" id="md-cname" value="${esc(state.modal.name)}" /></div>
          <div class="field"><label>${esc(t("callerNotePh"))}</label><input class="input" id="md-cnote" value="${esc(state.modal.note || "")}" /></div>
          <div class="row-between">
            <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
            <button class="btn btn-primary btn-sm" id="md-save-caller">${esc(t("save"))}</button>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "confirm_delete_caller") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong class="row">${ICONS.trash}<span>${esc(t("delete"))}</span></strong>
          <div class="muted">${esc(t("confirmDeleteCaller"))}</div>
          <div class="list-item"><span style="font-weight:600;">${esc(state.modal.name)}</span><span class="muted mono">${esc(state.modal.callerId)}</span></div>
          <div class="row-between">
            <button class="btn btn-sm" id="md-close">${esc(t("cancel"))}</button>
            <button class="btn btn-danger btn-sm" id="md-confirm-del">${esc(t("confirm"))}</button>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "snippet") {
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <strong>MCP Config (${esc(state.modal.label)})</strong>
          <div class="code-box">${esc(state.modal.text)}</div>
          <div class="row-between">
            <button class="btn btn-primary btn-sm" id="md-copy">${ICONS.copy}<span>${esc(t("copy"))}</span></button>
            <button class="btn btn-sm" id="md-close">${esc(t("close"))}</button>
          </div>
        </div>
      </div>`;
    }
    if (state.modal.kind === "add_app" || state.modal.kind === "add_deny_app") {
      const isDeny = state.modal.kind === "add_deny_app";
      return `<div class="modal-backdrop" data-close-modal="1">
        <div class="modal">
          <div class="row-between"><strong>${esc(t("pickAppTitle"))}</strong><button class="btn btn-sm" id="md-close">${esc(t("close"))}</button></div>
          <div style="display:flex;flex-direction:column;gap:6px;max-height:360px;overflow-y:auto;">
            ${state.installedApps.map((a) => `
              <div class="list-item">
                <div><div style="font-weight:600;">${esc(a.displayName)}</div><div class="muted mono">${esc(a.appId)}</div></div>
                ${a.deniedByPolicy
                  ? `<span class="badge badge-L4">${esc(t("denyLocked"))}</span>`
                  : `<button class="btn ${isDeny ? "btn-ghost-danger" : "btn-primary"} btn-sm" data-pick-app="${esc(a.appId)}" data-pick-name="${esc(a.displayName)}" data-pick-deny="${isDeny ? "1" : "0"}">${esc(isDeny ? t("block") : t("authorize"))}</button>`}
              </div>`).join("")}
          </div>
        </div>
      </div>`;
    }
    if (CS.renderShellModal) {
      const shHtml = CS.renderShellModal(state);
      if (shHtml) return shHtml;
    }
    return "";
  }


  CS.renderModal = renderModal;
})(window.CS = window.CS || {});
