(function (CS) {
  "use strict";
  const { ICONS, invoke, listen, t, applySettingsMeta, runAction, esc, fmtCountdown, riskBadge, renderDiff, renderTtlPills, defaultTtlForApproval, closeAllSelects, showToast, copyText } = CS;

  CS.initFloatingView = function initFloatingView(VIEW, root) {
  // Make BOTH <html> and <body> transparent for floating undecorated windows
  if (VIEW === "hud" || VIEW === "approval" || VIEW === "popover") {
    document.documentElement.classList.add("transparent-window");
    document.body.classList.add("transparent-window");
    // Play the popIn entry animation only on the first render of a floating window.
    // These views re-render via innerHTML (queue / HUD / overview updates); without this
    // every re-render replays the fade+slide and the window visibly flickers.
    const settleObs = new MutationObserver(() => {
      settleObs.disconnect();
      setTimeout(() => root.classList.add("entry-settled"), 250);
    });
    settleObs.observe(root, { childList: true });
  }

  // =========================================================================
  // VIEW 1: TOP CONTROL HUD CAPSULE (?view=hud)
  // =========================================================================
  if (VIEW === "hud") {
    let hud = { active: false, emergency: false, caller: "", appName: "", step: 0, maxSteps: 0, actionText: "" };

    function renderHud() {
      const cls = hud.emergency ? "hud-capsule emergency" : "hud-capsule";
      if (hud.emergency) {
        root.innerHTML = `<div class="hud-wrap"><div class="${cls}">
          ${ICONS.stop}
          <span>${esc(t("hudEmergency"))}</span>
          <button class="btn btn-sm" id="hud-reset">${esc(t("resume"))}</button>
        </div></div>`;
        const rb = document.getElementById("hud-reset");
        if (rb) rb.onclick = () => invoke("reset_emergency_stop").catch(() => {});
        return;
      }
      root.innerHTML = `<div class="hud-wrap"><div class="${cls}">
        <span class="dot dot-pulse"></span>
        <span><strong>${esc(hud.caller || "Agent")}</strong> ${esc(t("hudOperating"))} <strong>${esc(hud.appName || "App")}</strong></span>
        <span class="mono" style="opacity:0.85;">${hud.step}/${hud.maxSteps || "∞"}</span>
        <span class="muted truncate" style="max-width:130px;">${esc(hud.actionText || "")}</span>
        <button class="btn btn-danger btn-sm" id="hud-stop">${ICONS.stop}<span>${esc(t("emergencyShort"))}</span></button>
      </div></div>`;
      const sb = document.getElementById("hud-stop");
      if (sb) sb.onclick = () => invoke("trigger_emergency_stop", { reason: "hud_button" });
    }

    invoke("get_app_settings").then(applySettingsMeta).catch(() => {});
    invoke("get_overview").then((ov) => { applySettingsMeta(ov); hud = ov.hud || hud; renderHud(); }).catch(renderHud);
    listen("settings:changed", (e) => { applySettingsMeta(e.payload); renderHud(); });
    listen("hud:state_changed", (e) => { hud = e.payload || hud; renderHud(); });
    return true;
  }

  // =========================================================================
  // VIEW 2: FLOATING APPROVAL CARD (?view=approval)
  // =========================================================================
  if (VIEW === "approval") {
    let queue = [];
    let idx = 0;
    let cooldownUntil = 0;
    let chosenTtl = 1800;
    let lastApprovalId = null;
    const expiredRefreshedIds = new Set();

    async function loadQueue() {
      const prevIds = new Set(queue.map((x) => x.approvalId));
      queue = await invoke("list_pending_approvals").catch(() => []);
      if (queue.some((x) => !prevIds.has(x.approvalId))) {
        cooldownUntil = Date.now() + 300;
        setTimeout(renderCard, 310);
      }
      if (idx >= queue.length) idx = Math.max(0, queue.length - 1);
      renderCard();
    }

    async function decide(item, decision) {
      if (!item || Date.now() < cooldownUntil) return;
      await invoke("resolve_approval", {
        approvalId: item.approvalId,
        decision,
        leaseMinutes: decision === "allow_lease" ? 5 : null,
        leaseMaxSteps: decision === "allow_lease" ? 20 : null,
        ttlSeconds: decision === "approve_ttl" ? chosenTtl : null,
        inputVerifiedPhysical: true,
      }).catch((err) => showToast(String(err)));
      loadQueue();
    }

    function countdownText(item) {
      const cooling = Date.now() < cooldownUntil;
      return `${t("apLeft")} ${fmtCountdown(item.expiresAt)}${cooling ? ` · ${t("apCooldown")}` : ""}`;
    }

    function progressPct(item) {
      const totalSecs = Math.max(1, (new Date(item.expiresAt) - new Date(item.createdAt)) / 1000);
      const leftSecs = Math.max(0, (new Date(item.expiresAt) - Date.now()) / 1000);
      return Math.max(0, Math.min(100, (leftSecs / totalSecs) * 100));
    }

    // Per-second countdown: patch only the text + progress bar in place. A full
    // innerHTML re-render here replays the card animation (flicker), resets hover
    // state and can swallow a click whose mousedown/mouseup straddle the re-render.
    function tickCard() {
      const item = queue[idx];
      if (!item) return;
      const cd = document.getElementById("ap-countdown");
      if (cd) cd.textContent = countdownText(item);
      const bar = root.querySelector(".approval-card .progress > span");
      if (bar) bar.style.width = `${progressPct(item).toFixed(1)}%`;
      if (new Date(item.expiresAt).getTime() <= Date.now() && !expiredRefreshedIds.has(item.approvalId)) {
        expiredRefreshedIds.add(item.approvalId);
        loadQueue();
      }
    }

    function renderCard() {
      if (!queue.length) {
        root.innerHTML = `<div class="approval-card"><span class="muted">${esc(t("apEmpty"))}</span></div>`;
        return;
      }
      const item = queue[idx];
      if (item.approvalId !== lastApprovalId) {
        lastApprovalId = item.approvalId;
        chosenTtl = defaultTtlForApproval(item);
      }
      const cooling = Date.now() < cooldownUntil;
      const isTtl = item.kind === "workspace_access" || item.kind === "app_access" || item.kind === "shell_allowlist";
      const timeoutDeny = item.risk === "L4" || item.kind === "shell_allowlist" || (item.argsSanitized && item.argsSanitized.timeoutAutoDeny);
      const pct = progressPct(item);

      root.innerHTML = `<div class="approval-card ${esc(item.risk)}">
        <div class="row-between">
          <div class="row">${riskBadge(item.risk)} <strong>${esc(item.tool)}</strong>${timeoutDeny ? `<span class="timeout-deny-note">${ICONS.alert}<span>${esc(t("apTimeoutAutoDeny"))}</span></span>` : ""}</div>
          <div class="row">
            <span class="muted mono">${esc(item.callerId)}</span>
            ${queue.length > 1 ? `<button class="btn btn-sm" id="ap-prev">&lt;</button><span class="mono">${idx + 1}/${queue.length}</span><button class="btn btn-sm" id="ap-next">&gt;</button>` : ""}
          </div>
        </div>
        <div style="font-size:12px;font-weight:600;word-break:break-word;">${esc(item.summary)}</div>
        ${item.targetAppId ? `<div class="muted mono">${esc(item.targetAppName || "")} (${esc(item.targetAppId)})</div>` : ""}
        ${item.targetPath ? `<div class="muted mono">${esc(item.targetPath)}</div>` : ""}
        ${item.detailLines && item.detailLines.length ? `<div class="code-box">${item.detailLines.map(esc).join("\n")}</div>` : ""}
        ${item.diffPreview ? renderDiff(item.diffPreview) : ""}
        ${isTtl ? `<div class="row" style="gap:8px;"><span class="muted">TTL:</span>${renderTtlPills('data-ap-ttl-pill="1"', chosenTtl)}</div>` : ""}
        <div class="progress ${item.risk === "L3" || item.risk === "L4" ? "danger" : "warn"}"><span style="width:${pct.toFixed(1)}%"></span></div>
        <div class="row-between">
          <span class="muted mono" id="ap-countdown">${esc(countdownText(item))}</span>
          <div class="row">
            <button class="btn btn-ghost-danger btn-sm" id="ap-deny" ${cooling ? "disabled" : ""}>${esc(t("apDeny"))} (Esc)</button>
            ${isTtl
              ? `<button class="btn btn-safe btn-sm" id="ap-ttl-ok" ${cooling ? "disabled" : ""}>${esc(chosenTtl === 0 ? t("apApprovePermanent") : t("apApproveTtl"))}</button>`
              : `<button class="btn btn-safe btn-sm" id="ap-ok" ${cooling ? "disabled" : ""}>${esc(t("apAllowOnce"))} (↵)</button>`}
            ${item.allowLease ? `<button class="btn btn-primary btn-sm" id="ap-lease" ${cooling ? "disabled" : ""}>${esc(t("apAllowLease"))}</button>` : ""}
          </div>
        </div>
      </div>`;

      const prev = document.getElementById("ap-prev");
      const next = document.getElementById("ap-next");
      if (prev) prev.onclick = () => { idx = (idx - 1 + queue.length) % queue.length; renderCard(); };
      if (next) next.onclick = () => { idx = (idx + 1) % queue.length; renderCard(); };
      root.querySelectorAll("[data-ap-ttl-pill]").forEach((pill) => {
        pill.onclick = () => {
          chosenTtl = Number(pill.dataset.ttlVal);
          root.querySelectorAll("[data-ap-ttl-pill]").forEach((p) => {
            const act = p === pill;
            p.classList.toggle("active", act);
            p.setAttribute("aria-pressed", act ? "true" : "false");
          });
          const btn = document.getElementById("ap-ttl-ok");
          if (btn) btn.textContent = chosenTtl === 0 ? t("apApprovePermanent") : t("apApproveTtl");
        };
      });
      document.getElementById("ap-deny").onclick = () => decide(item, "deny");
      const ok = document.getElementById("ap-ok");
      if (ok) ok.onclick = () => decide(item, "allow_once");
      const ttlOk = document.getElementById("ap-ttl-ok");
      if (ttlOk) ttlOk.onclick = () => decide(item, "approve_ttl");
      const lease = document.getElementById("ap-lease");
      if (lease) lease.onclick = () => decide(item, "allow_lease");
    }

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && document.querySelector(".cs-select.open")) {
        closeAllSelects(null);
        return;
      }
      const item = queue[idx];
      if (!item) return;
      if (e.key === "Escape") decide(item, "deny");
      else if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && item.allowLease) decide(item, "allow_lease");
      else if (e.key === "Enter") decide(item, item.kind === "workspace_access" || item.kind === "app_access" || item.kind === "shell_allowlist" ? "approve_ttl" : "allow_once");
    });

    invoke("get_app_settings").then((s) => { applySettingsMeta(s); loadQueue(); }).catch(loadQueue);
    listen("settings:changed", (e) => { applySettingsMeta(e.payload); renderCard(); });
    listen("approval:created", loadQueue);
    listen("approval:resolved", loadQueue);
    setInterval(tickCard, 1000);
    return true;
  }

  // =========================================================================
  // VIEW 3: SYSTEM TRAY QUICK POPOVER (?view=popover)
  // =========================================================================
  if (VIEW === "popover") {
    let ov = null;
    let plugins = [];

    async function loadPopover() {
      [ov, plugins] = await Promise.all([
        invoke("get_overview").catch(() => null),
        invoke("list_plugins").catch(() => []),
      ]);
      if (ov) applySettingsMeta(ov);
      renderPopover();
    }

    function renderPopover() {
      if (!ov) { root.innerHTML = `<div class="popover"><span class="muted">Loading…</span></div>`; return; }
      const ts = plugins.find((p) => p.manifest.id === "tailscale");
      const tsReady = ts && ts.health && ts.health.state === "ready";
      const ep = tsReady ? ts.health.endpointUrl : `http://${ov.bindAddr}:${ov.port}/mcp`;

      root.innerHTML = `<div class="popover">
        <div style="display:flex;flex-direction:column;gap:10px;">
          <div class="row-between">
            <div class="row"><span class="dot ${ov.emergencyStopped ? "dot-err" : ov.paused ? "dot-off" : "dot-ok"}"></span><strong>${esc(t("appName"))}</strong></div>
            <div class="row">
              <button class="btn btn-sm" id="pop-pause">${ov.paused ? ICONS.play : ICONS.pause}<span>${esc(ov.paused ? t("resume") : t("pauseShort"))}</span></button>
              <button class="btn btn-danger btn-sm" id="pop-stop">${ICONS.stop}<span>${esc(t("emergencyShort"))}</span></button>
            </div>
          </div>
          <div class="card" style="padding:10px;gap:7px;">
            <div class="row-between"><span class="stat-label"><span class="dot dot-ok"></span>${esc(t("ovGateway"))}</span><span class="mono">${esc(ov.bindAddr)}:${ov.port}</span></div>
            <div class="row-between">
              <span class="stat-label"><span class="dot ${tsReady ? "dot-ok" : "dot-off"}"></span>Tailscale</span>
              <button class="btn btn-sm" id="pop-copy">${ICONS.copy}<span>${esc(t("popCopyUrl"))}</span></button>
            </div>
          </div>
          ${ov.trustedHostCallers && ov.trustedHostCallers.length ? `<div class="trusted-banner-mini">${ICONS.alert}<span class="truncate">${esc(t("shellModeTrusted"))}: ${esc(ov.trustedHostCallers.join(", "))}</span></div>` : ""}
          <div>
            <div class="stat-label" style="margin-bottom:6px;">${esc(t("popLeases"))} (${ov.activeLeases.length})</div>
            ${ov.activeLeases.length ? ov.activeLeases.slice(0, 2).map((l) => `
              <div class="list-item" style="margin-bottom:6px;">
                <div class="truncate">
                  <div style="font-weight:600;font-size:12px;">${esc(l.callerId)} → ${esc(l.appId)}</div>
                  <div class="muted mono">${fmtCountdown(l.expiresAt)} · ${l.maxSteps - l.remainingSteps}/${l.maxSteps}</div>
                </div>
                <button class="btn btn-ghost-danger btn-sm" data-kill-lease="${esc(l.leaseId)}">${esc(t("ovKillLease"))}</button>
              </div>`).join("") : `<div class="muted" style="font-size:11.5px;">${esc(t("popNoLeases"))}</div>`}
          </div>
          <div class="row-between">
            <span class="muted">${esc(t("popPending"))}: <strong>${ov.pendingApprovals}</strong></span>
            ${ov.emergencyStopped ? `<button class="btn btn-safe btn-sm" id="pop-reset">${esc(t("resetEmergency"))}</button>` : ""}
          </div>
          <div class="seg">
            ${[["strict", "modeStrict"], ["standard", "modeStandard"], ["relaxed", "modeRelaxed"]].map(([m, lbl]) =>
              `<button data-mode="${m}" class="${ov.permissionMode === m ? "active" : ""}">${esc(t(lbl))}</button>`
            ).join("")}
          </div>
        </div>
        <div class="row-between" style="border-top:1px solid var(--border);padding-top:9px;">
          <button class="btn btn-primary btn-sm" id="pop-open">${esc(t("popOpenConsole"))}</button>
          <button class="btn btn-sm" id="pop-quit">${esc(t("popQuit"))}</button>
        </div>
      </div>`;

      document.getElementById("pop-pause").onclick = async () => { await runAction(invoke("set_global_paused", { paused: !ov.paused })); loadPopover(); };
      document.getElementById("pop-stop").onclick = async () => { await runAction(invoke("trigger_emergency_stop", { reason: "popover" })); loadPopover(); };
      const reset = document.getElementById("pop-reset");
      if (reset) reset.onclick = async () => { await runAction(invoke("reset_emergency_stop")); loadPopover(); };
      document.getElementById("pop-copy").onclick = () => copyText(ep, t("copied"));
      document.getElementById("pop-open").onclick = () => runAction(invoke("open_console_window"));
      document.getElementById("pop-quit").onclick = () => runAction(invoke("quit_app"));
      root.querySelectorAll("[data-kill-lease]").forEach((el) => {
        el.onclick = async () => { await runAction(invoke("revoke_lease", { leaseId: el.dataset.killLease })); loadPopover(); };
      });
      root.querySelectorAll("[data-mode]").forEach((el) => {
        el.onclick = async () => { await runAction(invoke("set_permission_mode", { mode: el.dataset.mode })); loadPopover(); };
      });
    }

    listen("settings:changed", (e) => { applySettingsMeta(e.payload); loadPopover(); });
    listen("permission:revoked", loadPopover);
    listen("approval:created", loadPopover);
    listen("approval:resolved", loadPopover);
    listen("hud:state_changed", loadPopover);
    listen("plugin:status_changed", loadPopover);
    loadPopover();
    return true;
  }


    return false;
  };
})(window.CS = window.CS || {});
