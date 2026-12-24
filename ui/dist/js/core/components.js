(function (CS) {
  "use strict";
  const { ICONS, t, esc } = CS;

  function renderSelect(id, value, options, extraClass) {
    const cur = options.find((o) => String(o.value) === String(value)) || options[0] || { value: "", label: "" };
    return `<div class="cs-select ${extraClass || ""}" data-cs-select="${esc(id)}" data-value="${esc(cur.value)}">
      <input type="hidden" id="${esc(id)}" value="${esc(cur.value)}" />
      <button type="button" class="cs-select-trigger" aria-haspopup="listbox" aria-expanded="false">
        <span class="cs-select-label truncate">${esc(cur.label)}</span>
        <span class="cs-select-chevron">${ICONS.chevronDown}</span>
      </button>
      <div class="cs-select-menu" role="listbox">
        ${options.map((o) => {
          const active = String(o.value) === String(cur.value);
          return `<button type="button" role="option" aria-selected="${active}" class="cs-select-option ${active ? "active" : ""}" data-opt-value="${esc(o.value)}">
            <span class="truncate">${esc(o.label)}</span>
            <span class="cs-select-check">${active ? ICONS.check : ""}</span>
          </button>`;
        }).join("")}
      </div>
    </div>`;
  }

  function closeAllSelects(except) {
    document.querySelectorAll(".cs-select.open").forEach((el) => {
      if (el === except) return;
      el.classList.remove("open", "open-up");
      const trig = el.querySelector(".cs-select-trigger");
      if (trig) trig.setAttribute("aria-expanded", "false");
    });
  }

  function bindCustomSelects(container, handlers) {
    container.querySelectorAll(".cs-select").forEach((wrap) => {
      const id = wrap.dataset.csSelect;
      const hidden = wrap.querySelector('input[type="hidden"]');
      const trig = wrap.querySelector(".cs-select-trigger");
      const labelEl = wrap.querySelector(".cs-select-label");
      const opts = Array.from(wrap.querySelectorAll(".cs-select-option"));
      let focusIdx = opts.findIndex((o) => o.classList.contains("active"));

      const setOpen = (open) => {
        closeAllSelects(open ? wrap : null);
        wrap.classList.toggle("open", open);
        trig.setAttribute("aria-expanded", open ? "true" : "false");
        if (open) {
          const rect = trig.getBoundingClientRect();
          const spaceBelow = Math.max(0, window.innerHeight - rect.bottom - 12);
          const spaceAbove = Math.max(0, rect.top - 12);
          const estH = Math.min(240, opts.length * 36 + 12);
          const openUp = spaceBelow < estH && spaceAbove > spaceBelow;
          wrap.classList.toggle("open-up", openUp);
          const menu = wrap.querySelector(".cs-select-menu");
          if (menu) menu.style.maxHeight = `${Math.max(88, Math.min(240, openUp ? spaceAbove : spaceBelow))}px`;
          focusIdx = Math.max(0, opts.findIndex((o) => o.classList.contains("active")));
          opts.forEach((o, i) => o.classList.toggle("focused", i === focusIdx));
        } else {
          wrap.classList.remove("open-up");
          const menu = wrap.querySelector(".cs-select-menu");
          if (menu) menu.style.maxHeight = "";
        }
      };

      const pick = (opt) => {
        const val = opt.dataset.optValue;
        const text = opt.querySelector("span").textContent;
        hidden.value = val;
        wrap.dataset.value = val;
        labelEl.textContent = text;
        opts.forEach((o) => {
          const isAct = o === opt;
          o.classList.toggle("active", isAct);
          o.setAttribute("aria-selected", isAct ? "true" : "false");
          o.querySelector(".cs-select-check").innerHTML = isAct ? ICONS.check : "";
        });
        setOpen(false);
        if (handlers && typeof handlers[id] === "function") handlers[id](val);
      };

      trig.onclick = (e) => {
        e.stopPropagation();
        setOpen(!wrap.classList.contains("open"));
      };
      trig.onkeydown = (e) => {
        if (e.key === "ArrowDown") {
          e.preventDefault();
          if (!wrap.classList.contains("open")) { setOpen(true); return; }
          focusIdx = (focusIdx + 1) % opts.length;
          opts.forEach((o, i) => o.classList.toggle("focused", i === focusIdx));
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          if (!wrap.classList.contains("open")) { setOpen(true); return; }
          focusIdx = (focusIdx - 1 + opts.length) % opts.length;
          opts.forEach((o, i) => o.classList.toggle("focused", i === focusIdx));
        } else if (e.key === "Enter" || e.key === " ") {
          if (wrap.classList.contains("open") && opts[focusIdx]) {
            e.preventDefault();
            pick(opts[focusIdx]);
          } else if (e.key === " ") {
            e.preventDefault();
            setOpen(true);
          }
        } else if (e.key === "Escape" && wrap.classList.contains("open")) {
          e.preventDefault();
          e.stopPropagation();
          setOpen(false);
        }
      };
      opts.forEach((opt) => {
        opt.onclick = (e) => {
          e.stopPropagation();
          pick(opt);
        };
      });
    });
  }

  document.addEventListener("click", (e) => {
    if (!e.target.closest(".cs-select")) closeAllSelects(null);
  });


  function ttlOptions() {
    return [
      { value: "1800", label: "30m" },
      { value: "7200", label: "2h" },
      { value: "86400", label: "24h" },
      { value: "604800", label: "7d" },
      { value: "0", label: t("permanent") },
    ];
  }

  function defaultTtlForApproval(item) {
    return item && item.argsSanitized && item.argsSanitized.permanent === true ? 0 : 1800;
  }

  function renderTtlPills(groupAttr, selectedVal) {
    const sel = String(selectedVal);
    return `<div class="ttl-pills" role="group" aria-label="TTL">${ttlOptions().map((o) => {
      const act = o.value === sel;
      const perm = o.value === "0";
      return `<button type="button" class="ttl-pill${perm ? " perm" : ""}${act ? " active" : ""}" ${groupAttr} data-ttl-val="${o.value}" aria-pressed="${act}">${esc(o.label)}</button>`;
    }).join("")}</div>`;
  }

  function fmtCountdown(iso) {
    if (!iso) return "";
    const diff = Math.max(0, Math.floor((new Date(iso).getTime() - Date.now()) / 1000));
    const m = Math.floor(diff / 60);
    const s = diff % 60;
    return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
  }

  function riskBadge(r) {
    return `<span class="badge badge-${esc(r)}">${esc(r)}</span>`;
  }

  function renderDiff(diff) {
    if (!diff) return "";
    const lines = diff.split("\n").map((line) => {
      if (line.startsWith("+") && !line.startsWith("+++")) return `<div class="diff-add">${esc(line)}</div>`;
      if (line.startsWith("-") && !line.startsWith("---")) return `<div class="diff-del">${esc(line)}</div>`;
      return `<div>${esc(line)}</div>`;
    });
    return `<div class="code-box">${lines.join("")}</div>`;
  }


  CS.renderSelect = renderSelect;
  CS.closeAllSelects = closeAllSelects;
  CS.bindCustomSelects = bindCustomSelects;
  CS.ttlOptions = ttlOptions;
  CS.defaultTtlForApproval = defaultTtlForApproval;
  CS.renderTtlPills = renderTtlPills;
  CS.fmtCountdown = fmtCountdown;
  CS.riskBadge = riskBadge;
  CS.renderDiff = renderDiff;
})(window.CS = window.CS || {});
