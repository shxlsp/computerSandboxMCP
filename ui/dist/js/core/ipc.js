(function (CS) {
  "use strict";

  const tauriCore = window.__TAURI__ && window.__TAURI__.core;
  const tauriEvent = window.__TAURI__ && window.__TAURI__.event;
  const params = new URLSearchParams(window.location.search);
  const VIEW = params.get("view") || "main";

  function invoke(cmd, args) {
    if (!tauriCore || typeof tauriCore.invoke !== "function") {
      return Promise.reject(new Error("Tauri IPC unavailable"));
    }
    return tauriCore.invoke(cmd, args || {});
  }

  function listen(name, handler) {
    if (tauriEvent && typeof tauriEvent.listen === "function") {
      return tauriEvent.listen(name, handler);
    }
    return Promise.resolve(() => {});
  }

  let curLocale = "zh-CN";
  function t(key) {
    return (CS.I18N[curLocale] && CS.I18N[curLocale][key]) || CS.I18N["zh-CN"][key] || key;
  }

  function applyTheme(theme) {
    if (!theme || theme === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", theme);
    }
  }

  function applySettingsMeta(s) {
    if (!s) return;
    if (s.locale === "en-US" || s.locale === "zh-CN") {
      curLocale = s.locale;
      document.documentElement.lang = curLocale;
    }
    if (s.theme) applyTheme(s.theme);
  }


  async function runAction(promise, okMsg) {
    try {
      const res = await promise;
      if (okMsg) showToast(okMsg);
      return res;
    } catch (err) {
      showToast(String(err));
      return undefined;
    }
  }

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function fmtBytes(n) {
    if (!n || n < 1024) return (n || 0) + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    try {
      return new Date(iso).toLocaleTimeString(curLocale, { hour12: false });
    } catch (_) {
      return String(iso);
    }
  }


  let toastTimer = null;
  function showToast(msg) {
    const old = document.querySelector(".toast");
    if (old) old.remove();
    const el = document.createElement("div");
    el.className = "toast";
    el.textContent = msg;
    document.body.appendChild(el);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.remove(), 2600);
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label || t("copied"));
      return true;
    } catch (_) {
      try {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.left = "-9999px";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        ta.remove();
        if (ok) {
          showToast(label || t("copied"));
          return true;
        }
      } catch (__) { /* ignore */ }
      showToast(t("copyFail"));
      return false;
    }
  }


  CS.invoke = invoke;
  CS.listen = listen;
  CS.t = t;
  CS.getLocale = () => curLocale;
  CS.applyTheme = applyTheme;
  CS.applySettingsMeta = applySettingsMeta;
  CS.runAction = runAction;
  CS.esc = esc;
  CS.fmtBytes = fmtBytes;
  CS.fmtTime = fmtTime;
  CS.showToast = showToast;
  CS.copyText = copyText;
})(window.CS = window.CS || {});
