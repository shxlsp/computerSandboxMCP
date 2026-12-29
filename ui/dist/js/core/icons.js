(function (CS) {
  "use strict";

  const ICONS = {
    logo: `<svg class="ico ico-lg" viewBox="0 0 24 24"><path d="M12 3l8 3.2v5.8c0 5-3.4 8.6-8 10-4.6-1.4-8-5-8-10V6.2L12 3z"/><path d="M9 12l2 2 4-4.5"/></svg>`,
    fishLogo: `<svg class="ico ico-lg" viewBox="0 0 24 24"><path d="M5 13.5c0-3.6 3.1-6.5 7.2-6.5 3.6 0 6.3 2.1 6.8 5.1.3 1.8-.9 3.9-2.8 4.9-1.7.9-3.9 1.2-6.2.8-1.4-.2-2.7-.8-3.6-1.8"/><path d="M5 13.5L2.4 11.4c-.3-.2-.7 0-.7.4v4.4c0 .4.4.6.7.4L5 14.5"/><path d="M10.5 14.5c.9.9 2.4 1.2 3.6.7"/><circle cx="15.2" cy="11.2" r="0.9" fill="currentColor" stroke="none"/><path d="M11 7c.5-1.4 1.8-2.4 3.2-2.2"/></svg>`,
    shield: `<svg class="ico" viewBox="0 0 24 24"><path d="M12 3l7.5 3v5.5c0 4.6-3.2 7.9-7.5 9.5-4.3-1.6-7.5-4.9-7.5-9.5V6L12 3z"/></svg>`,
    overview: `<svg class="ico" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>`,
    approvals: `<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-5"/></svg>`,
    permissions: `<svg class="ico" viewBox="0 0 24 24"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>`,
    audit: `<svg class="ico" viewBox="0 0 24 24"><path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/></svg>`,
    docs: `<svg class="ico" viewBox="0 0 24 24"><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H12v18H6.5A2.5 2.5 0 0 1 4 18.5z"/><path d="M20 5.5A2.5 2.5 0 0 0 17.5 3H12v18h5.5A2.5 2.5 0 0 0 20 18.5z"/></svg>`,
    plugins: `<svg class="ico" viewBox="0 0 24 24"><path d="M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0V8zM12 17v4"/></svg>`,
    settings: `<svg class="ico" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1-1.9 1.9-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21h-2.7v-.2a1.6 1.6 0 0 0-1-1.5 1.6 1.6 0 0 0-1.8.3l-.1.1-1.9-1.9.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3v-2.7h.2a1.6 1.6 0 0 0 1.5-1 1.6 1.6 0 0 0-.3-1.8l-.1-.1L6.2 5l.1.1a1.6 1.6 0 0 0 1.8.3 1.6 1.6 0 0 0 1-1.5V3h2.7v.2a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1L16.6 6l-.1.1a1.6 1.6 0 0 0-.3 1.8 1.6 1.6 0 0 0 1.5 1H21v2.7h-.2a1.6 1.6 0 0 0-1.4 1z"/></svg>`,
    stop: `<svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="7.86 2 16.14 2 22 7.86 22 16.14 16.14 22 7.86 22 2 16.14 2 7.86 7.86 2"/><rect x="9" y="9" width="6" height="6"/></svg>`,
    pause: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M8 5v14M16 5v14"/></svg>`,
    play: `<svg class="ico ico-sm" viewBox="0 0 24 24"><polygon points="6 4 20 12 6 20 6 4"/></svg>`,
    refresh: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/></svg>`,
    copy: `<svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a1.5 1.5 0 0 1-1.5-1.5V4.5A1.5 1.5 0 0 1 4 3h9a1.5 1.5 0 0 1 1.5 1.5V6"/></svg>`,
    eye: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M2 12s3.8-6.5 10-6.5S22 12 22 12s-3.8 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="2.8"/></svg>`,
    eyeOff: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M3 3l18 18"/><path d="M10.6 10.6A2.8 2.8 0 0 0 14 14"/><path d="M6.4 6.5C3.9 8.2 2 12 2 12s3.8 6.5 10 6.5c2 0 3.7-.6 5.2-1.5"/><path d="M14.5 5.8C19.2 6.8 22 12 22 12a16 16 0 0 1-2.4 3.4"/></svg>`,
    trash: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/></svg>`,
    edit: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M4 20h4l10.5-10.5a2 2 0 0 0-3-3L5 17v3z"/></svg>`,
    plus: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>`,
    check: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M5 12.5l4.2 4.2L19 7"/></svg>`,
    lock: `<svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="4.5" y="11" width="15" height="9.5" rx="2"/><path d="M8 11V7.5a4 4 0 0 1 8 0V11"/></svg>`,
    key: `<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="8" cy="12" r="3.5"/><path d="M11.5 12H21M18 12v3M15 12v2"/></svg>`,
    folder: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M3 6.5A1.5 1.5 0 0 1 4.5 5H9l2 2h8.5A1.5 1.5 0 0 1 21 8.5v9A1.5 1.5 0 0 1 19.5 19h-15A1.5 1.5 0 0 1 3 17.5v-11z"/></svg>`,
    rotate: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/></svg>`,
    help: `<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 0 1 4.9.8c0 1.7-2.4 2.1-2.4 3.7"/><circle cx="12" cy="17.2" r="0.6" fill="currentColor"/></svg>`,
    chevronDown: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M6 9l6 6 6-6"/></svg>`,
    terminal: `<svg class="ico ico-sm" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3.5 3L7 15M12.5 15H17"/></svg>`,
    globe: `<svg class="ico ico-sm" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>`,
    alert: `<svg class="ico ico-sm" viewBox="0 0 24 24"><path d="M12 3.5l9.5 16.5H2.5L12 3.5z"/><path d="M12 9.5v4.5M12 17h.01"/></svg>`,
  };

  const BG_WATERMARK = `<div class="bg-watermark" aria-hidden="true">
    <svg viewBox="0 0 260 260">
      <circle cx="132" cy="132" r="112" stroke-dasharray="3 8"/>
      <circle cx="132" cy="132" r="88"/>
      <circle cx="196" cy="72" r="6"/>
      <circle cx="212" cy="92" r="3.5"/>
      <path d="M70 138c0-32 28-56 66-56 32 0 56 18 60 44 2 16-8 34-25 43-15 8-35 11-56 7-13-2-24-7-33-16"/>
      <path d="M70 138l-24-18c-3-2-7 0-7 4v34c0 4 4 6 7 4l24-18"/>
      <path d="M116 82c4-12 16-20 28-18"/>
      <path d="M126 146c9 9 23 12 36 6"/>
      <path d="M108 144c-6 11-5 24 4 28 7 3 16-3 22-12"/>
      <circle cx="164" cy="119" r="3.2" fill="currentColor" stroke="none"/>
      <path d="M174 148l16 6.4v11.6c0 10-6.8 17.2-16 20-9.2-2.8-16-10-16-20v-11.6L174 148z"/>
      <path d="M168 166l4 4 8-9"/>
    </svg>
  </div>`;


  CS.ICONS = ICONS;
  CS.BG_WATERMARK = BG_WATERMARK;
})(window.CS = window.CS || {});
