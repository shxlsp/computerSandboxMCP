# AGENTS.md

Cross-platform instructions for AI agents working in `ComputerSandboxMCP` (desktop zero-trust MCP gateway: Rust + Tauri 2 + zero-build WebView UI).

## Architecture & File Map
- `crates/cs-core/src/`: config, `types/{policy,models,shell}.rs`, SQLite + `ArcSwap<PolicySnapshot>` `store/{schema,settings,access,callers,shell_rules,tests}.rs`, `snapshot.rs`, `crypto.rs`, `error.rs` (16 `ErrorCode`s).
- `crates/cs-audit/src/`: rolling JSONL (20MiB×10) SHA-256 chain `logger/{types,writer,reader}.rs`, `redact.rs`, `artifacts.rs`.
- `crates/cs-policy/src/`: L0–L4 gate + `SessionLease` + `ApprovalBroker` (`engine.rs`), shell AST classifier (`shell_ast.rs`), allowlist matching & request guard (`shell_allowlist.rs`).
- `crates/cs-sandbox/src/`: `fs_tools.rs`, `seatbelt.rs`, `exec.rs`, `egress_proxy.rs`.
- `crates/cs-actuator/src/`: `guard.rs` (self-protection & escape hotkeys), `platform/{macos_ax,macos_input,stub}.rs`.
- `crates/cs-web/src/`: background search (`web_search`) + SSRF/Tailnet-guarded `web_fetch`.
- `crates/cs-plugins/src/`: pluggable transport contract + `tailscale.rs`.
- `crates/cs-mcp/src/`: HTTP/Stdio (`server.rs`), 25 tool schemas (`tools.rs`), `service/{mod,admin,admin_shell,gate,dispatch,tools_fs,tools_shell,tools_shell_req,tools_gui_web}.rs`.
- `crates/cs-ctl/src/`: CLI (`serve`, `stdio`, `status`, `root`, `caller`, `app`, `audit`, `plugin`).
- `src-tauri/src/`: `lib.rs`, `state.rs`, `windows.rs` (On-Demand WebView + tray + capture exclusion), `commands/{core,admin,shell}.rs`.
- `ui/dist/` (**source code, no bundler — must stay tracked in Git**): `index.html`, `css/{base,layout,shell}.css`, `js/core/{icons,i18n-zh,i18n-en,ipc,components}.js`, `js/docs/agent-docs.js`, `js/views/{floating,pages-main,pages-shell,pages-extra,modals}.js`, `js/events.js`, `js/events-shell.js`, `js/main.js`.
- `docs/`: design specs `01`–`09`.

## Core Capabilities
- **25 MCP tools**: FS/workspace (10), shell & allowlist (4), GUI/apps (9), web (2).
- **HTTP stateless**: `POST /mcp` (`GET`→405, `DELETE`→close, `notifications/*`→202), Bearer auth only (ignore `mcp-session-id` for auth), Origin restricted to loopback/`*.ts.net`.
- **Persistence** (`~/Library/Application Support/ComputerSandboxMCP/state.db`): `callers` (incl. `shell_mode`), `shell_allowlist_rules`, `static_roots`, `app_permissions` (incl. unexpired TTL), `settings`, `custom_deny_*`, `approval_history` persist; `temp_roots`, `SessionLease`, `access_requests` (`wr_*`/`ar_*`/`sr_*`) are memory-only.
- **UI**: 4 windows (`main`, `popover`, `approval`, `hud`); 7 console tabs incl. `Agent 文档` (3 copyable tiers: lean prompt, integration, full usage).

## Hard Rules & Conventions
1. **File size ≤ 500 lines**: never let any `.rs`/`.js`/`.css`/`.html` exceed 500 lines. Split cleanly by domain layer before crossing the limit.
2. **Layered boundaries**: keep transport (`server.rs`/`commands/`), orchestration (`service/`), policy (`cs-policy`), execution (`cs-sandbox`/`cs-actuator`/`cs-web`), and persistence (`cs-core/store`) separate. Preserve public re-exports in `mod.rs`.
3. **Token-lean docs/prompts**: keep agent-facing docs and this file concise. Never duplicate `tools/list` schemas inside always-on prompt rules (`buildPromptRulesDoc`).
4. **Zero-build UI**: edit `ui/dist/` directly using `window.CS` namespace + explicit `<script>` order in `index.html`. Keep `zh-CN` & `en-US` i18n in sync, zero emoji, 1.6px wireframe SVG icons, dark/light-safe CSS vars.
5. **Security invariants**: never weaken L4 hard denies, self-protection, physical approval checks (`input_verified_physical`), Seatbelt fail-closed, or SSRF/Tailnet (`100.64.0.0/10`) blocks. Never commit `.db*`, `.jsonl`, `.env`, or tokens.
6. **Known runtime caveats** (keep docs honest until changed): `shell_exec` AST reads `command` first while executor reads `argv` first (always pass one); `capabilities` ignores unknown strings; `gui_open_app` needs macOS Bundle ID (`open -b`); `gui_ui_tree` reads frontmost display-0 only with no `element_id`; `gui_clipboard` is text-only; `web_fetch` is static HTML (no JS).

## Commands & Verification
- Rust tests: `cargo test --workspace`
- Tauri check/build: `cargo check --manifest-path src-tauri/Cargo.toml` / `cargo build --manifest-path src-tauri/Cargo.toml` (remember to rebuild debug binary when changing Rust or `ui/dist/`, since assets are embedded)
- JS syntax: `find ui/dist/js -name '*.js' -exec node --check {} +`
- Line gate: ensure no source file exceeds 500 lines before finishing.
