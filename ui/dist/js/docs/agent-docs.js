(function (CS) {
  "use strict";

  CS.getMcpEndpoint = function getMcpEndpoint(state) {
    const ts = state.plugins.find((p) => p.manifest && p.manifest.id === "tailscale");
    if (ts && ts.health && ts.health.state === "ready" && ts.health.endpointUrl) {
      return ts.health.endpointUrl;
    }
    if (state.overview) return `http://${state.overview.bindAddr}:${state.overview.port}/mcp`;
    return "http://127.0.0.1:8931/mcp";
  };

  CS.buildIntegrationDoc = function buildIntegrationDoc(state, endpoint, locale) {
    const ov = state.overview || {};
    const st = state.settings || {};
    const perm = ov.permissionMode || "standard";
    const appMode = ov.appAccessMode || "allowlist";
    const ver = ov.version || "0.1.0";
    const apTo = st.approvalTimeoutSecs || 120;
    const delTo = st.deletionConfirmTimeoutSecs || 180;
    const recTo = Math.max(apTo, delTo) + 30;
    const cfgJson = JSON.stringify({
      mcpServers: {
        "computer-sandbox": {
          url: endpoint,
          headers: { Authorization: "Bearer <TOKEN>" }
        }
      }
    });

    if (locale === "en-US") {
      return [
        `# ComputerSandboxMCP Integration`,
        `Server \`computer-sandbox-mcp\` v${ver} | MCP JSON-RPC 2.0 \`2025-06-18\` (also \`2025-11-25\`,\`2025-03-26\`) | defaults: \`mode=${perm}\`, \`app=${appMode}\`.`,
        ``,
        `## Transport & Auth`,
        `- HTTP: \`POST ${endpoint}\` (\`GET\`→405, \`DELETE\`→close, \`notifications/*\`→202). Omit \`Origin\` (non-browser; only localhost/127.0.0.1/[::1]/\`*.ts.net\` allowed, else 403).`,
        `- Header: \`Authorization: Bearer <TOKEN>\` (bad/missing/frozen/revoked→401 \`AUTH_INVALID\`). Never pass token into \`shell_exec\`.`,
        `- Stdio: \`cs-ctl stdio --caller <caller_id>\` (same policy/audit).`,
        `- Client config: \`${cfgJson}\` (Muse: \`{"type":"streamable-http","url":"${endpoint}","auth":{"type":"bearer","token_env":"CSMCP_TOKEN"}}\`).`,
        `- Timeout: set \`tools/call\` HTTP timeout ≥ \`${recTo}s\` (approval waits default \`${apTo}s\`, delete \`${delTo}s\`).`,
        `- Handshake: \`initialize\` → \`notifications/initialized\` (202) → \`tools/list\` (25 tools) → \`workspace_list_roots\` / \`app_list_authorized\`.`,
        `- Response: \`result:{content,isError}\`. On \`isError:true\`, \`content[0].text\` is JSON \`{"error_code","message"}\`. \`gui_screenshot\` returns \`text\` metadata + \`image/jpeg\` base64 (decode to file in CLI wrappers).`,
        ``,
        `## Session & Persistence (Stateless HTTP)`,
        `New HTTP session per call is fine; auth uses Bearer token, not \`mcp-session-id\`. DB: \`~/Library/Application Support/ComputerSandboxMCP/state.db\`.`,
        `| Item | Scope | Store | Restart |`,
        `|---|---|---|---|`,
        `| \`callers\`/\`token\` | \`token_sha256\`→\`caller_id\` | SQLite | Yes (rotate keeps \`caller_id\`) |`,
        `| \`static_roots\` | Global | SQLite | Yes |`,
        `| \`temp_roots\` | Global | Memory | No |`,
        `| \`app_permissions\` | Global | SQLite | Yes (unexpired TTL kept) |`,
        `| \`SessionLease\` | \`(caller_id,app_id)\` | Memory | No (survives token rotate) |`,
        `| \`wr_*\`/\`ar_*\` poll map | \`request_id\` | Memory | No (old ID→\`NOT_FOUND\`; approved grants kept) |`,
        ``,
        `## Error Codes (16)`,
        `Approval waits are **sync-blocking** (not errors); only \`*_request_access\` return async \`pending\`.`,
        `- **Stop (no retry)**: \`POLICY_HARD_DENY\`, \`SELF_PROTECTED\`, \`APPROVAL_DENIED\`, \`PERMISSION_REVOKED\`, \`EMERGENCY_STOPPED\`, \`SANDBOX_UNAVAILABLE\`, \`AUTH_INVALID\`, \`PLUGIN_ERROR\`.`,
        `- **Grant first**: \`ROOT_OUT_OF_BOUNDS\`→\`workspace_request_access\`+poll; \`APP_NOT_AUTHORIZED\`→\`app_request_access\`+poll.`,
        `- **Conditional retry**: \`INVALID_ARGUMENTS\` (fix args); \`APPROVAL_TIMEOUT\` (only if user asks); \`QUEUE_TIMEOUT\` (1x backoff); \`NOT_FOUND\` (verify path/id); \`IO_ERROR\`/\`INTERNAL\` (read 1x; write/GUI inspect state first).`,
      ].join("\n");
    }

    return [
      `# ComputerSandboxMCP 集成说明`,
      `服务 \`computer-sandbox-mcp\` v${ver} | MCP JSON-RPC 2.0 \`2025-06-18\`（兼容 \`2025-11-25\`/\`2025-03-26\`） | 默认：\`mode=${perm}\`, \`app=${appMode}\`。`,
      ``,
      `## 传输与鉴权`,
      `- HTTP：\`POST ${endpoint}\`（\`GET\`→405，\`DELETE\`→关会话，\`notifications/*\`→202）。非浏览器勿传 \`Origin\`（仅放行 localhost/127.0.0.1/[::1]/\`*.ts.net\`，否则 403）。`,
      `- 鉴权：\`Authorization: Bearer <TOKEN>\`（缺失/失效/冻结/吊销→401 \`AUTH_INVALID\`）。禁将 Token 传入 \`shell_exec\`。`,
      `- Stdio：\`cs-ctl stdio --caller <caller_id>\`（共用策略/审计）。`,
      `- 配置：\`${cfgJson}\`（Muse：\`{"type":"streamable-http","url":"${endpoint}","auth":{"type":"bearer","token_env":"CSMCP_TOKEN"}}\`）。`,
      `- 超时：\`tools/call\` 超时≥\`${recTo}s\`（常规审批默认 \`${apTo}s\`，删除 \`${delTo}s\`）。`,
      `- 握手：\`initialize\` → \`notifications/initialized\`(202) → \`tools/list\`(25 工具) → \`workspace_list_roots\` / \`app_list_authorized\`。`,
      `- 响应：\`result:{content,isError}\`；\`isError:true\` 时 \`content[0].text\` 为 \`{"error_code","message"}\`。\`gui_screenshot\` 含 \`text\` 元数据 + \`image/jpeg\` base64（CLI 封装建议落盘传路径）。`,
      ``,
      `## 会话与持久化（HTTP 无状态）`,
      `每次调用新会话即可；鉴权只看 Bearer Token，不依赖 \`mcp-session-id\`。DB：\`~/Library/Application Support/ComputerSandboxMCP/state.db\`。`,
      `| 状态 | 归属 | 存储 | 重启保留 |`,
      `|---|---|---|---|`,
      `| \`callers\`/\`token\` | \`token_sha256\`→\`caller_id\` | SQLite | 是（轮换保留 \`caller_id\`） |`,
      `| \`static_roots\` | 全局 | SQLite | 是 |`,
      `| \`temp_roots\` | 全局 | 内存 | 否 |`,
      `| \`app_permissions\` | 全局 | SQLite | 是（未过期 TTL 保留） |`,
      `| \`SessionLease\` | \`(caller_id,app_id)\` | 内存 | 否（轮换 Token 不影响） |`,
      `| \`wr_*\`/\`ar_*\` 查询表 | \`request_id\` | 内存 | 否（旧 ID→\`NOT_FOUND\`，已批授权仍在 DB） |`,
      ``,
      `## 错误码（16 个）`,
      `等待审批是**同步阻塞**（非错误码）；仅 \`*_request_access\` 异步返回 \`pending\`。`,
      `- **硬停禁重试**：\`POLICY_HARD_DENY\`、\`SELF_PROTECTED\`、\`APPROVAL_DENIED\`、\`PERMISSION_REVOKED\`、\`EMERGENCY_STOPPED\`、\`SANDBOX_UNAVAILABLE\`、\`AUTH_INVALID\`、\`PLUGIN_ERROR\`。`,
      `- **先申请授权**：\`ROOT_OUT_OF_BOUNDS\`→\`workspace_request_access\`+轮询；\`APP_NOT_AUTHORIZED\`→\`app_request_access\`+轮询。`,
      `- **条件重试**：\`INVALID_ARGUMENTS\`（改参后）；\`APPROVAL_TIMEOUT\`（需用户要求）；\`QUEUE_TIMEOUT\`（退避 1 次）；\`NOT_FOUND\`（先核实路径/ID）；\`IO_ERROR\`/\`INTERNAL\`（读可 1 次，写/GUI 先查状态）。`,
    ].join("\n");
  };

  CS.buildUsageDoc = function buildUsageDoc(locale) {
    if (locale === "en-US") {
      return [
        `# ComputerSandboxMCP Tool Usage (25 Tools)`,
        `Stay inside authorized roots & apps. Never target self, secrets, or bypass denials.`,
        ``,
        `## Risk & Policy`,
        `| Tier | Scope | strict | standard | relaxed |`,
        `|---|---|---|---|---|`,
        `| L0 | Read fs, \`*_list_*\`, \`ui_tree\`, \`web_search\`, ro \`git\`/\`ls\` | Confirm | Auto | Auto |`,
        `| L1 | \`fs_edit\`, new \`fs_write\`, local build/test, \`web_fetch\` | Confirm | Delay | Auto |`,
        `| L2 | GUI write/shot/clip/open, net \`shell_exec\` | Confirm | Confirm (lease ok) | Delay |`,
        `| L3 | \`fs_delete\`, overwrite \`fs_write\`, \`*_request_access\`, \`rm\`, \`git reset/rebase/clean\`, unclassified cmd | **Force** | **Force** | **Force** |`,
        `| L4 | Deny paths/apps/hotkeys, \`sudo/dd/mkfs/launchctl\`, \`curl\\|sh\`, \`git push -f\` | **Deny** | **Deny** | **Deny** |`,
        `- Deny R: \`~/.ssh ~/.aws ~/.gnupg ~/.kube ~/.azure ~/.docker ~/.netrc ~/.git-credentials ~/Library/Keychains\`.`,
        `- Deny W: \`~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons <root>/.git/hooks <root>/.git/config\`.`,
        `- Deny apps: self, terminals, password vaults, System Settings, Activity Monitor, launchers, script editors.`,
        `- Deny hotkeys: \`cmd+space cmd+tab alt+tab cmd+alt+esc cmd+q alt+f4 ctrl+alt+del win/super\`.`,
        ``,
        `## Filesystem & Workspace (10)`,
        `- \`fs_list(path,depth?=1..3,limit?=200)\` L0 | \`fs_glob(pattern,cwd?,limit?=200)\` L0 | \`fs_grep(pattern,path,include?,max_matches?=100)\` L0 | \`fs_read(path,start_line?,end_line?,max_bytes?=65536)\` L0.`,
        `- \`fs_edit(path,edits:[{old_text,new_text}],dry_run?)\` L1(dry=L0): \`replacen(...,1)\` (**first match only**—make \`old_text\` unique), 80-line diff preview, atomic temp+rename. **On timeout do NOT blind-retry**: call \`fs_read\` first (avoid double insert if \`new_text\` contains \`old_text\`).`,
        `- \`fs_write(path,content,create_dirs?,overwrite?)\` L1(new)/L3(overwrite): overwrite needs \`overwrite:true\`, backs up old copy to Trash. On timeout verify via \`fs_read\`.`,
        `- \`fs_delete(paths[],recursive?)\` L3 always: cannot delete root; default max 500 files/1GiB; Trash or permanent per local settings.`,
        `- \`workspace_list_roots()\` L0 | \`workspace_request_access(path,reason,ttl_seconds?=86400,permanent?)\` L3 async→\`{request_id,status:"pending"}\` | \`workspace_get_access_request(request_id)\` L0.`,
        ``,
        `## Shell (4)`,
        `- \`shell_exec(argv? | command?,cwd?,tier?:"readonly"|"workspace_write"|"network_write",timeout_seconds?=60)\` — follows caller \`shell_mode\` (\`sandboxed\` with optional SQLite allowlist, or \`trusted_host\` keeping \`SELF_PROTECTED\` + L4 confirm timeout-deny + audit).`,
        `- \`shell_list_allowlist()\` L0 | \`shell_request_allowlist(reason,cwd,program,argv_prefix?,argv_next_enum?,allow_extra_args?,extra_read_paths?,allow_keychain_read?,network_mode?,allowed_domains?,allow_rfc1918?,require_clean_git_files?,ttl_seconds?,permanent?)\` L3 async (sandboxed only, timeout auto-deny) | \`shell_get_allowlist_request(request_id)\` L0.`,
        `  - **Pass \`argv\` OR \`command\`, never both** (AST reads \`command\` first; executor reads \`argv\` first).`,
        `  - AST splits unquoted \`| ; && || \\n\`, strips leading \`VAR=VALUE\`, takes max risk/tier. Unclassified cmd→L3; L4 blocks sensitive substrings/sudo/root-rm/\`curl|sh\`/\`git push -f\`; L2=net cmds/pkg installs/\`git pull|push|fetch|clone\`; L1=fs mutations/\`>\`/builds; L0=ro inspect/git.`,
        `  - \`cwd\`: must exist inside \`effective_roots\` (default: 1st root). \`tier\`: narrow-only (never escalates).`,
        `  - **No \`env\` param**: strips \`CSMCP_TOKEN\`/\`MAC_TERMINAL_TOKEN\`; \`network_write\` injects \`HTTP(S)_PROXY\` allowlist (\`github.com\`, npm, pypi, crates.io). Inline \`VAR=v cmd\` in \`command\`. Output tails: 64KiB each; timeout \`1..3600s\`.`,
        ``,
        `## GUI (9) & Web (2)`,
        `- \`app_list_authorized()\` L0 | \`app_request_access(app_id,capabilities[],reason,ttl_minutes?=30,permanent?)\` L3 async | \`app_get_access_request(request_id)\` L0.`,
        `  - \`app_id\`: **use macOS Bundle ID** (e.g. \`com.tencent.xinWeChat\`); \`gui_open_app\` runs \`open -b\`.`,
        `  - \`capabilities\`: \`observe\`(\`can_observe|ui_tree|screenshot\`), \`input\`(\`can_input|mouse|keyboard\`), \`clipboard\`, \`launch\`(\`open\`), \`all|*\`. Unknown values are **silently ignored**.`,
        `- \`gui_open_app(app_id)\` L2.`,
        `- \`gui_ui_tree(app_id?,max_nodes?=10..120)\` L0: reads **frontmost** \`AXFocusedWindow\` (depth≤6, ≤40 children/node, secure fields masked, **display 0 only**). Output \`elements:[{r,t,x,y,v?}]\`—**no \`element_id\`**, pass center \`(x,y)\` to \`gui_mouse\`.`,
        `- \`gui_screenshot(mode?,app_id?,display_index?=0)\` L2: full-display JPEG (≤1280px, q72), self redacted.`,
        `- \`gui_mouse(action,x,y,to_x?,to_y?,delta?=3,display_index?=0,expected_app_id?)\` L2(lease): \`move|click|double_click|right_click|drag|scroll\`. Coords \`0..1000\` = top-left→bottom-right of **logical display** (not 1280px). Always pass \`expected_app_id\`.`,
        `- \`gui_keyboard(action:"type"|"hotkey",text?,keys?,expected_app_id?)\` L2(lease): keys \`cmd/shift/ctrl/alt\` + \`a-z 0-9 enter tab space backspace esc left/right/up/down\`.`,
        `- \`gui_clipboard(action:"read"|"write",text?)\` L2: **text only**.`,
        `- \`web_search(query,limit?=1..20)\` L0 | \`web_fetch(url,render_js?)\` L1: static public HTTP(S) only (no JS browser), blocks localhost/\`*.local\`/\`*.internal\`/private/\`100.64.0.0/10\` on all ≤5 redirects, ≤12KB text.`,
        ``,
        `## Flows`,
        `- Code: \`workspace_list_roots\`→\`fs_glob/grep\`→\`fs_read\`→\`fs_edit(dry_run:true)\`→\`fs_edit\`→\`shell_exec\`.`,
        `- GUI: \`app_list_authorized\`→\`gui_open_app\`→\`gui_ui_tree\` (or \`gui_screenshot\`)→\`gui_mouse/keyboard(expected_app_id)\`→verify.`,
      ].join("\n");
    }

    return [
      `# ComputerSandboxMCP 工具使用说明（25 工具）`,
      `仅在已授权目录与 App 内操作；禁探凭据、禁控本应用、禁绕过拦截。`,
      ``,
      `## 风险与策略`,
      `| 等级 | 范围 | strict | standard | relaxed |`,
      `|---|---|---|---|---|`,
      `| L0 | 只读文件、\`*_list_*\`、\`ui_tree\`、\`web_search\`、只读 \`git\`/\`ls\` | 确认 | 自动 | 自动 |`,
      `| L1 | \`fs_edit\`、新建 \`fs_write\`、本地构建/测试、\`web_fetch\` | 确认 | 延迟 | 自动 |`,
      `| L2 | GUI 操控/截屏/剪贴板/拉起、联网 \`shell_exec\` | 确认 | 确认(可租约) | 延迟 |`,
      `| L3 | \`fs_delete\`、覆写 \`fs_write\`、\`*_request_access\`、\`rm\`、\`git reset/rebase/clean\`、未分类命令 | **强确认** | **强确认** | **强确认** |`,
      `| L4 | 禁读/写路径、禁控 App/热键、\`sudo/dd/mkfs/launchctl\`、\`curl\\|sh\`、\`git push -f\` | **硬拒** | **硬拒** | **硬拒** |`,
      `- 禁读：\`~/.ssh ~/.aws ~/.gnupg ~/.kube ~/.azure ~/.docker ~/.netrc ~/.git-credentials ~/Library/Keychains\`。`,
      `- 禁写：\`~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons <root>/.git/hooks <root>/.git/config\`。`,
      `- 禁控：本应用、终端类、密码库、系统设置、活动监视器、启动器、脚本编辑器。`,
      `- 禁热键：\`cmd+space cmd+tab alt+tab cmd+alt+esc cmd+q alt+f4 ctrl+alt+del win/super\`。`,
      ``,
      `## 文件与工作区（10）`,
      `- \`fs_list(path,depth?=1..3,limit?=200)\` L0 | \`fs_glob(pattern,cwd?,limit?=200)\` L0 | \`fs_grep(pattern,path,include?,max_matches?=100)\` L0 | \`fs_read(path,start_line?,end_line?,max_bytes?=65536)\` L0。`,
      `- \`fs_edit(path,edits:[{old_text,new_text}],dry_run?)\` L1(dry=L0)：\`replacen(...,1)\`（**仅替首次匹配**，\`old_text\` 需唯一），最多 80 行 Diff，临时文件+原子 \`rename\`。**超时禁盲重试**：先 \`fs_read\` 确认（防 \`new_text\` 含 \`old_text\` 导致重复替换）。`,
      `- \`fs_write(path,content,create_dirs?,overwrite?)\` 新建 L1/覆写 L3：覆写须 \`overwrite:true\` 且先备份回收站；超时先 \`fs_read\` 核实。`,
      `- \`fs_delete(paths[],recursive?)\` 始终 L3：禁删 root；默认上限 500 文件/1GiB；按设置移入回收站或永删。`,
      `- \`workspace_list_roots()\` L0 | \`workspace_request_access(path,reason,ttl_seconds?=86400,permanent?)\` L3 异步→\`{request_id,status:"pending"}\` | \`workspace_get_access_request(request_id)\` L0。`,
      ``,
      `## 命令沙箱与白名单（4）`,
      `- \`shell_exec(argv? | command?,cwd?,tier?:"readonly"|"workspace_write"|"network_write",timeout_seconds?=60)\` — 按 Caller \`shell_mode\` 分流（\`sandboxed\` 支持 SQLite 白名单；\`trusted_host\` 放开但保留 \`SELF_PROTECTED\`、L4 确认超时拒绝与全量审计）。`,
      `- \`shell_list_allowlist()\` L0 | \`shell_request_allowlist(reason,cwd,program,argv_prefix?,argv_next_enum?,allow_extra_args?,extra_read_paths?,allow_keychain_read?,network_mode?,allowed_domains?,allow_rfc1918?,require_clean_git_files?,ttl_seconds?,permanent?)\` L3 异步（仅受限模式，超时自动拒绝）| \`shell_get_allowlist_request(request_id)\` L0。`,
      `  - **\`argv\` 与 \`command\` 二选一，勿同传**（AST 优先读 \`command\`，执行器优先读 \`argv\`）。`,
      `  - AST 按引号外 \`| ; && || \\n\` 切段并剥前导 \`VAR=VALUE\`，取最高等级：未分类→L3；敏感子串/sudo/删根/\`curl|sh\`/\`git push -f\`→L4；联网/装包/\`git pull|push|fetch|clone\`→L2；文件修改/\`>\`/构建→L1；只读→L0。`,
      `  - \`cwd\`：须已存在且在 \`effective_roots\` 内（默认首个 root）。\`tier\` 仅可降权不可提权。`,
      `  - **无 \`env\` 参数**：剔除 \`CSMCP_TOKEN\`/\`MAC_TERMINAL_TOKEN\`；\`network_write\` 自动注 \`HTTP(S)_PROXY\` 白名单（\`github.com\`/npm/pypi/crates.io）。临时变量写 \`command\` 前缀 \`VAR=v cmd\`。stdout/stderr 各留末尾 64KiB；超时 \`1..3600s\`。`,
      ``,
      `## GUI（9）与网页（2）`,
      `- \`app_list_authorized()\` L0 | \`app_request_access(app_id,capabilities[],reason,ttl_minutes?=30,permanent?)\` L3 异步 | \`app_get_access_request(request_id)\` L0。`,
      `  - \`app_id\`：**传 macOS Bundle ID**（如 \`com.tencent.xinWeChat\`），\`gui_open_app\` 调 \`open -b\`。`,
      `  - \`capabilities\`：\`observe\`(\`can_observe|ui_tree|screenshot\`)、\`input\`(\`can_input|mouse|keyboard\`)、\`clipboard\`、\`launch\`(\`open\`)、\`all|*\`；未知值**静默忽略**。`,
      `- \`gui_open_app(app_id)\` L2。`,
      `- \`gui_ui_tree(app_id?,max_nodes?=10..120)\` L0：读**前台** \`AXFocusedWindow\`（深度≤6、单层≤40、屏蔽密码框、**固定 0 号主屏**）。返回 \`elements:[{r,t,x,y,v?}]\`，**无 \`element_id\`**，直接取中心 \`(x,y)\` 传 \`gui_mouse\`。`,
      `- \`gui_screenshot(mode?,app_id?,display_index?=0)\` L2：全屏 JPEG(≤1280px,q72)，涂黑自保区。`,
      `- \`gui_mouse(action,x,y,to_x?,to_y?,delta?=3,display_index?=0,expected_app_id?)\` L2(可租约)：\`move|click|double_click|right_click|drag|scroll\`。\`0..1000\` 原点左上，按**逻辑分辨率**缩放（非 1280px）。务必传 \`expected_app_id\`。`,
      `- \`gui_keyboard(action:"type"|"hotkey",text?,keys?,expected_app_id?)\` L2(可租约)：支持 \`cmd/shift/ctrl/alt\` + \`a-z 0-9 enter tab space backspace esc left/right/up/down\`。`,
      `- \`gui_clipboard(action:"read"|"write",text?)\` L2：仅纯**文本**。`,
      `- \`web_search(query,limit?=1..20)\` L0 | \`web_fetch(url,render_js?)\` L1：静态公网 HTTP(S)（无 JS 渲染），最多 5 跳重定向均拦 localhost/\`*.local\`/\`*.internal\`/私网/\`100.64.0.0/10\`，正文≤12KB。`,
      ``,
      `## 推荐流程`,
      `- 代码：\`workspace_list_roots\`→\`fs_glob/grep\`→\`fs_read\`→\`fs_edit(dry_run:true)\`→\`fs_edit\`→\`shell_exec\`。`,
      `- GUI：\`app_list_authorized\`→\`gui_open_app\`→\`gui_ui_tree\`(或\`gui_screenshot\`)→\`gui_mouse/keyboard(expected_app_id)\`→复查。`,
    ].join("\n");
  };

  CS.buildPromptRulesDoc = function buildPromptRulesDoc(locale) {
    if (locale === "en-US") {
      return [
        `# ComputerSandboxMCP Rules`,
        `- Stateless HTTP (Bearer only). \`static_roots\`/\`app_permissions\` persist (SQLite); \`temp_roots\`/\`SessionLease\`/\`wr_*\`/\`ar_*\` are memory-only (lost on restart).`,
        `- Approval wait blocks synchronously (not an error); only \`*_request_access\` returns async \`pending\` (poll \`*_get_access_request\`).`,
        `- L3 (always confirm): \`fs_delete\`, overwrite \`fs_write\`, \`*_request_access\`, \`rm\`, \`git reset/rebase/clean\`, unclassified cmds. L4 (hard deny): secrets/self/terminals/vaults/escape hotkeys/\`sudo\`/\`curl|sh\`/\`git push -f\`.`,
        `- \`fs_edit\`: first match only (make \`old_text\` unique), atomic write. On timeout do NOT blind-retry—\`fs_read\` first. \`fs_write\` overwrite needs \`overwrite:true\`.`,
        `- \`shell_exec\`: \`argv\` XOR \`command\` (never both); no \`env\` param (prefix \`VAR=v cmd\`); \`cwd\` must exist in roots; \`tier\` narrow-only; 64KiB tails.`,
        `- GUI: \`app_id\`=Bundle ID (\`open -b\`); unknown \`capabilities\` silently ignored (\`observe|input|clipboard|launch|all\`). \`0..1000\` logical top-left coords; \`gui_ui_tree\` display-0 frontmost only, no \`element_id\`—pass \`(x,y)\` to \`gui_mouse(expected_app_id)\`. \`gui_clipboard\` text-only. \`web_fetch\` static HTML (no JS).`,
        `- Errors: hard-stop \`POLICY_HARD_DENY|SELF_PROTECTED|APPROVAL_DENIED|PERMISSION_REVOKED|EMERGENCY_STOPPED|AUTH_INVALID|SANDBOX_UNAVAILABLE|PLUGIN_ERROR\`. Grant first: \`ROOT_OUT_OF_BOUNDS|APP_NOT_AUTHORIZED\`. Retry once after fix/backoff: \`INVALID_ARGUMENTS|QUEUE_TIMEOUT|NOT_FOUND\` (writes: inspect first on \`IO_ERROR|INTERNAL\`).`,
      ].join("\n");
    }

    return [
      `# ComputerSandboxMCP 常驻规则`,
      `- HTTP 无状态（仅看 Bearer）。\`static_roots\`/\`app_permissions\` 落盘 SQLite；\`temp_roots\`/\`SessionLease\`/\`wr_*\`/\`ar_*\` 仅内存态（重启失效）。`,
      `- 等审批是同步阻塞（非错误）；仅 \`*_request_access\` 异步返回 \`pending\`（轮询 \`*_get_access_request\`）。`,
      `- L3（强确认）：\`fs_delete\`、覆写 \`fs_write\`、\`*_request_access\`、\`rm\`、\`git reset/rebase/clean\`、未分类命令。L4（硬拒）：敏感路径/本应用/终端/密码库/逃逸热键/\`sudo\`/\`curl|sh\`/\`git push -f\`。`,
      `- \`fs_edit\`：仅替首次匹配（\`old_text\` 须唯一），原子写；超时禁盲重试，先 \`fs_read\`。\`fs_write\` 覆写须 \`overwrite:true\`。`,
      `- \`shell_exec\`：\`argv\` 与 \`command\` 二选一；无 \`env\`（用 \`VAR=v cmd\`）；\`cwd\` 须存在且在 roots 内；\`tier\` 仅可降权；输出留末尾 64KiB。`,
      `- GUI：\`app_id\` 用 Bundle ID（\`open -b\`）；未知 \`capabilities\` 静默忽略（\`observe|input|clipboard|launch|all\`）。\`0..1000\` 逻辑左上原点；\`gui_ui_tree\` 仅前台 0 号屏且无 \`element_id\`，取 \`(x,y)\` 传 \`gui_mouse(expected_app_id)\`。\`gui_clipboard\` 仅文本；\`web_fetch\` 静态无 JS。`,
      `- 错误：硬停禁重试 \`POLICY_HARD_DENY|SELF_PROTECTED|APPROVAL_DENIED|PERMISSION_REVOKED|EMERGENCY_STOPPED|AUTH_INVALID|SANDBOX_UNAVAILABLE|PLUGIN_ERROR\`；先申请 \`ROOT_OUT_OF_BOUNDS|APP_NOT_AUTHORIZED\`；改参/退避可重试 \`INVALID_ARGUMENTS|QUEUE_TIMEOUT|NOT_FOUND\`（\`IO_ERROR|INTERNAL\` 写先查状态）。`,
    ].join("\n");
  };
})(window.CS = window.CS || {});
