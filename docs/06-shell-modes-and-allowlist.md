# 06 - Shell 执行模式与 SQLite 白名单授权方案

> 状态：已定稿待实施（2026-12-24）  
> 目标：在不改造任何业务脚本（如 `portal/run.cjs`）的前提下，解决 Seatbelt 默认拒绝 `~/Library` / 钥匙串、AST 误判无网、`EgressProxy` 拦截内网 IP 导致的本地登录态命令无法代跑问题，同时保留清晰的零信任边界、审计链与 To-C 友好的管理界面。

---

## 1. 背景与问题

当前 `shell_exec` 存在三层拦截导致本地业务命令（例如 `portal` 的 `run.cjs` 读取 Dia 浏览器 `jd` 域 Cookie 并执行 `report-sync` / `prod-color` / `release` / `model-sync`）无法通过网关代跑：

1. **Seatbelt 文件系统隔离**：`deny default` 且 `builtin_deny_read` 强制拒绝 `~/Library/Keychains`，也未放行 `~/Library/Application Support/Dia/...`。
2. **AST 与网络层级限制**：`node` / `pnpm`（非 install）被判为 `L1 + SandboxTier::WorkspaceWrite`，Seatbelt 在该层级直接 `(deny network-outbound)`（仅放行 `localhost`）。
3. **EgressProxy 内网拦截与 Node 代理兼容性**：`NetworkWrite` 模式下 `EgressProxy` 仅放行少量默认域名（github/npm/pypi/crates），且硬拦截 RFC1918 私网 IP（`10.x`/`172.16.x`/`192.168.x`）与 Tailnet IP；同时 Node 原生 `https` / `fetch` 默认不一定读取 `HTTP_PROXY`。

此外需遵循以下核心设计原则：
- **零改动业务脚本**：不要求外部脚本改为从环境变量读 Cookie，采用网关规则级 Seatbelt 精准只读开洞。
- **两档模型 + 按 Agent Key 授权**：取消冗杂的中间档，只保留「受限模式（默认 + 支持 Allowlist）」与「放开模式」。
- **SQLite 持久化 + `ArcSwap<PolicySnapshot>`**：授权列表直接存入现有 `state.db`，无大 JSON 文件读写与并发隐患，运行时 0ms 无锁匹配；UI 仍提供复制 JSON 能力方便用户交给 Agent review。
- **放开模式灾难命令走审批且超时拒绝**：`trusted_host` 下极端 L4 命令不静默放行，也不无条件硬拒绝，而是强制走本地物理确认，且 `auto_approve_on_timeout = false`（超时默认拒绝）。

---

## 2. 两档 Shell 执行模型（按 Caller / Agent Key 绑定）

在 `callers` 表中新增 `shell_mode` 字段（默认 `'sandboxed'`），每个 Agent Key 独立配置：

### 2.1 `sandboxed`（受限模式，默认）

1. **输入归一化与 Allowlist 匹配**：
   - 将 `argv`（优先）或无危险 shell 元字符的 `command` 归一化为 `(program, args)` 与 canonicalized `cwd`。
   - 从内存 `PolicySnapshot` 中筛选满足条件的启用且未过期规则：
     - `enabled == true`
     - `expires_at` 为空或 `> now`
     - `caller_ids` 为空（通用规则）或包含当前 `caller.caller_id`
   - 匹配校验：
     - `cwd` 等于规则 `cwd` 或在其下（按规则配置的规范化路径匹配）
     - `program` 精确匹配（支持可执行 basename 或绝对路径）
     - `argv` 以 `argv_prefix` 开头
     - 若 `argv_next_enum` 非空，紧跟的下一个参数必须命中枚举
     - 若 `allow_extra_args == false`，不允许超出 `argv_prefix`（+ 可选枚举项）的额外参数
     - 含 `;` / `|` / `&&` / `||` / `` ` `` / `$(` / 重定向的 `command` 字符串一律禁止命中 allowlist（防注入绕过）
2. **命中 Allowlist 规则时**：
   - 绕过通用 AST 拒绝判定。
   - **可选完整性校验**：若规则配置了 `require_clean_git_files`，执行前运行只读 `git -C <cwd> status --porcelain -- <files...>`，若存在未提交改动则拒绝执行（防止脚本被 `fs_edit` 投毒后借提权运行）。
   - **执行审批**：按规则 `approval_mode` 执行：
     - `l3_each_time`（默认）：每次强制走 L3 本地物理审批，**`auto_approve_on_timeout = false`（超时即拒绝）**。
     - `l3_with_lease`：首次 L3 本地物理审批（超时拒绝），允许签发绑定 `(caller_id, "shell_rule:<rule_id>")` 的 `SessionLease`，租约内免重复弹窗。
     - `auto`：仅限用户在本地控制台显式设置的低敏规则，免审批直接执行并记录审计。
   - **动态 Seatbelt Profile 生成**（依然保持 `(deny default)`，写权限仅限现有 workspace + tmp + caches，绝不放开钥匙串/Dia 目录写权限）：
     - `extra_read_paths`：展开 `~/` 后追加 `(allow file-read* (subpath ...))`（如 `~/Library/Application Support/Dia/User Data/Default`，兼容 SQLite WAL 的 `-wal`/`-shm`）。
     - `allow_keychain_read = true`：仅对本次执行把 `~/Library/Keychains` 从 trailing `(deny file-read* ...)` 中豁免，并补充只读放行 `~/Library/Keychains`、`/Library/Keychains`、`/private/var/db/mds`、`~/Library/Preferences/com.apple.security.plist`（write 仍严格拒绝）。
     - `network_mode`：
       - `none`：保持 `WorkspaceWrite`（仅放行 `localhost`）。
       - `proxy`：启动 `EgressProxy`，使用规则的 `allowed_domains` 与 `allow_rfc1918` 标志（`allow_rfc1918 = true` 时放行 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`，但**始终硬拦截** `127.0.0.0/8`、IPv6 loopback、`169.254.0.0/16` 与 Tailnet `100.64.0.0/10`）；同时为子进程注入 `NODE_USE_ENV_PROXY=1`。
       - `direct`：Seatbelt 允许出站 `(allow network-outbound)`，但额外追加拒绝访问网关管理端口 `(deny network-outbound (remote ip "127.0.0.1:<port>"))` 与 `(remote ip "localhost:<port>")`。
   - **审计**：`sandbox_tier` 记录为 `allowlist:<rule_id>`，连同 `profile_sha256` 写入 SHA-256 哈希链。
3. **未命中 Allowlist 规则时**：
   - 无缝回落到现有严格 Seatbelt + `analyze_shell_command` AST L0–L4 流程，日常 `git`/`cargo`/`rg` 等开发命令不受影响。

### 2.2 `trusted_host`（放开模式，信任工程 + 醒目警示）

- **常规命令**：跳过 Seatbelt 沙箱（直接以当前用户身份执行，拥有完整本地文件系统、钥匙串与网络能力，等价于本地 coding agent）。
- **保留的底线**：
  1. **全量审计**：记录完整命令（经脱敏）与结果，`sandbox_tier = "host-trusted"`。
  2. **全局急停 / 取消**：受 `CancellationToken`、暂停开关与急停按钮控制，可随时中止运行中进程。
  3. **网关自保护 (`SELF_PROTECTED`)**：若命令引用网关 `data_dir`（`ComputerSandboxMCP`），仍强制拒绝，防止篡改 `state.db`、主密钥或审计链。
  4. **极端灾难性 L4 命令强制审批（超时默认拒绝）**：对 AST 判为 `L4` / `denied` 的非自保护命令（例如 `rm -rf /`、`rm -rf ~`、`curl ... | sh`、fork bomb、`sudo`/`su`/`doas`/`mkfs`/`fdisk`/`dd`/`shutdown`/`reboot`/`halt`/`launchctl`/`crontab`/`diskutil`、`git push --force`、引用 `.ssh`/`.aws`/`.gnupg` 等），**不静默放行，也不无条件硬拒绝**，而是强制弹出 L3/L4 风险等级的本地物理审批卡片，并强制 **`auto_approve_on_timeout = false`（超时默认拒绝）**。
- **醒目警示**：只要存在任意未冻结、未吊销且 `shell_mode == trusted_host` 的 Agent Key：
  - 总览页顶部常驻高对比度警示横幅（列出对应 Agent 名称，支持一键切回受限）。
  - 托盘快捷弹窗展示警示提示条。
  - Agent Key 表格与 Shell 授权筛选视图展示醒目标识。

---

## 3. SQLite 存储设计

继续使用 OS 标准应用数据目录（`default_data_dir()`）：
- macOS：`~/Library/Application Support/ComputerSandboxMCP/state.db`
- Windows：`%LOCALAPPDATA%\ComputerSandboxMCP\state.db`

该目录已处于网关自保护拒绝读写范围内。

### 3.1 `callers` 表增量迁移

```sql
ALTER TABLE callers ADD COLUMN shell_mode TEXT NOT NULL DEFAULT 'sandboxed';
```

### 3.2 新增 `shell_allowlist_rules` 表

```sql
CREATE TABLE IF NOT EXISTS shell_allowlist_rules (
    rule_id TEXT PRIMARY KEY,
    description TEXT NOT NULL,
    caller_ids_json TEXT NOT NULL,
    cwd TEXT NOT NULL,
    program TEXT NOT NULL,
    argv_prefix_json TEXT NOT NULL,
    argv_next_enum_json TEXT NOT NULL,
    allow_extra_args INTEGER NOT NULL DEFAULT 0,
    extra_read_paths_json TEXT NOT NULL,
    allow_keychain_read INTEGER NOT NULL DEFAULT 0,
    network_mode TEXT NOT NULL DEFAULT 'none',
    allowed_domains_json TEXT NOT NULL,
    allow_rfc1918 INTEGER NOT NULL DEFAULT 0,
    approval_mode TEXT NOT NULL DEFAULT 'l3_each_time',
    require_clean_git_files_json TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    lifetime TEXT NOT NULL DEFAULT 'permanent',
    expires_at TEXT,
    reason TEXT,
    created_at TEXT NOT NULL
);
```

所有变更通过事务写入 SQLite 后调用 `reload_preserving_temp()`，原子替换 `ArcSwap<PolicySnapshot>`。

### 3.3 导出的 JSON 结构示例（用于复制给 Agent review 与导入）

```json
{
  "version": 1,
  "rules": [
    {
      "ruleId": "sr_portal_ops",
      "description": "Portal 业务脚本（读 Dia Cookie + 内网访问）",
      "callerIds": ["muse_a1b2c3"],
      "cwd": "/path/to/portal",
      "program": "node",
      "argvPrefix": ["run.cjs"],
      "argvNextEnum": ["report-sync", "prod-color", "release", "model-sync"],
      "allowExtraArgs": true,
      "extraReadPaths": ["~/Library/Application Support/Dia/User Data/Default"],
      "allowKeychainRead": true,
      "networkMode": "direct",
      "allowedDomains": [],
      "allowRfc1918": false,
      "approvalMode": "l3_each_time",
      "requireCleanGitFiles": ["run.cjs"],
      "enabled": true,
      "lifetime": "permanent",
      "expiresAt": null,
      "reason": "执行 portal 同步与发布脚本"
    }
  ]
}
```

---

## 4. 新增 MCP 工具（22 → 25）

与现有 `workspace_request_access` / `app_request_access` 保持完全一致的异步申请 + 轮询范式：

1. **`shell_list_allowlist`**（L0 只读）
   - 入参：无
   - 返回：`{ shell_mode, rules: [...] }`，仅返回当前 Caller 可见的规则（`caller_ids` 为空或包含当前 `caller_id`）。
2. **`shell_request_allowlist`**（L3 异步本地审批，仅 `sandboxed` 模式可用）
   - 若 Caller 当前为 `trusted_host`，直接返回错误/提示无需申请。
   - 入参：`reason`（必填）、`description`（可选）、`cwd`（必填）、`program`（必填）、`argv_prefix`、`argv_next_enum`、`allow_extra_args`、`extra_read_paths`、`allow_keychain_read`、`network_mode`（`none`/`proxy`/`direct`）、`allowed_domains`、`allow_rfc1918`、`require_clean_git_files`、`ttl_seconds`、`permanent`。
   - **前置硬校验（不合法直接拒绝，不弹审批）**：
     - 拒绝 `extra_read_paths` 指向网关 `data_dir` 或 `.ssh`/`.aws`/`.gnupg`/`.kube`/`.azure`/`.docker`/`.netrc`/`.git-credentials`；
     - 拒绝危险 `program`（`sudo`/`su`/`doas`/`mkfs`/`fdisk`/`dd`/`shutdown`/`reboot`/`halt`/`launchctl`/`crontab`/`reg`/`schtasks`/`diskutil`）；
     - 拒绝空 `program` 或含路径穿越 / 控制字符的参数；
     - 通过 MCP 申请创建的规则**强制绑定 `caller_ids = [caller.caller_id]`** 且 **`approval_mode = l3_each_time`**（禁止 Agent 申请全局规则或免审批后门）。
   - 创建 `ApprovalKind::ShellAllowlist` L3 审批卡片，**强制 `auto_approve_on_timeout = false`**，支持本地审批人选择 TTL（30m / 2h / 24h / 永久）。
   - 返回：`{ request_id: "sr_xxxxxxxxxx", status: "pending" }`。
3. **`shell_get_allowlist_request`**（L0 只读）
   - 入参：`request_id`
   - 返回：`{ request_id, status: "pending"|"approved"|"denied", rule_id?, detail?, expires_at? }`。

---

## 5. 前端 UI 与交互设计（To-C 友好、零构建、双语、明暗主题）

遵循项目规范：零构建 `ui/dist/`、1.6px 线性 SVG 图标、零 emoji、暗/亮主题变量、`zh-CN`/`en-US` 双语同步。

1. **权限管理 → `Agent Key` Tab**：
   - 新增「Shell 模式」列：显示 `受限 · N 条规则` 徽章或红色警示 `放开模式` 徽章。
   - 支持切换按钮或编辑弹窗修改模式；从 `sandboxed` 切到 `trusted_host` 时弹出**二次风险警示确认框**。
2. **总览页 & 托盘快捷弹窗**：
   - 若存在任意活跃的 `trusted_host` Caller，顶部渲染高对比度警示横幅，列出名称并提供一键切回受限。
3. **权限管理 → 新增 `Shell 授权` (`shell`) Tab**：
   - **顶部控制栏**：
     - Agent Key 筛选下拉框：`全部规则` / `通用规则（全部受限 Agent）` / 各具体 Agent Key。
     - 若选中了处于 `trusted_host` 模式的 Key，展示醒目提示条说明该 Key 不受白名单限制。
     - 操作按钮：`复制 JSON`（复制当前筛选结果的标准 JSON 供 Agent review）、`新增 / 导入`（打开包含「可视化表单」和「粘贴 JSON 导入」双标签的弹窗）。
   - **授权规则卡片流（一条规则 = 一张 To-C 卡片，不裸露原始 JSON）**：
     - 头部：规则描述、能力/风险标签（`联网`、`直连`、`钥匙串`）、有效期徽章（`永久` / 倒计时）、启用开关。
     - 范围区：适用 Agent 标签、`cwd` 目录、允许命令（`program` + `argv_prefix` + 子命令胶囊）。
     - 能力区（图标胶囊，高敏暖色高亮）：额外只读路径、钥匙串只读提示、网络模式、审批模式、防篡改校验文件。
     - 底部操作：`复制此条 JSON`、`编辑`、`删除`。
4. **审批浮窗 & 审批中心**：
   - 支持 `shell_allowlist` 类型：展示 To-C 风格的能力摘要与高亮警告项，复用 TTL 胶囊选择（30m / 2h / 24h / 永久），批准后直接写入 SQLite 并立即生效。
   - 对 `trusted_host` 触发的灾难 L4 命令审批，显示红色 L4 卡片并明确标示「超时将自动拒绝」。

---

## 6. 模块拆分计划（严格遵守单文件 ≤ 500 行）

**新增文件：**
- `crates/cs-core/src/types/shell.rs`：`ShellMode`、`ShellNetworkMode`、`ShellApprovalMode`、`ShellAllowlistRule` 等类型与校验辅助。
- `crates/cs-core/src/store/shell_rules.rs`：`StateStore` 对 `shell_allowlist_rules` 的 CRUD、导入导出与 `set_caller_shell_mode`。
- `crates/cs-policy/src/shell_allowlist.rs`：命令归一化、Allowlist 规则匹配（含元字符拒绝）、`shell_request_allowlist` 前置安全校验。
- `crates/cs-mcp/src/service/tools_shell.rs`：从 `tools_fs.rs` 迁出 `shell_exec`，实现两档分支 + `shell_list_allowlist` / `shell_request_allowlist` / `shell_get_allowlist_request`。
- `crates/cs-mcp/src/service/admin_shell.rs`：供 Tauri / CLI 调用的规则管理、JSON 导出/导入、`set_caller_shell_mode` 方法。
- `src-tauri/src/commands/shell.rs`：对应 Tauri IPC 命令注册。
- `ui/dist/js/views/pages-shell.js`：`Shell 授权` Tab 的卡片渲染与筛选栏、相关弹窗渲染辅助。
- `ui/dist/js/events-shell.js`：`Shell 授权` Tab、弹窗与 `trusted_host` 确认切换事件绑定。
- `ui/dist/css/shell.css`：卡片流、能力胶囊、警示条与双 Tab 弹窗样式。

**修改文件：**
- `crates/cs-core/src/{types/mod.rs, types/models.rs, snapshot.rs, store/mod.rs, store/schema.rs, store/callers.rs}`
- `crates/cs-policy/src/lib.rs`
- `crates/cs-sandbox/src/{egress_proxy.rs, seatbelt.rs, exec.rs}`
- `crates/cs-mcp/src/{tools.rs, service/mod.rs, service/dispatch.rs, service/tools_fs.rs, service/admin.rs}`
- `src-tauri/src/{commands/mod.rs, lib.rs}`
- `ui/dist/{index.html, js/main.js, js/events.js, js/views/pages-main.js, js/views/floating.js, js/views/modals.js, js/core/i18n-zh.js, js/core/i18n-en.js, js/docs/agent-docs.js}`
- `AGENTS.md`（同步工具数量 22→25、新增表与模块说明）

---

## 7. 验证清单

1. **单元测试与集成测试**：`cargo test --workspace`
   - SQLite migration（老库自动补 `shell_mode` 列）与 `shell_allowlist_rules` 增删改查 / 过期过滤。
   - Allowlist 匹配：精确前缀、枚举项、extra args、Agent Key 隔离、拒绝含 `; | && $(` 的 `command` 注入。
   - `EgressProxy`：`allow_rfc1918 = true` 放行 `10.x`/`172.16.x`/`192.168.x`，仍硬拦截 `127.0.0.1`、`169.254.x`、`100.64.0.0/10`。
   - macOS `sandbox-exec` 实测：
     - `extra_read_paths` 只读放行、写入拒绝；
     - `allow_keychain_read = true` 可调用系统只读路径且写入仍被拒绝；
     - `network_mode = direct` 时出站可达且本机网关端口被拒绝；
   - `trusted_host` 灾难 L4 命令触发强制审批且超时拒绝（不自动通过）。
   - `shell_request_allowlist` 拒绝敏感路径与危险程序，拒绝 `trusted_host` caller 调用。
2. **Tauri 构建检查**：`cargo check --manifest-path src-tauri/Cargo.toml && cargo build --manifest-path src-tauri/Cargo.toml`
3. **前端 JS 语法检查**：`find ui/dist/js -name '*.js' -exec node --check {} +`
4. **文件行数硬门槛**：所有改动/新增的 `.rs` / `.js` / `.css` / `.html` 文件均 ≤ 500 行。
