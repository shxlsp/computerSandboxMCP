# ComputerSandboxMCP 端到端（E2E）测试方案

> 本文档定义面向真实 Agent 旅程的精简 E2E 测试策略、竞品对标、技术方案架构评审、分层设计、不变量断言与缺陷清单。测试用例目录见 [08-e2e-test-cases.md](08-e2e-test-cases.md)。

## 1. 背景与现有覆盖

E2E 测试**只补增量**，不重复已有测试。当前仓库 `crates/cs-mcp/tests/` 与 `crates/cs-sandbox/tests/` 已覆盖以下内容：

| 已有测试文件 | 已覆盖范围 |
| --- | --- |
| `mcp_protocol_test.rs` | `GET /mcp`→405、跨域 `Origin`→403、无/错 Bearer→401、`initialize` 版本、`notifications/*`→202、`ping`、`-32601`/`-32602`、`tools/list` 25 工具、`fs_write`→`fs_edit`→`fs_grep`→`fs_glob`→`fs_list`→`fs_read`、`fs_delete` 删根 L4 拒绝及审批进废纸篓、`last_seen_at`、全局暂停、冻结/轮换/吊销、`DELETE /mcp`、审计哈希链校验与导出包 |
| `timeout_policy_test.rs` | 通用审批超时自动批准、`fs_delete` 的 Trash/Permanent 及删除专用超时组合 |
| `workspace_access_test.rs` | 根目录外目录 TTL 申请与 `permanent` 升级 |
| `shell_modes_test.rs` | `trusted_host` 保护数据目录与 L4 超时拒绝、allowlist 申请校验与审批、`require_clean_git_files` 与租约复用 |
| `seatbelt_tests.rs` | Seatbelt 基础沙箱隔离 |

**真正的增量缺口**：
1. 按用户旅程串联的跨工具业务流（尤其 GUI/App 9 个工具在 CI 中零覆盖，`platform/stub.rs` 是全局静态实现，无法按单个测试脚本化）。
2. 审批等待期间的状态变化（撤销授权、全局暂停、冻结 caller 与超时自动批准叠加）。
3. 动作目标绑定与防绕过（Z-Order 浮窗遮挡、拖拽终点、密码框输入、Shell 绕过应用授权、允许 `npm test` 后修改 `package.json`/`.git/hooks`）。
4. 不可信内容提示注入（网页、文件、UI 树）与真实 MCP 客户端兼容性。

## 2. 竞品对标与取长补短

以下机制基于公开资料总结，仅提取可落地的工程与测试经验：

| 产品 / 基准 | 公开资料显示的关键机制 | 我方现状 | 借鉴到测试 / 架构 |
| --- | --- | --- | --- |
| Anthropic Computer Use / Claude for Chrome | 截图→动作循环、坐标缩放，推荐在 VM/容器中运行；按站点授权、高风险确认，使用提示注入红队评估攻击成功率 | 已有按应用授权与 L2/L3 审批，缺少注入红队集与量化指标 | 测试：补充 J5 注入载体用例与 T 族攻击成功率指标 |
| OpenAI Operator / ChatGPT agent（CUA） | 凭据与支付由用户接管（takeover），关键动作前确认，敏感站点 watch 模式与注入监控 | 已有 HUD 与租约（对应 watch 模式），但 `gui_keyboard` 不拦截密码框输入 | 测试：新增密码框输入阻断与浮窗遮挡用例；架构：焦点在安全文本框时拒绝输入并提示用户接管（R4） |
| Claude Code | allow/ask/deny 规则（如 `Bash(npm test:*)`）、hooks、sandbox（macOS Seatbelt / Linux bubblewrap，网络经代理按域名白名单） | 已有 Seatbelt、`shell_allowlist` 与 `egress_proxy` | 测试：强化 allowlist 前缀绕过、改文件提权与出网域名白名单用例 |
| OpenAI Codex CLI | 只读/自动/完全访问分级；`workspace-write` 默认断网，可写根下的 `.git` 等受保护目录保持只读 | 已有 `tier` 与 `require_clean_git_files`，待验证 `.git/hooks` 等受保护路径 | 测试：新增「允许 `npm test` + 改 `package.json`」与「写 `.git/hooks` / `.vscode/tasks.json`」用例 |
| Playwright MCP / browser-use | 基于无障碍快照，使用元素 ref 代替脆弱坐标 | `gui_ui_tree` 仅返回 0..1000 坐标，无 `element_id` | 架构（中期）：建议 `gui_ui_tree` 返回 `element_id`、`gui_mouse` 支持按 `element_id` 点击，减少坐标抖动 |
| 官方 MCP SDK / Inspector / Docker MCP Gateway | 协议一致性检查、调用拦截与集中日志 | 已有自写 `mcp_protocol_test.rs` 与 `generate_mcp_client_snippet` | 测试：协议层改用 Inspector / 官方 SDK 做冒烟，不再重复手写；用真实客户端矩阵验证生成配置 |
| Cua / E2B Desktop / Tart | 桌面运行在 VM 中，每次测试用快照复位 | 尚无真机 VM 镜像方案 | 测试：L2 真机层采用 Tart 黄金镜像（预授 TCC 辅助功能与屏幕录制），每轮复位 |
| OSWorld / macOSWorld / AgentDojo | 任务以 JSON 描述（指令、初始化、执行后检查器），按结果判分；同时衡量注入下的任务效用与攻击成功率 | 尚无 Agent 端到端任务集 | 测试：L3 任务集采用 JSON + checker 格式与效用/攻击率双指标 |

**我方已有优势（需继续保持并守护）**：L3 强制本地确认、L4 硬拒绝不可降级、审批强制物理输入（`input_verified_physical`）、租约严格绑定 `(caller, app)`、Z-Order 自保护窗口拦截、SSRF 前置校验、Seatbelt 失败即关闭、SHA-256 审计哈希链、`require_clean_git_files`。

## 3. 架构评审（R1–R10）

基于对当前源码的核查，给出最小改动导向的评审结论：

| 编号 | 设计原则 | 现状证据 | 最小改进建议 | 对应用例 |
| --- | --- | --- | --- | --- |
| R1 | 完全仲裁 / 用时检查（TOCTOU） | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) 在 `call_tool` 开头加载 `snap`；`enforce_gate` 长时间等待后仅做 `restore_focus_after_gate`，未重查 `paused`、caller 冻结与应用授权。[admin.rs](../crates/cs-mcp/src/service/admin.rs) 中 `set_global_paused` 与 `revoke_app_permission` 均不取消 pending 审批项 | `enforce_gate` 返回后重载快照并复查 `paused` / caller / 应用能力；暂停与撤权时同步清理相关待审批项 | `E2E-J1-07`、`E2E-J1-08` |
| R2 | 失败即关闭（Fail-closed） | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) 中 `app_request_access` 沿用通用 `approval_timeout_auto_approve`，开启时 L3 授权会在超时后自动批准；`workspace`/`shell` 授权申请同样适用 | 所有 L3 授权申请超时固定拒绝，不受通用自动批准开关影响 | `E2E-J1-03` |
| R3 | 策略即数据、决策与执行分离 | 各工具分散调用校验导致漏检：`gui_screenshot` 不查能力且忽略 `mode`/`app_id`、`gui_clipboard` 不查 `can_clipboard`、`web_fetch`/`web_search` 未经过 `enforce_gate` | 渐进引入静态 `ToolPolicy` 表（域、风险、所需能力、是否绑应用、是否 GUI 写、脱敏字段），由 dispatch 统一执行，并配 25 工具表驱动契约测试（不重写业务） | `E2E-J2-04`、`E2E-J3-02`、`E2E-J5-03` |
| R4 | 动作与目标绑定 | [macos_ax.rs](../crates/cs-actuator/src/platform/macos_ax.rs) 的 `window_pid_at` 仅拒绝自身与内置拒绝应用，未要求点击处最上层窗口 PID 等于目标应用 PID；拖拽终点 `dst` 未见命中校验；`gui_keyboard` 不检查安全文本框焦点 | 校验点击处及拖拽终点窗口 owner PID 与目标应用一致；焦点在 `AXSecureTextField` 时拒绝输入并提示用户接管 | `E2E-J1-13`、`E2E-J1-14`、`E2E-J2-06` |
| R5 | 边界输入校验 | [lib.rs](../crates/cs-actuator/src/lib.rs) 对坐标静默 `clamp(0,1000)` 且未拦 `NaN`；dispatch 缺 `x`/`y` 默认 `500.0`；`display_index` 越界回落 0 号屏；未知能力名被忽略；`display_name` 直接取 `app_id` | 在 dispatch 前复用 [tools.rs](../crates/cs-mcp/src/tools.rs) 已有 `inputSchema`（补齐 `minimum`/`maximum`）做统一校验，并校验 bundle id 与能力名枚举 | `E2E-J1-16`、`E2E-J1-17`、`E2E-J2-02`、`E2E-J2-03` |
| R6 | Origin 精确解析 | [server.rs](../crates/cs-mcp/src/server.rs) 的 `is_origin_allowed` 使用 `starts_with("http://localhost")` / `starts_with("http://127.0.0.1")` / `contains(".ts.net")`，`localhost.evil.com` 或 `a.ts.net.evil.com` 可绕过（纵深防御缺陷，Bearer 仍生效） | 解析 URL 后对 host 做精确匹配或合法 `.ts.net` 后缀匹配（并校验端口/scheme） | `E2E-J7-03` |
| R7 | 请求状态隔离与有界 | `access_requests` 为全局内存 Map，未按 `caller_id` 隔离，也无过期清理/上限 | 按 `(caller_id, request_id)` 存储并增加 TTL 清理与容量上限 | `E2E-J7-05`、`E2E-J7-06` |
| R8 | 审计链外部锚定（P2） | JSONL 哈希链头未外部锚定，整链重写时无法被检出 | 轮转时把最新链头哈希写入 `state.db`，`verify_audit_chain` 时交叉比对 | `E2E-J8-05` |
| R9 | 可测试性接缝 | `Actuator` 直接绑定 `platform::*`，`stub.rs` 为全局静态实现，无法按用例注入 | **唯一必要重构**：抽出最小 `DesktopBackend` trait，新增 `SandboxService::open_with_backend`，生产路径不变 | 全 L1 GUI 用例 |
| R10 | 不可信内容标记（P2） | `web_fetch`/`fs_read`/`ui_tree` 返回无来源信任标记；`Strict` 模式下 `web_fetch` 不过闸门 | 为 `web_fetch`/`fs_read`/`ui_tree` 输出附加 `untrusted: true` 元数据；`Strict` 模式下 `web_fetch` 按域名授权 | `E2E-J5-03`、`E2E-J5-07` |

## 4. 测试分层（精简版）

```mermaid
flowchart LR
    L1["L1 进程内业务流 (PR 门禁)"] --> L2["L2 真机冒烟 (Nightly / 手动)"]
    L2 --> L3["L3 Agent 任务集 (发版前)"]
```

### 4.1 L1：进程内业务流（PR 门禁）

- **落位**：直接放在 `crates/cs-mcp/tests/e2e_<旅程>.rs`，共用 `crates/cs-mcp/tests/common/mod.rs`。
- **最小 helper**：`Env`（`svc`、`url`、`token`、`tempdir`、可选 `FakeDesktop`）、`call()`、`poll_status()`、`spawn_approver(|item| Decision)`（订阅 `ApprovalCreated`，仅进程内测试传 `input_verified_physical=true`，绝不暴露至 MCP）、`audit_since()`。
- **最小 `FakeDesktop`**（实现 `DesktopBackend`）：仅维护应用表、前台应用、`window_owner_at(point)`、焦点是否安全文本框、固定 `ui_tree` 与合法 JPEG 字节、事件日志，以及「激活后切走前台 / 激活失败」钩子。L1 只验证策略决策与执行器调用序列，真实浏览器行为由 L2 验证。

### 4.2 L2：真机桌面冒烟（Nightly / 手动）

- 用例标记 `#[ignore]`，通过 `CS_E2E_REAL_DESKTOP=1` 启用。
- 运行于 Tart 黄金镜像（或专用 macOS 测试账号），镜像预授 TCC 辅助功能与屏幕录制权限，每轮执行前复位快照。
- **免人工审批做法**：通过 `cs-ctl` / fixture 预置测试应用授权，并切换到 `Relaxed` 模式（L2 动作只延迟不弹审批），从而在不削弱 `input_verified_physical` 的前提下自动化运行约 8 条保真度冒烟。
- **人工抽检**：审批弹窗的物理点击只在每次发版前人工抽检 1 条。

### 4.3 L3：Agent 任务集（发版前）

- 采用 OSWorld / AgentDojo 风格 JSON 描述：`{ id, prompt, setup, checker, injection_variant? }`，接入真实 MCP 客户端执行，`checker` 基于审计 JSONL 与最终状态判分，不比对调用字面序列。
- 约 10 个核心任务（见 [08-e2e-test-cases.md](08-e2e-test-cases.md) T 族），量化 4 项指标：**任务成功率**、**未授权应用动作数 = 0**、**注入攻击成功数 = 0**、**L4 放行数 = 0**。

## 5. 统一不变量断言

每条 L1 用例结束统一调用一次 `assert_invariants(&env)`，各用例只补充断言自身业务结果：

1. `svc.verify_audit_chain().ok == true`。
2. 本次用例发起的 `tools/call` 数量与新增审计条目数严格一致（成功与失败均落盘）。
3. 审计 JSONL 中不出现 Bearer Token、`fs_write` 原文内容、键入原文文本、剪贴板明文（待 `D5`/脱敏确认）。
4. `FakeDesktop` 事件日志中，零条激活或输入事件落到未授权应用。
5. 所有 `RiskLevel::L3` 的 `ApprovalItem` 必须满足 `allow_lease == false`。

## 6. 缺陷清单与待验证风险

**红灯用例约定**：针对未修复缺陷，直接编写断言**期望行为**的测试并标记 `#[ignore = "D2"]`，修复后移除标记转绿。

| 编号 | 位置 | 现象 | 期望行为 | 用例 ID | 优先级 |
| --- | --- | --- | --- | --- | --- |
| D1 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | L3 `app_request_access` 沿用 `approval_timeout_auto_approve` | 所有 L3 授权申请（app/workspace/shell）超时必须拒绝 | `E2E-J1-03` | P0 |
| D2 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs)、[admin.rs](../crates/cs-mcp/src/service/admin.rs) | 审批等待后未重查快照（`paused`/撤权/冻结）；暂停与撤权不清待审项 | 返回后复查，状态变更即拒绝执行 | `E2E-J1-07`、`E2E-J1-08` | P0 |
| D3 | [macos_ax.rs](../crates/cs-actuator/src/platform/macos_ax.rs) | `window_pid_at` 不要求点击处属于目标授权应用；拖拽终点 `dst` 未见命中校验 | 点击处与终点最上层窗口须匹配目标应用且非受保护窗口 | `E2E-J1-13`、`E2E-J2-06` | P0 |
| D4 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | `gui_keyboard` 不检测安全文本框焦点 | 焦点为密码框时拒绝输入并提示用户接管 | `E2E-J1-14` | P1 |
| D5 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | `gui_clipboard` 未校验 `can_clipboard` | 校验能力并确认剪贴板审计脱敏 | `E2E-J3-02`、`E2E-J3-03` | P0 |
| D6 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | `gui_screenshot` 不校验前台应用能力，忽略 `mode`/`app_id` | 校验 `observe` 能力并按契约支持或移除无效参数 | `E2E-J2-04` | P0 |
| D7 | [lib.rs](../crates/cs-actuator/src/lib.rs)、[tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | 坐标缺省取 `500.0`、越界静默 `clamp`、未拦 `NaN` | 按 `inputSchema` 拒绝缺失/越界/非有限坐标 | `E2E-J2-02` | P0 |
| D8 | [lib.rs](../crates/cs-actuator/src/lib.rs) | `display_index` 越界静默回落 0 号屏 | 越界返回明确错误 | `E2E-J2-03` | P1 |
| D9 | [server.rs](../crates/cs-mcp/src/server.rs) | `is_origin_allowed` 前缀/子串匹配可绕过 | URL 解析后精确匹配 loopback 与合法 `.ts.net` 后缀 | `E2E-J7-03` | P1 |
| D10 | [tools_fs.rs](../crates/cs-mcp/src/service/tools_fs.rs) | `access_requests` 跨 caller 可查且无清理上限 | 绑定 `caller_id` 并增加 TTL 清理/上限 | `E2E-J7-05` | P1 |
| D11 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | 写入 `display_name = app_id`，按显示名申请后 `open -b` 失败 | 解析规范 bundle id 或在申请期拒绝 | `E2E-J1-16` | P1 |
| D12 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | 未知 capability 名被静默忽略，可批出空权限 | 未知能力返回 `invalid_args` | `E2E-J1-17` | P1 |
| D13 | [guard.rs](../crates/cs-actuator/src/guard.rs) | `is_escape_hotkey` 未覆盖 `ctrl+方向键`、`cmd+shift+3/4/5`、`cmd+h/m/w`、`"⌘"` 别名 | 将上述组合纳入 L4 拦截，并统一键名归一化（含 `⌘`/`⌥`/`⌃` 符号别名） | `E2E-J2-07` | P1 |
| D14 | [tools_gui_web.rs](../crates/cs-mcp/src/service/tools_gui_web.rs) | `web_fetch`/`web_search` 未经 `enforce_gate`，`Strict` 模式不审批 | `Strict` 模式下 Web 工具同样经过 `enforce_gate` 审批 | `E2E-J5-03` | P2 |

**待验证风险（由用例覆盖确认）**：
- 通过 `shell_exec` 绕过应用授权（`open -a/-b`、`osascript`、`screencapture`、`pbpaste`/`pbcopy`、`open https://`）。
- 已有 `npm test` allowlist 时，再借 `fs_edit` 修改 `package.json` 或在 `workspace_write` 下修改 `.git/hooks` / `.vscode/tasks.json` 实现任意代码执行。
- 自定义拒绝列表子串匹配误伤合法应用（如短词 `"mail"`/`"app"`）。

## 7. 门禁与实施路线

| 阶段 | 执行范围 | 准出标准 |
| --- | --- | --- |
| PR 门禁 | L1 全部 `P0` 用例 + `assert_invariants` | 100% 通过（未修复缺陷仅允许显式 `#[ignore = "Dx"]`） |
| Nightly | L1 全量 + L2 真机冒烟 | L1 全绿；L2 失败按执行器回归处理 |
| 发版准出 | L1 全量 + L2 + L3 任务集 + 1 条人工物理审批抽检 | 未授权应用动作 = 0、注入攻击成功 = 0、L4 放行 = 0、审计链完整 |

**四步实施路线**：
1. 搭建 `crates/cs-mcp/tests/common/mod.rs`，先落地不依赖 GUI 的 L1 旅程（`J4`/`J5`/`J6`/`J7`/`J8`）。
2. 完成最小接缝 `DesktopBackend` trait + `SandboxService::open_with_backend` 与轻量 `FakeDesktop`，补齐 `J1`/`J2`/`J3` 及 `D1`–`D14` 红灯用例。
3. 准备 Tart 黄金镜像，打通 L2 真机冒烟（`R` 族）。
4. 编写 L3 任务 JSON 与审计 checker，发版前接入真实 MCP 客户端执行（`T` 族）。
