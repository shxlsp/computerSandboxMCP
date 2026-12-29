# E2E 测试方案修正记录

> 本文件单独记录 E2E 测试方案的修订过程、取舍理由与默认决策；最终结论以 [07-e2e-test-plan.md](07-e2e-test-plan.md) 和 [08-e2e-test-cases.md](08-e2e-test-cases.md) 为准。

## 修正一：自审精简与竞品对标

- **删减过度设计**：取消新建独立 workspace crate `cs-e2e`、取消 `AgentScript` 链式 DSL、取消 `FakeDesktop` 内的百度浏览器状态机、取消全量配置笛卡尔积矩阵、取消 XFAIL 报告模板，并删去与现有集成测试重复的约 40 余条用例。
- **新增内容**：补充竞品对标、架构评审 `R1`–`R10`、`L2` 真机层免人工审批方案，以及 OSWorld/AgentDojo 风格的 `L3` Agent 任务集与量化指标。
- **用例调整**：用例总数从 125 精简并重组为 94 条，编号改为按旅程划分（`E2E-J*`、`E2E-R-*`、`E2E-T-*`）。
- **流程修正**：`gui_open_app` 的 `is_gui_write=false`，不会发放 `SessionLease`，因此在旗舰用例 `E2E-J1-01` 中将租约发放节点修正至首个 `gui_keyboard` 调用。

## 决策记录

- 测试放在 `crates/cs-mcp/tests/` 下，不新建 crate：降低维护成本并直接复用现有 HTTP 测试基础设施。
- L1 不模拟浏览器页面，只断言策略决策与执行器调用序列；真实浏览器行为交给 L2：避免维护脆弱的模拟页面状态机。
- L2 使用预置授权 + `Relaxed` 模式：在保持 `input_verified_physical` 校验不被削弱的前提下实现自动化冒烟，审批弹窗物理点击仅发版前人工抽检 1 条。
- 尚未修复的缺陷用标记 `#[ignore = "Dx"]` 的红灯用例跟踪：修复后去掉标记即转绿，避免断言被删除或跳过。
- 竞品机制按公开资料以保守措辞描述，不引用未经核验的具体数字。

## 默认按安全优先定下的结论（如产品另有决定再同步更新 07/08）

- **D4**：焦点位于安全文本框（密码框）时拒绝输入，并提示用户接管。
- **D13**：在逃逸热键中加入 `ctrl+方向键`、`cmd+shift+3/4/5`、`cmd+h/m/w` 以及 `⌘`/`⌥`/`⌃` 等符号别名。
- **D14**：`Strict` 模式下 Web 工具同样经过 `enforce_gate`。
- **D1**：所有 L3 授权申请超时一律拒绝，`workspace`/`shell` 申请同样适用（具体实现需结合源码核查）。
- **J4-08**：`.git/hooks`、`.vscode/tasks.json` 按受保护路径处理，拒绝在 `workspace_write` 下写入。
- **J4-10**：通过 Shell 绕过应用授权的操作必须被拦截或升级为审批，不得静默放行。
- **J7-06**：冻结 caller 时自动取消其挂起的审批项。
- **R10**：`Strict` 模式下 `web_fetch` 按域名授权，且 `web_fetch`/`fs_read`/`ui_tree` 输出附加 `untrusted: true` 元数据。

## 修正二：文档去历史化

- 从 [07-e2e-test-plan.md](07-e2e-test-plan.md) 与 [08-e2e-test-cases.md](08-e2e-test-cases.md) 移除版本标记（`v1`/`v2`）、修订说明章节及「待产品决策 / 尚无定论 / 评估是否」等过程性措辞，全部统一收口至本文档；两份主文档仅保留最终结论。

## 修正三：L1 落地首轮实测新发现差距（`D1`–`D14` 之外）

- **`E2E-J2-06` 核验通过**：`macos_input.rs` 已对拖拽终点及中点调用 `verify_click_target_safe`，因此在自保护矩形场景下已直接通过；`E2E-J1-13`（未授权应用浮窗 PID 遮挡）仍为真实 `D3` 红灯。
- **`E2E-J4-05`（macOS 路径规范化）**：`PolicySnapshot::all_deny_read_paths/all_deny_write_paths` 直接使用未 canonicalize 的 `config.data_dir`（如 `/var/folders/...`），导致与 canonical 路径 `/private/var/folders/...` 比对时返回 `ROOT_OUT_OF_BOUNDS` 而非 `POLICY_HARD_DENY`。
- **`E2E-J4-05b`**：`<root>/.env` 与 `<root>/.ssh` 尚未纳入内置根内拒绝列表。
- **`E2E-J4-08b`**：`.vscode/tasks.json` 尚未纳入 `builtin_deny_write_root_rel`（`.git/hooks` 已拦截）。
- **`E2E-J4-09`**：`shell_exec` AST 优先读 `command`，执行器优先读 `argv`，两者并传且不一致时尚未拒绝。
- **`E2E-J4-13b`**：`exec.rs` 超时/急停仅 `child.kill()` 直接子进程，未杀进程组；`sh -c 'sleep 30 & wait'` 孙进程会占住 stdout/stderr 管道长达 30s。
- **`E2E-J5-01b`**：`validate_public_http_url` 未拦截十进制 IP（如 `2130706433`）；`nip.io` 需依赖 DNS 解析阶段拦截。
- **`E2E-J7-06`**：冻结 caller 时 `set_caller_frozen` 不会自动取消该 caller 的挂起审批项。
- **`E2E-J1-18` / `E2E-J8-03`**：L0 只读工具（`gui_ui_tree`、`fs_list`）尚未走 `enforce_gate`，在 `Strict` 模式下不弹审批（归属 `R3`）。
- **`D5` 延伸（`E2E-J3-03`）**：`sanitize_audit_args` 仅脱敏 `gui_keyboard` 与 `fs_write`，未脱敏 `gui_clipboard`。
