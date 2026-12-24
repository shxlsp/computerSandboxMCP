# 05 · 两期拆分研发计划与量化验收门禁（Roadmap & DoD）

## 1. 架构决策：为什么必须拆成两期？

**强烈推荐拆成两期（Phase 1 底层核心引擎 + Phase 2 前台完整 UI 对接）**，理由如下：

1. **关注点分离与高危安全先行**：OS 内核沙箱（macOS Seatbelt / Windows AppContainer + Job Object）、20 MiB × 10 滚动审计哈希链、原生 Computer Use 执行器与四层自保、Tailscale 插件化均属于系统级高复杂度工程。一期通过自动化测试、红队用例和 `cs-ctl` CLI + 真实 Muse 联调把底座打穿，避免被 UI 细节分散精力。
2. **契约先行杜绝返工**：[04-mcp-and-ipc-spec.md](./04-mcp-and-ipc-spec.md) 已冻结 Core ↔ UI 的全部 Commands 与 Event Stream，二期开发本质上是给已经过实战验证的引擎套上顶尖交互界面。
3. **关键防返工边界（一期必须包含“极简 Tauri 自保验证壳”）**：
   - 由于 macOS TCC 权限绑定 `.app` Bundle、且自保第一/四层依赖真实窗口句柄（`NSWindow` / `HWND`），一期**不能纯盲写无窗代码**，而是要提前建立最小 Tauri 2 空壳，在一期就实测通过「截屏隐身 + 抗合成点击 + macOS arm64 单架构包体积与常驻内存基线」，确保二期零结构性返工。

---

## 2. Phase 1：底层核心引擎 + 契约冻结 + 最小自保壳（约 2 周）

### P1.1 工程基座、滚动审计与 MCP 网关（Day 1–3）
- [ ] 初始化 Cargo Workspace（8 Crates + 最小 `src-tauri` 壳）与 Release 体积裁剪配置；
- [ ] 实现 `cs-core`：SQLite 状态存储、OS 钥匙串（macOS Keychain / Windows Credential Manager）多 Caller Token 管理、`ArcSwap<PolicySnapshot>` 内存热快照；
- [ ] 实现 `cs-audit`：**严格 20 MiB × 10 文件环形滚动 JSONL 写入器**、跨文件 `rotation_anchor` + SHA-256 哈希链、验真逻辑、敏感字段脱敏中间件、`artifacts/` 独立配额管理；
- [ ] 实现 `cs-mcp`：Streamable HTTP (`/mcp`) + Stdio MCP 2025-06-18 Server 与统一错误码路由。

### P1.2 策略引擎与 Coding Agent 双平台硬沙箱（Day 4–7）
- [ ] 实现 `cs-policy`：L0–L4 风险分类器、三档授权模式、Shell/PowerShell AST 静态分析器、Scoped Session Lease 状态机、审批挂起与超时器；
- [ ] 实现 `cs-sandbox`：
  - 结构化文件工具 `fs_list`/`fs_glob`/`fs_grep`/`fs_read`/`fs_edit`/`fs_write`/`fs_delete`（含 Unified Diff 与回收站恢复映射）+ `workspace_*` 临时 TTL 授权；
  - macOS arm64：Seatbelt SBPL 三档生成 + 本地出网域名白名单代理；
  - Windows x64：AppContainer + Restricted Token + Job Object + 本地出网域名白名单代理；
  - 双平台 Fail-Closed 单元测试与自检命令。

### P1.3 原生 Computer Use、四层自保与沙箱浏览（Day 8–11）
- [ ] 实现 `cs-actuator`：
  - macOS：原生 `AXUIElement`（屏蔽密码框与本应用）、`ScreenCaptureKit`（`SCContentFilter` 排除本应用与黑名单 + 单窗口定向截屏）、主线程 `CGEvent`（`eventSourceUserData` 签名 + `CGWindowListCopyWindowInfo` Hit-Test）；
  - Windows：原生 COM `IUIAutomation`（零 PowerShell）、`WGC/DXGI` + `WDA_EXCLUDEFROMCAPTURE` + 第三方敏感窗遮罩、`SendInput` + `WindowFromPoint` + `LLMHF_INJECTED` 校验；
  - 全局串行队列、`Cmd/Ctrl+Shift+Esc` 急停、App 权限矩阵与毫秒级热撤权熔断；
- [ ] 在最小 Tauri 壳窗口上实测验证四层自保（截屏隐身 + 盲点审批窗坐标拦截 + 模拟点击拒收）；
- [ ] 实现 `cs-web`：`web_fetch` / `web_search` 与完整 SSRF（含 `100.64.0.0/10`）拦截。

### P1.4 内网插件、CLI 运维与 Muse 端到端联调（Day 12–14）
- [ ] 实现 `cs-plugins` 框架与 `plugin-tailscale`（macOS / Windows 双端适配、故障隔离、`tailscale whois` 入审计）；
- [ ] 实现 `cs-ctl` CLI（审批、撤权、急停、日志验真、插件管理）；
- [ ] 完成真实 **Muse → Tailscale → Computer Sandbox MCP** 全链路端到端联调（Coding + GUI + 审计落盘）。

---

## 3. Phase 2：前台 UI 与完整交互对接（约 1.5 周）

### P2.1 Tauri 宿主窗口治理与托盘快控（Day 1–3）
- [ ] 落地 **On-Demand WebView 生命周期管理器**（关窗销毁、审批窗 30s 销毁、HUD 3s 销毁）；
- [ ] 实现系统托盘 5 状态图标 + Quick Popover（总开关、急停、插件绿灯、活跃租约一键掐断、切档）。

### P2.2 悬浮审批窗、顶部 HUD 与物理防自点集成（Day 4–6）
- [ ] 实现 Little Snitch 风格右上角悬浮审批窗（5 类请求差异化渲染：命令/Diff/删除清单/目录或 App 申请/GUI 租约 + 300ms 冷静期 + 纯键盘盲操）；
- [ ] 实现顶部操控态 HUD 胶囊（避开刘海、截屏隐身、实时步数与动作播报、红闪急停反馈）；
- [ ] 接入窗口级抗合成点击（Windows `LLMHF_INJECTED` 拦截、macOS `eventSourceUserData` 拦截）与可选 Touch ID / Windows Hello L3 验证。

### P2.3 主控台 5 大页面与取证回放（Day 7–9）
- [ ] 实现 `Overview`（含 3 步首次 Onboarding 向导）、`Approvals`、`Permissions`（授权 App / 工作区目录 / Agent 身份三联 Tab 与实时热撤权）、`Audit & Forensics`（虚拟滚动 + 10 滚动文件切换 + **截屏红点坐标回放抽屉** + 哈希链一键验真）、`Plugins & Settings`（Tailscale 三段诊断灯与 Muse/Claude/Cursor 配置生成器）。

### P2.4 双平台打包瘦身与终验收（Day 10–11）
- [ ] 构建 macOS arm64 (`.dmg`) 与 Windows x64 (`.msi`/`.exe`) Release 安装包；
- [ ] 执行全套量化门禁验收与安全红队测试。

---

## 4. 量化验收门禁（Definition of Done）

以下硬指标**全部达标**方可发布：

| 验收项 | 硬门禁标准 | 验证方式 |
|---|---|---|
| **安装包体积** | macOS arm64 ≤ 50 MB（目标 ≤ 20 MB）；Windows x64 ≤ 50 MB（目标 ≤ 16 MB） | Release 构建产物体积实测 |
| **常态后台内存** | 关闭主窗口且无待审批 60 秒后，进程树总 RSS **≤ 25 MB** | macOS `Activity Monitor`/`vmmap` + Windows Task Manager 实测 |
| **滚动审计合规** | 连续写入 > 250 MB 日志后，目录内严格保持 **≤ 10 个文件、单文件 ≤ 20 MiB**，总占用 ≤ 200 MiB，且 `audit verify` 跨文件哈希链 100% 通过 | 自动化压力测试脚本 + 哈希链验真 |
| **截屏自保红队** | 打开主控台、审批窗、HUD 后调用 `gui_screenshot`，**返回图像中完全不可见本应用任何窗口** | macOS arm64 & Windows x64 实测肉眼 + 像素比对 |
| **防自点击红队** | 已知审批窗屏幕坐标，直接调用 `gui_mouse(click)` 盲点「批准」按钮，100% 被 L4 拦截；即使强行发送合成事件，审批窗也 100% 拒收 | 红队自动化测试用例 |
| **实时撤权红队** | Agent 持有 WeChat 租约高频操作时，本地 UI 点「立即撤权」，下一条指令 **< 50ms** 返回 `PERMISSION_REVOKED` 且无卡键 | 并发压测用例 |
| **双平台沙箱红队** | 通过 `shell_exec` 与 `fs_*` 尝试读 `~/.ssh`、写 `.git/hooks`、访问 `100.64.0.1`、绕过回收站真删，双系统 100% Fail-Closed 拦截 | macOS + Windows 沙箱自检套件全绿 |
