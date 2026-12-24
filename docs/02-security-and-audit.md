# 02 · 安全架构、自保专项与滚动审计设计（Security & Audit Spec）

## 1. 威胁模型（Threat Model）

| 威胁编号 | 攻击面 / 场景 | 典型攻击手法 | 本系统纵深防线 |
|---|---|---|---|
| **T1** | 间接 Prompt Injection | 网页/代码注释诱导 Agent 执行 `rm -rf ~`、`curl \| sh` 或读取 `~/.ssh/id_rsa` | OS 硬沙箱（Seatbelt / AppContainer）+ Deny-Beats-Allow + AST 风险分级 + L3 强制确认 |
| **T2** | **GUI 沙箱逃逸** | Agent 通过 `gui_open_app` 打开 Terminal、按 `Cmd+Space` 呼出 Spotlight、或在终端窗口键入命令绕过命令沙箱 | 内置不可删 `gui_deny_apps` 黑名单 + 默认 App 白名单 + 逃逸快捷键拦截 + 前台进程强校验 |
| **T3** | **Self-Attack（自操控审批）** | Agent 通过截屏看到审批窗坐标或 Token，再用 `gui_mouse` 盲点右上角「批准」按钮或按回车自批 | **四层 OS 级自保体系**（视觉隐身 + 控件树隔离 + Z-Order 坐标禁区 + 物理级抗合成点击） |
| **T4** | TOCTOU 窗口切换竞态 | 检查前台 App 通过的 10ms 内弹窗切出，导致点击落在敏感窗或审批窗上 | 点击前毫秒级 Z-Order Hit-Test + 审批窗 300ms 防抖 + `LLMHF_INJECTED` / `eventSourceUserData` 拒收 |
| **T5** | SSRF / Tailnet 穿透 | 恶意网页 302 重定向到 `127.0.0.1:port/mcp` 或 `100.64.x.x` 内网服务 | 逐跳 DNS/IP 校验（含 `100.64.0.0/10`）+ 本地出网域名代理 + Headless 沙箱隔离 |
| **T6** | 审计篡改与敏感凭据泄露 | Agent 删除/篡改审计日志，或日志明文记录 Bearer Token / 密码框内容 | 审计目录硬编码沙箱 `deny_read + deny_write` + 跨文件 SHA-256 哈希链 + 强制脱敏中间件 |

---

## 2. 指令五级风险分类与 Scoped Session Lease

### 2.1 L0–L4 五级风险矩阵

| 风险等级 | 定义 | 典型工具 / 行为 | `Relaxed` | `Standard`（默认推荐） | `Strict` |
|---|---|---|---|---|---|
| **L0 · Safe Read** | 严格边界内只读 | `fs_list/glob/grep/read`、`git status/log/diff`、授权 App 内 `gui_ui_tree`、`web_search` | 自动 | 自动 | 本地确认 |
| **L1 · Scoped Write** | 沙箱工作区内局部写/构建 | `fs_edit/write`（非覆写敏感文件）、`shell_exec` 构建/测试档（无网） | 自动 | 通知+延迟取消 / 可配确认 | 本地确认 |
| **L2 · Privacy / Network / GUI** | 隐私读取、可控外联、GUI 动作 | `gui_screenshot`、`gui_clipboard(read/write)`、`gui_mouse`、`gui_keyboard`、`gui_open_app`、`shell_exec` 联网档、`web_fetch` 非白名单域名 | 租约 / 延迟取消 | **本地确认（GUI 支持租约）** | 本地确认 |
| **L3 · Destructive / Escalation** | 删除、覆写、扩权申请 | `fs_delete`、覆写已有文件、`workspace_request_access`、`app_request_access`、高危 AST 命令 | **强制本地确认** | **强制本地确认** | **强制本地确认** |
| **L4 · Hard Deny** | 绝对禁止与自保红线 | 读凭据目录（`~/.ssh`/Keychain/DPAPI/Token）、写 `.git/hooks` 或系统启动项、**截屏或操作本应用**、打开终端逃逸、命中黑名单快捷键 | **直接硬拒绝（不弹窗）** | **直接硬拒绝（不弹窗）** | **直接硬拒绝（不弹窗）** |

### 2.2 Scoped Session Lease（作用域租约状态机）

为避免 10 步 GUI 操作连续弹 10 次窗造成审批疲劳，同时杜绝“一次授权放飞全机”，引入**严格单 App 绑定、有时间与步数双上限**的租约状态机：

```mermaid
stateDiagram-v2
    [*] --> Idle: 无活跃租约
    Idle --> PendingApproval: Agent 发起 GUI 写操作 (L2)
    PendingApproval --> ExecutedOnce: 用户点「允许本次」
    ExecutedOnce --> Idle: 单步完成
    PendingApproval --> ActiveLease: 用户点「授予租约 (默认 5min / 20步, 锁定当前 App)」
    PendingApproval --> Idle: 拒绝 / 超时

    ActiveLease --> ActiveLease: 同目标 App 常规操作 (剩余步数 -1, HUD 实时播报)
    ActiveLease --> Revoked: 检测到跨 App 切换 / 命中高危快捷键
    ActiveLease --> Revoked: 用户在本地 UI 撤销该 App 授权
    ActiveLease --> Revoked: 触发全局物理急停 (Cmd/Ctrl+Shift+Esc)
    ActiveLease --> Expired: 时间到期 或 步数归零
    Revoked --> Idle: 立即中止在途动作 + 写审计
    Expired --> Idle: 写审计
```

---

## 3. 三维本地权限管控与毫秒级热撤权

### 3.1 目标桌面 App 权限矩阵（随时授权、随时取消）

- **强标识绑定**：
  - macOS：`bundle_id`（如 `com.tencent.xinWeChat`）+ 可选 Code Signing TeamID；
  - Windows：规范化 `exe_path` + AUMID / Authenticode 签名主体。
- **每 App 四项细粒度能力开关**：
  1. `can_observe`：允许 `gui_ui_tree` 与单窗口 `gui_screenshot`；
  2. `can_input`：允许 `gui_mouse` 与 `gui_keyboard`；
  3. `can_clipboard`：允许在该 App 激活时操作剪贴板；
  4. `can_launch`：允许 `gui_open_app` 拉起或聚焦该 App。
- **不可移除的内置 `gui_deny_apps` 自保黑名单**：
  - 本应用自身（`ComputerSandboxMCP`）、叠号；
  - 终端与脚本宿主：`Terminal`、`iTerm2`、`Warp`、`Alacritty`、`Kitty`、`WezTerm`、`WindowsTerminal`、`cmd.exe`、`powershell.exe`、`pwsh.exe`、`Script Editor`、`Automator`、`Shortcuts`；
  - 凭据与系统核心：`Keychain Access`、`Passwords`、`1Password`、`Bitwarden`、`KeePass`、`System Settings`、`regedit.exe`、`mmc.exe`、`Taskmgr.exe`、`Activity Monitor`；
  - 全局启动器：`Spotlight`、`Raycast`、`Alfred`。
- **毫秒级热撤权链路**：
  用户在本地 UI 点击任意 App 的「立即撤权」→
  1. 写入 SQLite 并原子替换 `ArcSwap<PolicySnapshot>`（**0ms 生效**）；
  2. 立即吊销绑定该 App 的所有 `ActiveLease`；
  3. 触发该 App 正在执行任务的 `CancellationToken`，并强制释放所有已按下的修饰键（防止撤权瞬间卡死 `Cmd`/`Ctrl`/`Shift`）；
  4. 推送 `permission:revoked` 事件更新托盘/HUD，并写入高优先级审计事件。

### 3.2 多 Caller Agent 身份与 RBAC
- 每个外部 Agent（如 `muse-main`、`muse-worker`、`claude-desktop`、`cursor`）拥有独立 Caller ID、独立高熵 Bearer Token（≥ 256-bit，存系统钥匙串）、独立权限 Profile（可限制该 Caller 仅能访问指定能力域、指定目录与指定 App）；
- 本地 UI 支持一键 **冻结（Freeze）**、**轮换 Token** 或 **永久吊销（Revoke）**，即时踢断在途请求并强杀该 Caller 启动的沙箱子进程。

### 3.3 工作区目录（Roots + TTL + Deny-Beats-Allow）
- 常驻目录由用户在本地 UI 添加；工作区外目录必须由 Agent 调 `workspace_request_access(path, reason)` 触发 L3 强制确认，批准后仅在内存生效（默认 TTL 24 小时，重启或手动回收即失效）；
- 敏感路径（文件系统根目录、用户主目录 `$HOME` 本身、系统目录、`~/.ssh`、`~/.aws`、`~/.gnupg`、本应用配置/审计/密钥目录）在服务端直接 L4 拒绝，**不弹审批窗**。

---

## 4. 安全专项：本应用防截屏 / 防操作四层 OS 级自保设计

> **设计目标**：让 `ComputerSandboxMCP` 自身对所有 Agent 做到**“看不见（截屏隐身）、读不到（控件树屏蔽）、点不着（坐标禁区）、点中了也无效（物理抗合成输入）”**。

### 第一层：视觉隐身（截屏彻底过滤本应用）

| 平台 | 技术方案 | 实现细节 |
|---|---|---|
| **macOS (arm64, 14+)** | **`ScreenCaptureKit` (`SCContentFilter`)** + **`NSWindow.sharingType = .none`** | 1. 全屏截屏时通过 `SCShareableContent` 获取运行中应用列表，构造 `SCContentFilter(display:excludingApplications:exceptingWindows:)`，**将本应用 `pid`/`bundle_id` 及所有 `gui_deny_apps` 全部加入 `excludingApplications`**，由 macOS WindowServer 在 GPU 合成层直接剔除，露出背后正常窗口；<br>2. 操控单一白名单 App 时优先采用 `SCContentFilter(desktopIndependentWindow:)` 仅截取目标窗口；<br>3. 本应用全部 `NSWindow`（主控台、审批窗、HUD、Popover）同时设置 `sharingType = .none`，作为兼容层二次兜底。 |
| **Windows (x64, Win10 2004+)** | **`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`** + **第三方黑名单窗口遮罩** | 1. 本应用每个窗口创建后立即调用 `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`，Windows DWM 合成器在任何 DXGI/WGC/GDI 截屏中自动将本应用彻底透明隐身；<br>2. 对其他第三方黑名单敏感窗（如 1Password、系统设置），截屏后通过 `EnumWindows` + `DwmGetWindowAttribute(DWMWA_EXTENDED_FRAME_BOUNDS)` 按 Z-Order 计算可见矩形区域，在 JPEG 编码前涂黑遮罩（Redaction Mask），并在响应元数据中标记 `redacted_count`。 |

### 第二层：控件树隔离（UI Tree Self-Exclusion）
- `gui_ui_tree` 入口实时检查前台窗口 PID：若 `pid == self_pid` 或命中 `gui_deny_apps`，直接返回 `SELF_PROTECTED`（L4 拒答 + 审计记录）；
- 递归遍历控件树时硬编码跳过任何属于 `self_pid` 的节点，并屏蔽密码输入框值（`AXSecureTextField` / `UIA_IsPasswordPropertyId == true`）。

### 第三层：键鼠操控禁区（执行前毫秒级 Hit-Test 与焦点校验）
- **鼠标坐标禁区**：任何 `gui_mouse`（move / click / double_click / right_click / drag / scroll）执行前，使用绝对屏幕坐标 `(abs_x, abs_y)`（拖拽同时校验起点、终点与路径采样点）做 OS 级顶层窗口归属检查：
  - **macOS**：`CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements])` 按 Z-Order 查找覆盖该坐标的最顶层可见窗口 PID，并显式比对本应用所有 `NSWindow.frame` 与菜单栏托盘图标区域；
  - **Windows**：`WindowFromPoint` → `GetAncestor(GA_ROOT)` → `GetWindowThreadProcessId`，并显式比对本应用所有 `GetWindowRect` 矩形；
  - **凡命中本应用任意窗口或任意 `gui_deny_apps` 窗口，直接 L4 `HARD_DENY`，不发送任何输入事件！**
- **键盘焦点与逃逸热键过滤**：执行 `gui_keyboard` 前强校验键盘焦点窗口 PID 必须等于已授权目标 App 且非 `self_pid`；默认拦截 `Cmd+Space`、`Win`、`Cmd+Tab`、`Alt+Tab`、`Cmd+Option+Esc`、`Cmd+Q`、`Alt+F4`、`Ctrl+Alt+Del`。

### 第四层：物理级抗合成点击（Anti-Synthetic-Input Guard）
- **Windows 硬件级校验**：审批窗所在线程挂载低级输入检测或消息检查，识别 Windows 内核为所有 `SendInput` / `mouse_event` / `keybd_event` 注入事件自动附加的 **`LLMHF_INJECTED` / `LLKHF_INJECTED`** 标志位——**审批窗无条件丢弃所有带 `INJECTED` 标记的鼠标与键盘事件，仅响应真实物理硬件输入**。
- **macOS 来源签名校验 + 冷静期 + 生物认证**：
  1. 本应用 `cs-actuator` 发出的所有 `CGEvent` 均写入进程启动时随机生成的 64-bit `eventSourceUserData` 魔法签名；审批窗的本地 `NSEvent` 监听到携带该签名（或非物理 HID 来源）的事件直接丢弃；
  2. 审批窗弹出后前 **300ms 冷静期**忽略所有点击与回车，彻底消除窗口刚弹出时的竞态误触；
  3. L3 最高危操作（真删、新增常驻目录/App 授权、吊销保护项）可选开启 **macOS Touch ID (`LocalAuthentication`) / Windows Hello (`UserConsentVerifier`)** 硬件级确认。

---

## 5. 20 MiB × 10 文件滚动审计系统详设（`cs-audit`）

### 5.1 滚动策略与存储规格

- **文件命名与上限**：
  - 当前活跃文件：`audit.jsonl`
  - 历史滚动归档：`audit.01.jsonl`（最新归档）→ `audit.02.jsonl` → … → `audit.09.jsonl`（最旧归档）
  - 单文件硬上限：**`20 * 1024 * 1024` 字节（20 MiB）**
  - 文件总数硬上限：**10 个文件**（1 个活跃 + 9 个归档，**磁盘总占用严格 ≤ 200 MiB**）
- **原子写入与轮转流程**：
  1. 业务线程通过有界异步通道（`tokio::sync::mpsc`，背压保护，L3/L4 同步等待落盘确认）将事件发给单线程 `RollingAuditWriter`；
  2. 脱敏中间件处理敏感字段 → 计算 `entry_sha256 = SHA256(prev_sha256 || canonical_json)` → 序列化为单行 UTF-8 JSON + `\n`；
  3. 若 `active_file_len + line.len() > 20 MiB`：
     - 对当前 `audit.jsonl` 执行 `flush()` + `sync_data()`，记录尾行 `tail_sha256`；
     - 删除 `audit.09.jsonl`（若存在），反向重命名 `08→09 ... 01→02`，将 `audit.jsonl` 重命名为 `audit.01.jsonl`；
     - 创建新 `audit.jsonl`（`0600` 权限），首行写入 `rotation_anchor` 事件（记录 `prev_file_tail_sha256`、`rotated_from`、`global_seq`）；
     - 写入本次新事件。

### 5.2 完整 JSONL 事件 Schema

```json
{
  "seq": 20491,
  "ts": "2026-12-23T22:30:11.204Z",
  "trace_id": "tr_01JGQX9A2B",
  "caller": "muse-suona",
  "peer": "tailscale:muse-vm-01 (100.64.0.12)",
  "domain": "gui",
  "tool": "gui_mouse",
  "risk": "L2",
  "decision": "allow",
  "gate": "lease:ls_82a1",
  "target": {
    "app_id": "com.tencent.xinWeChat",
    "app_name": "WeChat",
    "pid": 4821,
    "window_title": "文件传输助手"
  },
  "args": {
    "action": "click",
    "x": 612,
    "y": 845,
    "abs_x": 1102,
    "abs_y": 760
  },
  "result": {
    "ok": true,
    "duration_ms": 14,
    "error_code": null
  },
  "artifact_id": "art_20261223_20491",
  "prev_sha256": "9c1185a5c5e9fc54...",
  "entry_sha256": "4e07408562bedb8b..."
}
```

### 5.3 脱敏、视觉证据与外部审计扩展

1. **强制脱敏中间件**：在序列化之前递归扫描 `args` 与 `result`——自动将 `Bearer *`、`sk-*`、`ghp_*`、`password/token/secret/cookie/api_key` 字段值替换为 `<REDACTED>`；对 `gui_keyboard(type)` 超过 16 字符的文本仅记录前 8 字摘要 + 字符数 + `text_sha256`，绝不落盘密码。
2. **视觉证据包独立配额**：每次返回给 Agent 的截屏与关键 GUI 写操作前后缩略图存入 `audit/artifacts/YYYY-MM-DD/<artifact_id>.jpg`，独立按 FIFO 维持默认 **200 MiB / 7 天**上限，绝不挤占 20 MiB × 10 主日志滚动窗口。
3. **可插拔 `AuditSink` Trait**：本地滚动 JSONL 为必选主存储；支持异步挂载外部 Sink（Webhook 告警、Syslog RFC 5424、OpenTelemetry OTLP、本地 SQLite 全文索引），外推失败自动重试/丢弃而不影响本地主日志落盘与验真。
