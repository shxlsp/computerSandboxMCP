# 03 · 前台 UI 与交互详细设计（UI & UX Design Specification）

## 1. 竞品对标与设计哲学

本应用的交互设计综合四类业内顶尖产品的最佳范式，核心目标是**“常态隐形零打扰、操控透明高掌控、审批极速高信息密度、审计回放一目了然”**：

| 对标竞品 | 借鉴的核心设计范式 | 在本应用中的具体落点 |
|---|---|---|
| **Little Snitch / LuLu** | 极速、信息密度极高的安全防火墙弹窗与规则管理 | 右上角悬浮审批窗：一眼看清「谁 → 对什么目标 → 做什么 → 授权粒度」，支持纯键盘盲操（`Enter`/`Esc`） |
| **1Password / Raycast / Tailscale** | 极致克制、响应极快的菜单栏 / 系统托盘快控 | 常驻系统托盘 Popover：总开关、内网插件绿灯、活跃租约倒计时一键掐断、切档无需开主窗口 |
| **Claude Code / Cursor** | 面向开发者的结构化 Diff 与沙箱上下文呈现 | 文件修改类审批内嵌折叠 Unified Diff；命令审批突出显示沙箱档位标签与实际可写目录边界 |
| **Anthropic Computer Use / macOS 隐私胶囊** | 实时防黑盒操控指示与一键物理急停 | 屏幕顶部居中微型操控态 HUD 胶囊（呼吸红点 + 当前操作 App/步数 + 红色急停按钮），截屏隐身 |

### 视觉 Design Tokens
- **主题**：默认跟随系统暗色/浅色模式（Dark / Light），支持手动切换；采用细腻半透明毛玻璃背景（macOS Vibrancy / Windows Mica-Acrylic 降级纯色）。
- **语义色**：
  - 安全/放行：`#22C55E`（Emerald）
  - 待审/中危 L2：`#F59E0B`（Amber）
  - 高危 L3 / 急停 / 拒绝 / 操控中：`#EF4444`（Red）
  - 硬自保 L4 / 系统锁定：`#8B5CF6`（Violet）
  - 内网插件就绪：`#0EA5E9`（Sky）
- **排印**：界面无衬线使用系统原生字体（`-apple-system` / `Segoe UI`），所有命令、路径、Hash、JSON、Diff 强制使用等宽字体（`SF Mono` / `Cascadia Mono` / `JetBrains Mono`）。

---

## 2. On-Demand WebView 窗口生命周期与内存契约

为了死守**常态后台内存 ≤ 25 MB**，前台严格划分 5 类组件/窗口形态及其销毁策略：

| 窗口形态 | 创建时机 | 窗口属性 | 自保隐身 | 自动销毁时机 | 内存占用 |
|---|---|---|---|---|---|
| **1. System Tray（原生托盘图标）** | 应用启动即常驻 | 纯 Rust 原生 Tray（零 WebView） | N/A | 随应用退出 | ~1 MB |
| **2. Tray Quick Popover** | 点击托盘图标时创建 | 无边框浮窗、失焦自动关闭 | `sharingType=.none` / `WDA_EXCLUDEFROMCAPTURE` | 失焦关闭后 **5s** 销毁 WebView | 仅打开时 ~40 MB |
| **3. Floating Approval Card** | 收到 `approval:created` 事件时创建 | 右上角置顶、**不抢当前应用焦点**、抗合成点击 | 同上（截屏完全隐身） | 审批队列清空后 **30s** 自动销毁 | 仅审批时 ~45 MB |
| **4. Top Control HUD Capsule** | 存在活跃 GUI 租约或 GUI 动作执行时创建 | 主屏顶部居中（避开 macOS 刘海）、不抢焦点、点击穿透空白区 | 同上（截屏完全隐身） | 租约结束/急停后 **3s** 自动销毁 | 仅操控时 ~35 MB |
| **5. Main Console（主控台）** | 用户点「打开控制台」时创建 | 标准窗口，最小尺寸 `980 × 640` | 同上（截屏完全隐身） | 点击关闭按钮立即 **`destroy()`** | 仅打开时 ~75 MB |

---

## 3. 四大核心交互形态详细设计

### 3.1 System Tray & Quick Popover（托盘快控面板）

#### 托盘图标 5 种状态
1. **绿盾**：服务正常、无待审批、无活跃 GUI 操控；
2. **橙盾 + 数字角标**：存在 `N` 条待审批请求；
3. **红点呼吸盾**：Agent 正在持有 GUI 租约或执行键鼠操控；
4. **灰盾**：用户已点击「全局暂停」（拒绝一切新 MCP 调用）；
5. **红感叹号盾**：沙箱异常或已启用的内网插件（如 Tailscale）断线。

#### Quick Popover 线框图（宽度 `340px`）
```text
┌─────────────────────────────────────────────┐
│ 🛡️ Computer Sandbox MCP      [暂停] [🚨急停] │
├─────────────────────────────────────────────┤
│ ● 核心网关  127.0.0.1:8931        运行中     │
│ ● Tailscale https://mac.ts.net/mcp  [复制]   │
├─────────────────────────────────────────────┤
│ 活跃操控 / 租约 (1)                          │
│ ┌─────────────────────────────────────────┐ │
│ │ 🔴 muse-suona → WeChat                  │ │
│ │ 租约剩余 03:42 · 步数 6/20     [立即掐断] │ │
│ └─────────────────────────────────────────┘ │
├─────────────────────────────────────────────┤
│ 待审批 (2)                        [去处理 →] │
│ 权限模式:  (Strict) [● Standard] (Relaxed)  │
├─────────────────────────────────────────────┤
│ [ 打开主控台 ]                [ 退出应用 ]   │
└─────────────────────────────────────────────┘
```

---

### 3.2 Floating Approval Card（右上角悬浮审批窗）

- **定位**：屏幕右上角留白 `16px`，宽度 `420px`，多条待审批时顶部显示分页切换器（`1 / 3  ◀ ▶`），新到 L3 破坏性请求自动置顶高亮。
- **防误点保护**：弹出后前 `300ms` 按钮呈灰色冷却态（防竞态盲点）；收到模拟合成输入（`LLMHF_INJECTED` / 本应用 `CGEvent`）时拒绝响应并记录 L4 安全警告。
- **全键盘快捷键**：`Enter` 允许本次、`Cmd/Ctrl+Enter` 授予租约（仅 GUI L2）、`Esc` 拒绝。
- **按请求类型动态适配内容区**：

```text
┌────────────────────────────────────────────────────────┐
│ ⚠️ 待审批 · L2 GUI 操控      Caller: muse-suona   1/2  │
├────────────────────────────────────────────────────────┤
│ 目标应用: [💬 WeChat]  com.tencent.xinWeChat            │
│ 请求动作: 点击鼠标 (612, 845) — "发送按钮"              │
│ 窗口标题: 文件传输助手                                  │
│ ────────────────────────────────────────────────────── │
│ [▶ 展开查看完整脱敏参数 JSON]                           │
│                                                        │
│ ⏱️ 剩余确认时间 01:48  ██████████████░░░░░░             │
├────────────────────────────────────────────────────────┤
│ [ 拒绝 (Esc) ]  [ 允许本次 (↵) ]  [ 批 5min/20步租约 ] │
└────────────────────────────────────────────────────────┘
```

不同请求类型的差异化渲染规则：
1. **CLI 命令（`shell_exec`）**：显示沙箱档位徽章（`只读` / `工作区可写` / `联网·限域名`）、工作目录 `cwd`、语法高亮命令预览。
2. **文件写入/修改（`fs_edit` / `fs_write`）**：内嵌可展开的 **Unified Diff**（绿增红删行高亮），若覆盖已有文件则显示黄色提示「旧版本将先移入回收站」。
3. **文件删除（`fs_delete`）**：红色边框 + 文件数/总字节统计 + 前 8 条路径清单 + 「移入回收站（可恢复）」徽章；**不提供租约按钮，仅支持单次确认**。
4. **目录/App 扩权申请（`workspace_request_access` / `app_request_access`）**：高亮展示目标路径或 App 图标 + Agent 填写的 `reason` + 下拉选择临时授权 TTL（`30 分钟` / `2 小时` / `24 小时`，重启失效）。
5. **GUI 操控（`gui_mouse` / `gui_keyboard` / `gui_clipboard` / `gui_open_app`）**：显示目标 App 图标、`bundle_id`/`exe_path`、归一化与绝对坐标、动作摘要及「允许本次 / 授予 5min 20步单 App 租约 / 拒绝」。

---

### 3.3 Top Control HUD Capsule（顶部操控态灵动胶囊）

当 Agent 持有活跃 GUI 租约或正在执行键鼠/截屏动作时，屏幕顶部正中出现（macOS 自动下移避开刘海，Windows 贴顶 `10px`），不抢焦点、截屏完全隐身：

```text
          ╭─────────────────────────────────────────────────────────────────╮
          │ 🔴 muse-suona 正在操控 [💬 WeChat] · 7/20 · 键入文本  [🚨 急停 ⌘⇧⎋] │
          ╰─────────────────────────────────────────────────────────────────╯
```

- 按下全局急停热键（macOS `⌘⇧⎋` / Windows `Ctrl+Shift+Esc`）或点击红色急停按钮后：胶囊瞬间变红闪烁提示 `已急停：所有租约已撤销，在途任务已终止`，3 秒后自动淡出销毁。

---

### 3.4 Main Console（主控台 5 大页面详设）

整体采用 **左侧固定导航栏（`200px`）+ 右侧内容区** 布局，左下角常驻权限模式徽章与版本号。

#### Page 1 · 总览（Overview）与首次引导（Onboarding）
- **首次启动 Onboarding 向导（3 步闭环，可跳过但会高亮未就绪项）**：
  1. **系统权限与沙箱自检**：macOS 检测辅助功能 & 屏幕录制 TCC 状态（提供「前往系统设置」直达按钮 + 实时轮询打勾）与 `sandbox-exec` 可用性；Windows 检测 AppContainer 与 Job Object 可用性；
  2. **配置首个工作区目录**：拖拽或选择允许 Agent 访问的项目目录（明确提示 `$HOME` 与凭据目录受内置保护）；
  3. **创建首个 Agent Token**：输入名称（如 `Muse`），一次性展示 Bearer Token 并提供一键复制给 Muse / Claude Desktop / Cursor 的标准 MCP JSON 片段。
- **常态总览布局**：
  - 顶部 4 张状态卡：`核心网关 (127.0.0.1)`、`内核沙箱健康`、`系统权限 (TCC/AppContainer)`、`内网插件 (Tailscale)`；
  - 中部：**活跃会话与 GUI 租约实时监控条**（实时显示连接中的 Agent、活跃租约剩余时间/步数、一键「掐断」）；
  - 底部：今日调用统计（总调用 / 自动放行 / 人工批准 / 拦截 L4）与最近 5 条高危事件速览。

#### Page 2 · 审批中心（Approvals）
- 上半区：待审批列表（与悬浮窗实时双向同步，支持展开大屏查看完整 Diff / 删除清单）；
- 下半区：审批历史记录表 + 策略参数快速调整（`permission_mode` 切换、确认超时秒数、延迟取消秒数、默认 GUI 租约时长与步数上限）。

#### Page 3 · 权限管控中心（Permissions）—— 三联 Tab
1. **Tab A：授权 App（Target App Permissions）**
   ```text
   [ + 添加本地应用 ]   搜索已授权应用...            默认策略: [严格白名单 ▾]
   ┌───────────────────────────────────────────────────────────────────────┐
   │ 应用名称 / 强标识          │ 感知 │ 键鼠 │ 剪贴板 │ 拉起 │ 有效期    │ 操作      │
   ├───────────────────────────┼──────┼──────┼────────┼──────┼───────────┼──────────┤
   │ 💬 WeChat                 │  ☑   │  ☑   │   ☑    │  ☑   │ 租约 3m42s│ [立即撤权]│
   │    com.tencent.xinWeChat  │      │      │        │      │           │          │
   │ 🌐 Google Chrome          │  ☑   │  ☐   │   ☐    │  ☑   │ 临时 22m  │ [立即撤权]│
   │    com.google.Chrome      │      │      │        │      │           │          │
   └───────────────────────────────────────────────────────────────────────┘
   🔒 系统自保黑名单（硬编码不可解除）: ComputerSandboxMCP, Terminal, iTerm2,
      1Password, Keychain Access, System Settings, Spotlight ... [查看全部]
   ```
   - 点击「+ 添加本地应用」弹出系统原生已安装 App 选择器（自动读取 App 图标与 `bundle_id` / `exe_path` + 签名信息）；
   - 点击任意勾选框或「立即撤权」**0ms 生效**并弹轻量 Toast 反馈（如「已撤销 WeChat 授权并终止 1 个活跃租约」）。
2. **Tab B：工作区目录（Workspace Roots）**
   - 常驻 `roots` 列表（支持拖拽文件夹添加、移除）；
   - 临时目录授权区（显示由哪个 Caller 申请、申请理由、剩余倒计时、一键「立即回收」）；
   - Deny 保护区：置顶只读展示内置不可删规则（`~/.ssh`, `~/.aws`, `.git/hooks`, 本应用目录等），下方支持用户追加自定义禁读/禁写路径。
3. **Tab C：Agent 身份（Caller Identity & RBAC）**
   - 卡片/列表展示所有已注册 Agent（名称、绑定能力模板、最近活跃时间、状态灯）；
   - 操作：新建 Agent（生成一次性 Token + 导出 Muse/Claude/Cursor 配置）、**冻结（临时禁连）**、**轮换 Token**、**吊销**。

#### Page 4 · 审计与取证回放（Audit & Forensics）
```text
筛选: [文件: audit.jsonl (14.2/20MB) ▾] [Caller ▾] [域 ▾] [L0-L4 ▾] [决策 ▾] [🔍 搜索]
                                                [✓ 校验哈希链]  [导出审计包]
┌─────────────────────────────────────────────┬──────────────────────────────────┐
│ 时间       Caller  域   工具        决策     │ 🔍 取证详情 (seq #20491)         │
├─────────────────────────────────────────────┤ 决策: allow (lease:ls_82a1)      │
│ 22:30:11  muse    GUI  gui_mouse   ● allow  │ 目标: WeChat (pid 4821)          │
│ 22:30:09  muse    GUI  gui_shot    ● allow  │ ┌──────────────────────────────┐ │
│ 22:29:50  muse    CLI  shell_exec  ● allow  │ │  [截屏证据画布]              │ │
│ 22:28:12  muse    GUI  gui_mouse   ● deny   │ │         ⊕ (612, 845)         │ │
│  (虚拟滚动列表，流畅支撑 10 万条记录)         │ │     红点十字准星标注点击位置  │ │
│                                             │ └──────────────────────────────┘ │
│                                             │ 脱敏参数 JSON / 沙箱 Profile Hash │
│                                             │ prev_sha256: 9c1185... ✓ 已验证  │
└─────────────────────────────────────────────┴──────────────────────────────────┘
```
- 支持在下拉框中无缝切换查看 10 个滚动日志文件（`audit.jsonl` ~ `audit.09.jsonl`），也支持跨文件聚合检索；
- 点击「校验哈希链」逐文件验证所有 `prev_sha256` / `entry_sha256` 与 `rotation_anchor`，给出“完整未篡改”或“第 N 文件第 M 行异常”精确报告。

#### Page 5 · 插件与设置（Plugins & Settings）
- **内网插件区**：卡片式管理（首推内置 `Tailscale 插件`：开关、三段诊断灯 `安装 → 登录 → Serve 转发`、一键启停、暴露地址与 Muse 接入片段复制、预留 Cloudflare Tunnel / WireGuard 扩展插槽）；
- **安全与审计设置**：滚动日志配额显示（默认 20 MiB × 10，可调上限）、视觉证据保留天数、外部 Audit Sink Webhook 配置、L3 生物识别认证开关（Touch ID / Windows Hello）、抗合成点击状态只读展示、开机自启开关。

---

## 4. 三条核心端到端交互时序

### 动线 1：Onboarding 首次接入 Muse
```mermaid
sequenceDiagram
    actor User as 用户
    participant UI as Onboarding 向导
    participant Core as Rust Core
    participant TS as plugin-tailscale
    participant Muse as 云端 Muse

    User->>UI: 打开主控台，进入步骤 1 (系统自检)
    UI->>Core: cmd run_self_check()
    Core-->>UI: Sandbox OK / TCC 待授权
    User->>UI: 授予 macOS 辅助功能 & 录屏权限
    User->>UI: 步骤 2 添加工作区目录 /Projects
    UI->>Core: cmd add_static_root("/Projects")
    User->>UI: 步骤 3 创建 Caller "muse-main"
    Core-->>UI: 返回一次性 rawTokenOnce
    User->>UI: 开启 Tailscale 插件并复制 Muse MCP 配置
    UI->>TS: cmd toggle_plugin("tailscale", true)
    TS-->>UI: Ready (https://mac.ts.net/mcp)
    Muse->>Core: POST /mcp (Bearer Token)
    Core-->>Muse: 200 OK (tools/list 返回 22 个工具)
```

### 动线 2：GUI 租约授权 → 操控播报 → 中途撤权/急停
```mermaid
sequenceDiagram
    actor User as 用户
    participant Muse as 云端 Muse
    participant Core as Rust Core 网关
    participant UI as 悬浮窗 / HUD / 主控台

    Muse->>Core: tools/call app_request_access(WeChat, reason)
    Core->>UI: event approval:created (L3)
    UI-->>User: 弹出右上角审批窗 (隐身防截屏)
    User->>UI: 点击「临时授权 30 分钟」
    UI->>Core: cmd resolve_approval(approve_ttl, 30m)
    Core-->>Muse: approved

    Muse->>Core: tools/call gui_mouse(click, WeChat)
    Core->>UI: event approval:created (L2)
    User->>UI: 点击「授予 5min/20步 租约」
    Core->>UI: event hud:state_changed (active, 1/20)
    Note over UI: 顶部弹出红色操控态 HUD 胶囊
    Core-->>Muse: ok (后续同 App 操作在租约内自动执行并更新 HUD)

    User->>UI: 按下 Cmd/Ctrl+Shift+Esc (或在权限页点「立即撤权」)
    UI->>Core: cmd trigger_emergency_stop / revoke_app_permission
    Core->>Core: 0ms 更新 ArcSwap + 撤销租约 + 释放修饰键 + 写审计
    Core-->>Muse: error EMERGENCY_STOPPED / PERMISSION_REVOKED
    Core->>UI: event hud:state_changed (stopped)
```

### 动线 3：事后审计回放与哈希链验真
```mermaid
sequenceDiagram
    actor User as 用户
    participant AuditUI as Audit & Forensics 页面
    participant Core as Rust Core (cs-audit)

    User->>AuditUI: 选择 audit.01.jsonl 并筛选 risk=L2/L3
    AuditUI->>Core: cmd query_audit_logs(fileName, risk, limit=50)
    Core-->>AuditUI: 返回分页事件列表
    User->>AuditUI: 点击某条 gui_mouse 记录
    AuditUI->>Core: cmd get_audit_artifact(artifact_id)
    Core-->>AuditUI: 返回截屏 JPEG + 点击坐标 Overlay
    AuditUI-->>User: 渲染截图并叠加红点十字准星与参数详情
    User->>AuditUI: 点击「校验哈希链」
    AuditUI->>Core: cmd verify_audit_chain()
    Core-->>AuditUI: 全部 10 个文件哈希链完整无篡改
```
