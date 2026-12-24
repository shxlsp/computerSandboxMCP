# 01 · 总体技术架构设计（Architecture Specification）

## 1. 技术栈选型与工程论证

围绕「macOS arm64 + Windows x64 双平台」、「安装包 ≤ 50 MB」、「高性能」、「常态化低内存」与「OS 级强隔离/自保」五大约束，对主流桌面技术栈对比如下：

| 候选技术栈 | 预期包体积 | 常态后台内存 | OS 底层 FFI / 沙箱适配 | UI 表达力（Diff / 审计大表 / 截屏标注） | 结论 |
|---|---|---|---|---|---|
| Electron + Node | 150–250 MB | 200–400 MB | 弱（需 Native Addon 桥接） | 强 | ❌ 体积与内存双超标 |
| Python + Swift/C# 双端 | 50–90 MB | 60–120 MB | 双套维护成本高，TCC 难统一 | 强（但双倍开发量） | ❌ 架构割裂、冷启慢 |
| 纯 Rust GUI (GPUI / Slint / iced) | 8–15 MB | 15–25 MB | 极强 | 中弱（中文 IME、虚拟表格、Diff 生态不成熟） | ⚠️ 复杂交互成本过高 |
| **Rust Core + Tauri 2 + 极轻前端（SolidJS / Preact + UnoCSS）** | **12–20 MB** | **15–25 MB（On-Demand WebView）** | **极强（原生 `objc2` / `windows-rs`）** | **极强（复用系统 WKWebView / WebView2）** | ✅ **最终选型** |

### 1.1 为什么「单进程多态 + On-Demand WebView」是核心破局点

1. **解决 macOS TCC 权限痛点**：macOS 的辅助功能（Accessibility）与屏幕录制（Screen Recording）授权强绑定 `.app` Bundle 的代码签名与主进程身份。将 MCP 网关、沙箱调度与 Computer Use 执行器作为单一 Rust 二进制运行在 Tauri 2 宿主进程中，用户只需给 `ComputerSandboxMCP.app` 授权一次 TCC，无多进程 Helper 权限漂移问题，且天然拥有 Cocoa 主线程 RunLoop 供 `CGEvent` / `AXUIElement` 安全调用。
2. **解决 WebView 内存常驻问题**：
   - 系统 WebView（WKWebView / WebView2）仅在窗口存在时占用 ~60–100 MB；
   - **On-Demand WebView 策略**：用户关闭主控台窗口时，不隐藏而是直接调用 `WebviewWindow::destroy()` 彻底销毁 WebView 子进程；悬浮审批窗在队列清空后空闲 30 秒自动销毁；常态后台仅留纯 Rust 核心引擎（Tokio Runtime + MCP Server + Policy Engine + Audit Writer + 原生系统托盘 + 全局急停热键），**常态内存稳定在 15–25 MB**。

### 1.2 包体积与内存预算分配（Budgeting）

| 资源项 | 硬红线 | 工程目标 | 分项预算 |
|---|---|---|---|
| **macOS arm64 `.dmg`** | ≤ 50 MB | **12–18 MB** | Rust 单架构二进制 ~10–14 MB（开启 LTO/strip/`opt-level="s"`）；前端静态资源 < 0.5 MB；图标/资源 < 1 MB |
| **Windows x64 `.msi/.exe`** | ≤ 50 MB | **10–16 MB** | Rust x64 二进制 ~9–13 MB；复用 OS 内置 WebView2（0 MB 打包体积）；前端与资源 < 1.5 MB |
| **常态后台内存（Idle）** | 低占用 | **15–25 MB** | Tokio + MCP HTTP/Stdio ~6 MB；SQLite + `ArcSwap` 策略快照 ~4 MB；Audit 写入通道 ~3 MB；托盘 + 热键 + 插件心跳 ~5 MB |
| **活跃主控台内存（Active）** | 可控 | **80–120 MB** | 常态底座 ~20 MB + 单 WebView 窗口 ~60–100 MB（关窗即回收） |

Cargo Release 裁剪基准配置：
```toml
[profile.release]
opt-level = "s"
lto = "fat"
codegen-units = 1
strip = "symbols"
panic = "abort"
```

---

## 2. 总体分层架构图

```mermaid
flowchart TD
    subgraph Clients["外部 AI Agent（任意标准 MCP Client）"]
        MUSE["Muse 云端 VM"]
        IDE["Claude Desktop / Cursor / Codex"]
        LOCAL["叠号外部 Agent / 本地脚本"]
    end

    subgraph Ingress["接入层 (Ingress)"]
        STDIO["Stdio Bridge (本地子进程)"]
        HTTP["Streamable HTTP 127.0.0.1:port/mcp"]
        PLUG["NetworkTransportPlugin (如 plugin-tailscale HTTPS Serve)"]
    end

    subgraph Control["核心控制面 (Control Plane - 纯 Rust 常驻)"]
        AUTH["Auth & Caller RBAC (多 Token / Keychain / Credential Manager)"]
        PDP["Policy Engine (L0-L4 分级 / Shell AST / Scoped Lease)"]
        PERM["Permission Store (ArcSwap 内存热快照 + SQLite)"]
        GATE["Approval Gate & KillSwitch (悬浮窗 / cs-ctl / 全局急停)"]
        AUDIT["Rolling Audit Engine (20MiB x 10 JSONL + 哈希链 + Artifacts)"]
    end

    subgraph Exec["执行域 (Execution Domains)"]
        D1["Domain 1: Coding 沙箱 (fs_* + shell_exec / Seatbelt & AppContainer + 域控代理)"]
        D2["Domain 2: Computer Use 执行器 (AX/UIA + SCK/WGC + CGEvent/SendInput + 四层自保)"]
        D3["Domain 3: 沙箱后台浏览 (web_fetch / web_search + SSRF/Tailnet 防护)"]
    end

    subgraph UI["表现层 (Presentation Plane - On-Demand WebView)"]
        TRAY["系统托盘 + 快控 Popover"]
        POP["悬浮审批窗 (抗合成点击 + 隐身)"]
        HUD["顶部操控态 HUD 胶囊 (隐身 + 急停)"]
        CONSOLE["主控台 5 大视图 (关窗即销毁)"]
    end

    MUSE --> PLUG --> HTTP
    IDE --> STDIO
    LOCAL --> HTTP
    STDIO --> AUTH
    HTTP --> AUTH
    AUTH --> PDP
    PERM --> PDP
    PDP --> GATE
    PDP --> AUDIT
    GATE --> AUDIT
    GATE --> D1
    GATE --> D2
    GATE --> D3
    D1 --> AUDIT
    D2 --> AUDIT
    D3 --> AUDIT
    GATE <--> POP
    D2 --> HUD
    Control <--> TRAY
    Control <--> CONSOLE
```

---

## 3. Cargo Workspace 模块划分

```text
ComputerSandboxMcp/
├── Cargo.toml                  # Workspace 定义与全局依赖版本锁
├── docs/                       # 架构、安全、UI、协议与研发路线文档
├── crates/
│   ├── cs-core/                # 领域模型、错误码、配置加载、SQLite 存储、OS 钥匙串封装、ArcSwap 策略快照
│   ├── cs-policy/              # PDP 策略引擎、L0-L4 风险分类、Shell/PowerShell AST 分析、Scoped Lease 状态机
│   ├── cs-audit/               # 20MiB×10 环形滚动 JSONL 写入器、SHA-256 哈希链、脱敏中间件、Artifacts 配额管理、AuditSink Trait
│   ├── cs-sandbox/             # 双平台硬沙箱 (macos/seatbelt.rs + windows/appcontainer.rs + job_object.rs + egress_proxy.rs)
│   ├── cs-actuator/            # 双平台 Computer Use (macos/ax+sck+cg + windows/uia+wgc+input) + 四层自保校验 + 串行队列
│   ├── cs-web/                 # 沙箱化网页抓取/搜索 + 完整 SSRF 防护（含 100.64.0.0/10）
│   ├── cs-mcp/                 # Streamable HTTP & Stdio MCP 2025-06-18 Server + 工具路由 + Muse 图像适配
│   ├── cs-plugins/             # NetworkTransportPlugin Trait + 插件监督器 + 内置 plugin-tailscale (macOS/Windows)
│   └── cs-ctl/                 # Phase 1 运维与审批 CLI（复用 cs-core 服务层：approve/deny/revoke/status/audit-verify）
├── src-tauri/                  # Tauri 2 宿主：托盘、On-Demand WebView 生命周期、全局急停、抗合成点击窗口封装、IPC 命令暴露
└── ui/                         # SolidJS/Preact + UnoCSS 前端工程（< 500 KB）
```

### 依赖规则（严格单向无环）
- `cs-core` 为零业务依赖基座；
- `cs-audit`、`cs-policy`、`cs-sandbox`、`cs-actuator`、`cs-web`、`cs-plugins` 仅依赖 `cs-core`（执行域可回调 `cs-audit` 写证据）；
- `cs-mcp` 编排 `cs-policy` + `cs-audit` + 各执行域，形成唯一统一入口；
- `src-tauri` 与 `cs-ctl` 同级，均通过 `cs-core` 暴露的内部 Service Trait 驱动控制面，**禁止把业务逻辑写死在 Tauri Command 或前端中**。

```mermaid
flowchart LR
    CORE["cs-core"]
    AUDIT["cs-audit"] --> CORE
    POLICY["cs-policy"] --> CORE
    SANDBOX["cs-sandbox"] --> CORE
    ACTUATOR["cs-actuator"] --> CORE
    WEB["cs-web"] --> CORE
    PLUGINS["cs-plugins"] --> CORE
    MCP["cs-mcp"] --> POLICY
    MCP --> AUDIT
    MCP --> SANDBOX
    MCP --> ACTUATOR
    MCP --> WEB
    CTL["cs-ctl"] --> CORE
    CTL --> MCP
    CTL --> PLUGINS
    TAURI["src-tauri"] --> CORE
    TAURI --> MCP
    TAURI --> PLUGINS
    UI["ui/"] -.-> TAURI
```

---

## 4. 核心执行域详细设计

### 4.1 Domain 1：Coding Agent 级文件读写与双平台硬沙箱（`cs-sandbox`）

彻底告别旧版 `沙箱mcp` “仅 14 个硬编码死命令”的能力天花板，采用 **「结构化文件工具优先 + 内核级硬沙箱兜底 + Shell AST 风险分级」** 架构：

1. **结构化文件工具（零 shell 派生，高语义可审计）**：
   - `fs_list` / `fs_glob` / `fs_grep`：内置 Rust 高性能目录遍历与正则搜索（`ignore` + `regex`），自动跳过 `.git` 与 `deny_read` 敏感路径；
   - `fs_read`：按行号范围分页读取，防止超大文件撑爆上下文；
   - `fs_edit` / `fs_write`：支持精确补丁替换与原子写入；写入前生成 Unified Diff 供审批弹窗预览；覆写已有文件前自动将旧版本移入系统回收站/安全快照区；
   - `fs_delete`：永不静默物理删除，默认移入带时间戳的回收站目录并在审计日志记录恢复映射路径，受批量文件数与字节数上限保护，**任意模式下永远强制确认**。
2. **受控命令执行（`shell_exec`）与 AST 静态分析**：
   - 支持 `argv` 数组模式与受限脚本模式，但执行前必须经过 **AST/Lexer 静态分析器**（解析管道、子命令、重定向、变量展开），结合策略规则自动判定所需沙箱档位（`readonly` / `workspace_write` / `network_write`）与风险等级（L0–L4）。
3. **macOS (arm64) 硬沙箱：Seatbelt + 域控本地代理**：
   - 继承并升级你现有 `沙箱mcp` 的 Seatbelt SBPL 生成器：`deny default`，系统只读库白名单，工作区按档授权，**Deny 规则置尾强制覆盖 Allow**（禁止读 `~/.ssh`、`~/.aws`、`~/.gnupg`、Keychains、本应用数据/日志/Token 目录；禁止写任意深度 `.git/hooks`、`.git/config`、`LaunchAgents`/`LaunchDaemons`）；
   - **网络精细化升级**：内置轻量 Rust 本地 HTTP/SOCKS5 正向代理（监听随机回环端口，配单次请求临时令牌）。`network_write` 档位下 Seatbelt **仅允许进程连接该本机代理端口**，由代理按 `network.allowed_domains`（如 `github.com`、`registry.npmjs.org`、`pypi.org`）执行 SNI/Host 校验，并硬拦截回环/私网/Tailnet IP。
4. **Windows (x64) 硬沙箱：AppContainer + Restricted Token + Job Object**：
   - **AppContainer 隔离**：通过 `CreateAppContainerProfile` 创建低权限隔离身份，仅对目标 `roots` 与专属临时目录授予 ACL 读写权限；`readonly` / `workspace_write` 档位不授予 `INTERNET_CLIENT` 能力（内核层彻底断网）；`%USERPROFILE%\.ssh`、DPAPI 凭据、注册表 `HKCU\...\Run` 与本应用数据目录天然拒绝访问；
   - **Job Object 资源围栏**：绑定 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`、`JOB_OBJECT_LIMIT_ACTIVE_PROCESS` 与内存上限，超时或急停瞬间销毁整棵子进程树；
   - **Fail-Closed**：任一平台沙箱初始化失败直接返回 `SANDBOX_UNAVAILABLE` 并拒绝执行，绝不静默降级裸跑。

### 4.2 Domain 2：原生高性能 Computer Use 执行器（`cs-actuator`）

借鉴叠号 [desktop_tools.rs](file:///Volumes/T7/muse/multi-agent-account-manager/src-tauri/src/desktop_tools.rs) 已验证的工程范式，同时对其底层进行全面原生化与安全加固：

| 子能力 | macOS (arm64) 原生实现 | Windows (x64) 原生实现 | 相对叠号的核心升级 |
|---|---|---|---|
| **UI 控件树 (`gui_ui_tree`)** | `AXUIElement` (`objc2` + CoreFoundation)，0..1000 归一化 | `windows-rs` 直调原生 COM `IUIAutomation`（< 10ms，**零 PowerShell 派生**） | 性能提升 ~100 倍；硬过滤本应用 PID、黑名单 App 与密码框 (`AXSecureTextField` / `UIA_IsPasswordPropertyId`) |
| **屏幕截图 (`gui_screenshot`)** | `ScreenCaptureKit` (`SCContentFilter` 合成层排除本应用与黑名单 + 支持单窗口定向截屏) | `WGC` / `DXGI` + 本应用全窗口 `WDA_EXCLUDEFROMCAPTURE` + 第三方敏感窗 Z-Order 矩形遮罩 | **OS 合成层彻底隐身本应用**，支持单窗口隔离截屏 |
| **鼠标/键盘 (`gui_mouse` / `gui_keyboard`)** | Cocoa 主线程直调 `CoreGraphics CGEvent`（注入随机 `eventSourceUserData` 签名标签） | `windows-rs` 直调 `SendInput` + `GetForegroundWindow` + `WindowFromPoint`（< 0.1ms） | 消除 `enigo` 黑盒与 Windows PowerShell 前台检测；落地 Z-Order 坐标禁区与物理级抗合成自点击 |
| **剪贴板 (`gui_clipboard`)** | `NSPasteboard` / `arboard`（主线程） | Win32 Clipboard / `arboard` | `read` 升为 L2 敏感操作；`write_image` 受 `roots`/`deny_read` 路径校验 |
| **拉起应用 (`gui_open_app`)** | `NSWorkspace.openApplication`（仅限已授权 `bundle_id`） | `CreateProcessW` / Shell Activate（仅限已授权 `exe_path`/AUMID） | 禁止打开任意脚本、未知程序与危险 URL Scheme |
| **并发与急停** | 全局串行执行队列（`tokio::sync::Mutex`）+ 全局物理急停热键 `Cmd+Shift+Esc` | 全局串行执行队列 + 全局物理急停热键 `Ctrl+Shift+Esc` | 急停同时释放修饰键、撤销全部活跃 Lease、强杀在途沙箱进程 |

> **彻底废弃项**：叠号原有的 `desktop_shell`、`desktop_file`、`desktop_send_file` 以及基于 ```` ```diehao-desktop ```` 文本解析的提示词注入链路 **100% 抛弃**，不进入本系统。

### 4.3 Domain 3：沙箱化后台浏览（`cs-web`）

- 复用轻量 HTML 正文提取与检索思路，但执行于独立受限网络客户端/沙箱子进程；
- **完整 SSRF 校验**：解析并校验每一跳重定向目标的 IP，硬拒绝 `127.0.0.0/8`、`::1`、RFC1918 私网、`169.254.0.0/16`、`fc00::/7` 以及 **Tailscale CGNAT `100.64.0.0/10`**（防止穿透访问 Tailnet 内其他设备或网关自身）；
- 可选 `render_js: true` 时在无用户配置目录、禁读 `$HOME` 的沙箱化 Headless 进程中运行，并复用本地域名代理校验出网目标。

---

## 5. 可插拔内网架构与 Tailscale Plugin（`cs-plugins`）

核心网关默认**零网络暴露**（仅监听 `127.0.0.1:<port>` 与 Stdio）。一切跨机/内网暴露能力抽象为可热插拔的 `NetworkTransportPlugin`：

```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PluginHealth {
    Disabled,
    NotInstalled { install_url: String },
    NeedsAuth { hint: String },
    Stopped,
    Starting,
    Ready { endpoint_url: String, bind_ip: Option<String>, node_name: Option<String> },
    Error { code: String, message: String },
}

#[async_trait]
pub trait NetworkTransportPlugin: Send + Sync {
    fn manifest(&self) -> PluginManifest;
    async fn probe(&self) -> PluginHealth;
    async fn start(&self, local_port: u16, cfg: serde_json::Value) -> Result<PluginHealth, PluginError>;
    async fn stop(&self) -> Result<(), PluginError>;
    async fn validate_peer(&self, peer_ip: std::net::IpAddr, headers: &http::HeaderMap)
        -> Result<PeerContext, String>;
    async fn diagnose(&self) -> Vec<DiagnosticStep>;
}
```

### 第一方内置插件：`plugin-tailscale`
- **故障完全隔离**：插件由独立监督协程异步拉起与健康探测，Tailscale 未安装、未登录或 CLI 超时**绝不阻塞本地 `127.0.0.1` MCP 服务启动**。
- **双平台统一封装**：
  - **macOS**：按序探测 `/usr/local/bin/tailscale`、`/opt/homebrew/bin/tailscale` 及 `Tailscale.app/Contents/MacOS/Tailscale`（通过小写 `tailscale` 软链规避 `argv[0]` 误拉 GUI 问题），并发排空 stdout/stderr 避免 64 KB 管道死锁，幂等管理 `tailscale serve --bg --https=443 http://127.0.0.1:<port>`；
  - **Windows**：探测 `%ProgramFiles%\Tailscale\tailscale.exe` 与 Tailscale Windows Service 状态，同样通过 `tailscale serve` 暴露受控 HTTPS 端点。
- **安全与审计增强**：`validate_peer` 仅放行来自本地反代或 `100.64.0.0/10` 的连接；支持查询 `tailscale whois` 获取远端设备名/Tailnet 账号写入审计日志。
- **扩展蓝图**：主控台依据插件声明的 `config_schema` 动态渲染表单，后续可零侵入新增 `plugin-cloudflare-tunnel`、`plugin-easytier`、`plugin-wireguard`、`plugin-lan-mtls`。

---

## 6. 数据存储与热生效模型

| 数据类型 | 存储位置 | 安全保护 | 生效方式 |
|---|---|---|---|
| **策略配置 / 授权 App / 工作区目录 / Caller 元数据** | macOS: `~/Library/Application Support/ComputerSandboxMCP/state.db`<br>Windows: `%LOCALAPPDATA%\ComputerSandboxMCP\state.db` | SQLite WAL 模式，用户私有权限，硬编码进沙箱 `deny_read + deny_write` | 每次变更原子重建内存无锁快照 `ArcSwap<PolicySnapshot>`，**0ms 热生效** |
| **Agent Bearer Token / 审计 HMAC 密钥** | macOS: Keychain Services<br>Windows: Credential Manager (DPAPI) | 系统硬件/账户级加密存储，Token 创建时仅展示一次，库中仅存 SHA-256 哈希 | 请求鉴权恒定时间比对，吊销立即失效 |
| **滚动审计日志** | `.../audit/audit.jsonl` + `audit.01.jsonl` ~ `audit.09.jsonl` | 20 MiB × 10 文件环形滚动，SHA-256 哈希链，沙箱硬禁读写 | 单异步 I/O 线程顺序落盘 |
| **视觉证据包（Artifacts）** | `.../audit/artifacts/YYYY-MM-DD/<artifact_id>.jpg` | 独立 200 MiB / 7 天 FIFO 配额，沙箱硬禁读写 | 异步落盘，按需在 UI 回放 |
