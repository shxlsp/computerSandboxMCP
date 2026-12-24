# Computer Sandbox MCP

面向任意 AI Agent（Muse、Claude Code / Desktop、Cursor、Codex、OpenClaw 等）的**跨平台桌面安全执行网关与受控执行底座**。

通过标准 MCP 协议（Streamable HTTP `2025-06-18` + Stdio），在**内核级沙箱 + L0–L4 风险分级 + 本地人工审批 + 毫秒级撤权 + SHA-256 哈希链滚动审计 + 四层自保防逃逸**围栏内，提供文件/命令沙箱、桌面 GUI 操控与后台网页检索能力。

---

## 核心特性

| 领域 | 实现规格 |
|---|---|
| **目标平台** | macOS (`aarch64-apple-darwin`) + Windows (`x86_64-pc-windows-msvc`，桩已预留) |
| **MCP 协议** | Streamable HTTP (`POST /mcp`，默认 `127.0.0.1:8931/mcp`) + Stdio (`cs-ctl stdio --caller <id>`)，共 **22 个工具** |
| **指令分级** | L0–L4 五级风险 × `strict` / `standard` / `relaxed` 三档模式 + 单 `(caller_id, app_id)` GUI 会话租约 |
| **权限与热撤权** | `ArcSwap<PolicySnapshot>` 无锁快照；常驻目录/应用授权落盘 SQLite (`state.db`)，撤权毫秒级生效 |
| **审计取证** | **20 MiB × 10 文件** 环形滚动 JSONL（上限 200 MiB）+ SHA-256 哈希链 + 脱敏 + 截屏证据独立配额 |
| **内网插件** | 默认纯 `127.0.0.1` 零暴露；Tailscale Serve 作为可插拔 Plugin 按需开启 HTTPS |
| **四层自保** | `sharingType=.none` / `WDA_EXCLUDEFROMCAPTURE` 截屏隐身 + 控件树隔离 + Z-Order 坐标禁区 + 抗合成点击 |
| **前台主控台** | Tauri 2 + On-Demand WebView（关闭即释放内存），7 个页面：**总览 / 审批中心 / 权限管控 / 审计取证 / 插件 / Agent 文档 / 设置** |

---

## 目录与分层架构

```text
ComputerSandboxMcp/
├── crates/                      # Rust 9-Crate Workspace（单文件 ≤ 500 行）
│   ├── cs-core/src/             # 配置、类型 (types/)、SQLite+ArcSwap 存储 (store/)、快照、加解密、错误码
│   ├── cs-audit/src/            # 滚动哈希链审计 (logger/)、脱敏 (redact.rs)、截屏证据 (artifacts.rs)
│   ├── cs-policy/src/           # L0–L4 闸门/租约/审批经纪 (engine.rs)、Shell AST 分级 (shell_ast.rs)
│   ├── cs-sandbox/src/          # 文件工具 (fs_tools.rs)、Seatbelt (seatbelt.rs)、执行 (exec.rs)、出口代理
│   ├── cs-actuator/src/         # 原生 GUI 执行器 (platform/)、自保拦截与热键黑名单 (guard.rs)
│   ├── cs-web/src/              # 后台搜索 + SSRF/Tailnet 防护网页抓取
│   ├── cs-plugins/src/          # 可插拔传输插件契约与 Tailscale Serve 实现
│   ├── cs-mcp/src/              # HTTP/Stdio 服务 (server.rs)、22 工具 Schema、编排服务 (service/)
│   └── cs-ctl/src/              # CLI 管理工具（serve / stdio / status / root / caller / app / audit / plugin）
├── src-tauri/src/               # Tauri 2 桌面宿主：lib.rs / state.rs / windows.rs / commands/{core,admin}.rs
├── ui/dist/                     # 零构建分层前端源码（无打包器，Tauri 直接内嵌）
│   ├── index.html
│   ├── css/{base,layout}.css
│   └── js/
│       ├── core/                # icons / i18n-zh / i18n-en / ipc / components
│       ├── docs/agent-docs.js   # 三层 Agent 文档（常驻精简 Prompt / 集成指南 / 完整手册）
│       ├── views/               # floating / pages-main / pages-extra / modals
│       ├── events.js            # 统一事件绑定
│       └── main.js              # 状态初始化、刷新与渲染入口
├── docs/                        # 架构、安全、UI、协议与路线图设计文档
├── AGENTS.md                    # 跨平台 Agent 研发规约（Claude Code 通过 CLAUDE.md 引用）
└── Cargo.toml
```

---

## 常用命令

```bash
# 运行全部 Rust 单元与集成测试（9 Crates）
cargo test --workspace

# 编译/检查 Tauri 桌面端（debug）
cargo check --manifest-path src-tauri/Cargo.toml
cargo build --manifest-path src-tauri/Cargo.toml

# 启动桌面端（默认监听 http://127.0.0.1:8931/mcp）
./src-tauri/target/debug/computer-sandbox-mcp

# CLI 模式（无 GUI / 排查）
cargo run -p cs-ctl -- status
cargo run -p cs-ctl -- caller create "Claude Desktop"
cargo run -p cs-ctl -- root add /abs/path/to/project
cargo run -p cs-ctl -- serve --port 8931
cargo run -p cs-ctl -- stdio --caller <caller_id>
cargo run -p cs-ctl -- audit verify

# 前端 JS 语法检查（零构建）
find ui/dist/js -name '*.js' -exec node --check {} +
```

---

## 22 个 MCP 工具速览

- **文件与工作区（10）**：`fs_list`、`fs_glob`、`fs_grep`、`fs_read`、`fs_edit`、`fs_write`、`fs_delete`、`workspace_list_roots`、`workspace_request_access`、`workspace_get_access_request`
- **命令沙箱（1）**：`shell_exec`
- **Computer Use / GUI（9）**：`app_list_authorized`、`app_request_access`、`app_get_access_request`、`gui_open_app`、`gui_ui_tree`、`gui_screenshot`、`gui_mouse`、`gui_keyboard`、`gui_clipboard`
- **沙箱后台网页（2）**：`web_search`、`web_fetch`

给外部 Agent 接入时，直接打开桌面端左侧 **「Agent 文档」** Tab，提供三层一键复制：
1. **常驻精简版（Prompt）**：仅保留 `tools/list` 看不出的硬规则与踩坑点（zh-CN ~1,076 字符 / en-US ~1,496 字符）。
2. **Part 1 · 集成指南**：传输、鉴权、客户端配置、持久化矩阵与 16 个错误码。
3. **Part 2 · 完整使用说明**：L0–L4 风险矩阵、22 工具参数细则、AST 规则与推荐工作流。

---

## 设计文档导航

| 文档 | 内容摘要 |
|---|---|
| [01-architecture.md](./docs/01-architecture.md) | 总体架构、体积/内存预算、Crate 拓扑、沙箱与 Tailscale 插件 |
| [02-security-and-audit.md](./docs/02-security-and-audit.md) | 威胁模型、L0–L4 矩阵、租约状态机、四层自保、滚动审计 |
| [03-ui-ux-design.md](./docs/03-ui-ux-design.md) | 四大交互形态、On-Demand WebView 生命周期与页面详设 |
| [04-mcp-and-ipc-spec.md](./docs/04-mcp-and-ipc-spec.md) | MCP 协议契约与 Core ↔ UI Tauri IPC 冻结契约 |
| [05-roadmap.md](./docs/05-roadmap.md) | 两期研发计划与验收门禁 |

---

## 工程规约

详见 [AGENTS.md](./AGENTS.md)（单文件 ≤ 500 行、分层目录规范、安全不变量、Prompt 精简原则与验证要求）。

## License

MIT
