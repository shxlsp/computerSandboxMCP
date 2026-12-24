# 04 · 对外 MCP 协议与对内 Core ↔ UI IPC 冻结契约

本文档是 **Phase 1（底层核心引擎）** 与 **Phase 2（前台 UI 对接）** 之间的正式接口合同。Phase 1 的 CLI 工具（`cs-ctl`）与 Phase 2 的 Tauri 前端共用 Part B 的同一套内部 Service 契约，确保两期零返工无缝衔接。

---

## Part A · 对外 MCP 协议规范（MCP 2025-06-18）

### 1. 传输与鉴权
- **Streamable HTTP**：`POST /mcp`（支持 JSON-RPC 2.0 请求与 `application/json` / `text/event-stream` 响应，`notifications/initialized` 返回 `202 Accepted`）；
  - 默认监听 `127.0.0.1:<port>`（默认 `8931`）；开启 `plugin-tailscale` 后经由 `https://<host>.ts.net/mcp` 暴露；
  - 请求头必须携带 `Authorization: Bearer <caller_token>`（每 Caller 独立 Token，支持 Muse Secure Vault Surrogate 替换）。
- **Stdio 模式**：支持本地客户端（如 Claude Desktop / Cursor）通过 `computer-sandbox-mcp --stdio --caller <id>` 直接拉起桥接并复用同一策略与审计引擎。

### 2. 标准业务错误码（写入 `result.content` 并置 `isError: true`）

| 错误码 | 语义 |
|---|---|
| `AUTH_INVALID` | Token 无效、已冻结或已吊销（HTTP 401） |
| `SANDBOX_UNAVAILABLE` | OS 沙箱不可用，Fail-Closed 拒绝执行 |
| `POLICY_HARD_DENY` | 命中 L4 不可绕过规则（敏感路径、逃逸热键、黑名单 App） |
| `SELF_PROTECTED` | 目标命中本应用窗口/进程/配置目录，已拦截并告警 |
| `APP_NOT_AUTHORIZED` | 目标 App 不在授权列表内，需先调用 `app_request_access` |
| `ROOT_OUT_OF_BOUNDS` | 路径超出有效工作区 `roots`，需先调用 `workspace_request_access` |
| `APPROVAL_DENIED` | 本地人工拒绝审批 |
| `APPROVAL_TIMEOUT` | 等待本地审批超时自动拒绝 |
| `PERMISSION_REVOKED` | 执行期间用户实时撤销了 App/目录/Caller 授权 |
| `EMERGENCY_STOPPED` | 已触发全局物理急停，操作中止 |
| `QUEUE_TIMEOUT` | 全局 GUI 串行执行队列等待超时 |

### 3. 完整 MCP Tool Catalog（22 个核心工具）

#### Domain 1 · 文件与工作区工具
| 工具名 | 风险 | 关键输入参数 | 核心输出 |
|---|---|---|---|
| `fs_list` | L0 | `path`, `depth?` (1..3), `limit?` | 目录项列表（跳过 `deny_read`） |
| `fs_glob` | L0 | `pattern`, `cwd?`, `limit?` | 匹配相对路径列表 |
| `fs_grep` | L0 | `pattern`, `path`, `include?`, `max_matches?` | 文件+行号+匹配片段 |
| `fs_read` | L0 | `path`, `start_line?`, `end_line?`, `max_bytes?` | 带行号文本与截断标记 |
| `fs_edit` | L1/L3 | `path`, `edits: [{old_text, new_text}]`, `dry_run?` | 应用结果 + Unified Diff + 旧版快照路径 |
| `fs_write` | L1/L3 | `path`, `content`, `create_dirs?`, `overwrite?` | 写入字节数（覆写已有文件自动升 L3 并先移入回收站） |
| `fs_delete` | **L3** | `paths: string[]`, `recursive?` | 强制确认后移入回收站，返回每项 `trash_path` 恢复映射 |
| `workspace_list_roots` | L0 | `{}` | 常驻 `roots` + 活跃临时授权（含过期时间） |
| `workspace_request_access` | **L3** | `path`, `reason`, `ttl_seconds?` | 返回 `request_id` 与初始状态 `pending` |
| `workspace_get_access_request` | L0 | `request_id` | 状态（`pending`/`approved`/`denied`/`timeout`/`expired`） |

#### Domain 1B · 受控命令沙箱工具
| 工具名 | 风险 | 关键输入参数 | 核心输出 |
|---|---|---|---|
| `shell_exec` | L0–L3 | `argv?: string[]`, `command?: string`, `cwd?`, `tier?: "readonly"\|"workspace_write"\|"network_write"`, `timeout_seconds?` | `exit_code`, `timed_out`, `sandbox_tier`, `stdout_tail`, `stderr_tail`, `duration_ms` |

#### Domain 2 · Computer Use 工具
| 工具名 | 风险 | 关键输入参数 | 核心输出 |
|---|---|---|---|
| `gui_ui_tree` | L0 | `app_id?`, `max_nodes?` (10..120) | 前台/目标授权 App 控件树（0..1000 归一化坐标，已屏蔽密码框与本应用） |
| `gui_screenshot` | L2 | `mode?: "window"\|"display"`, `app_id?`, `display_index?` | 标准 MCP `text`（窗口/屏幕元数据 + `redacted_count`）+ `image`（`image/jpeg` base64，已排除本应用与黑名单） |
| `gui_mouse` | L2 | `action: "move"\|"click"\|"double_click"\|"right_click"\|"drag"\|"scroll"`, `x`, `y`, `to_x?`, `to_y?`, `delta?`, `expected_app_id?` | 执行结果 + 实际目标 App 信息 |
| `gui_keyboard` | L2 | `action: "type"\|"hotkey"`, `text?`, `keys?: string[]`, `expected_app_id?` | 执行结果（逃逸快捷键自动 L4 拒绝） |
| `gui_clipboard` | L2 | `action: "read"\|"write"\|"write_image"`, `text?`, `path?` | 读取文本或写入确认 |
| `gui_open_app` | L2 | `app_id`（仅限已授权列表） | 拉起/聚焦结果 |
| `app_list_authorized` | L0 | `{}` | 当前授权 App 列表、能力开关、TTL/租约剩余信息 |
| `app_request_access` | **L3** | `app_id`, `capabilities: string[]`, `reason`, `ttl_minutes?` | 返回 `request_id` 与 `pending` 状态 |
| `app_get_access_request` | L0 | `request_id` | 审批状态与过期时间 |

#### Domain 3 · 沙箱后台浏览工具
| 工具名 | 风险 | 关键输入参数 | 核心输出 |
|---|---|---|---|
| `web_fetch` | L1/L2 | `url`, `render_js?` (default `false`) | `url`, `title`, `text`（<= 12KB）, `links`（已过完整 SSRF/Tailnet 拦截） |
| `web_search` | L0 | `query`, `limit?` | 结构化搜索结果列表 |

### 4. Muse 接入适配约定
- **原生远程 MCP**：Muse 平台直接连接 `https://<your-mac>.ts.net/mcp`（通过 `plugin-tailscale` 暴露），自动发现全部工具并原生消费 `type: "image"` 截图块；
- **兼容 CLI 桥接（`client.py` 升级版）**：若 Muse VM 内继续通过 Secure Vault Surrogate + CLI 调用，CLI 客户端自动将 MCP 返回中的 `type: "image"` 解码落盘至 `/tmp/cs-shot-<ts>.jpg`，并在输出 JSON 中替换为 `image_path`，避免 base64 撑爆上下文窗口。

---

## Part B · 对内 Core ↔ UI IPC 冻结契约（Tauri Commands & Events）

### 1. Tauri Commands（UI → Core）

```typescript
// 1. 总览与全局控制
invoke("get_overview"): Promise<OverviewState>
invoke("set_global_paused", { paused: boolean }): Promise<void>
invoke("set_permission_mode", { mode: "strict" | "standard" | "relaxed" }): Promise<void>
invoke("trigger_emergency_stop", { reason?: string }): Promise<EmergencyStopReport>
invoke("run_self_check"): Promise<SelfCheckReport> // TCC / Sandbox / Audit / Plugin 体检

// 2. 审批中心
invoke("list_pending_approvals"): Promise<ApprovalItem[]>
invoke("resolve_approval", {
  approvalId: string,
  decision: "allow_once" | "allow_lease" | "approve_ttl" | "deny",
  leaseMinutes?: number,
  leaseMaxSteps?: number,
  ttlSeconds?: number,
  inputVerifiedPhysical: boolean, // 仅由宿主抗合成层校验后透传
}): Promise<void>
invoke("list_approval_history", { limit: number, offset: number }): Promise<ApprovalHistoryItem[]>

// 3. 权限管控（App / 目录 / Agent Caller）
invoke("list_installed_apps"): Promise<InstalledAppInfo[]>
invoke("list_app_permissions"): Promise<AppPermissionRecord[]>
invoke("upsert_app_permission", { record: UpsertAppPermissionInput }): Promise<AppPermissionRecord>
invoke("revoke_app_permission", { appId: string }): Promise<RevokeReport> // 毫秒级热撤权
invoke("revoke_lease", { leaseId: string }): Promise<void>

invoke("list_workspace_roots"): Promise<WorkspaceRootsState>
invoke("add_static_root", { path: string }): Promise<void>
invoke("remove_static_root", { path: string }): Promise<void>
invoke("revoke_temp_root", { requestId: string }): Promise<void>
invoke("update_custom_deny_rules", { read: string[], write: string[] }): Promise<void>

invoke("list_callers"): Promise<CallerRecord[]>
invoke("create_caller", { name: string, profileId: string }): Promise<{ caller: CallerRecord; rawTokenOnce: string }>
invoke("set_caller_frozen", { callerId: string, frozen: boolean }): Promise<void>
invoke("rotate_caller_token", { callerId: string }): Promise<{ rawTokenOnce: string }>
invoke("revoke_caller", { callerId: string }): Promise<void>

// 4. 20MB×10 滚动审计与取证回放
invoke("list_audit_files"): Promise<AuditFileInfo[]> // 返回 audit.jsonl ~ audit.09.jsonl 大小与时间范围
invoke("query_audit_logs", {
  fileName?: string,       // 不传则默认最新文件或跨文件查询
  caller?: string,
  domain?: "cli" | "fs" | "gui" | "web" | "system",
  risk?: "L0" | "L1" | "L2" | "L3" | "L4",
  decision?: string,
  keyword?: string,
  cursorSeq?: number,
  limit: number,
}): Promise<{ entries: AuditEntry[]; nextCursorSeq?: number }>
invoke("get_audit_artifact", { artifactId: string }): Promise<{ mimeType: string; dataBase64: string; overlay?: ClickOverlay }>
invoke("verify_audit_chain"): Promise<AuditChainVerifyReport>
invoke("export_audit_bundle", { destPath: string, includeArtifacts: boolean }): Promise<void>

// 5. 可插拔内网插件与设置
invoke("list_plugins"): Promise<PluginSummary[]>
invoke("toggle_plugin", { pluginId: string, enabled: boolean }): Promise<PluginHealth>
invoke("configure_plugin", { pluginId: string, config: Record<string, unknown> }): Promise<PluginHealth>
invoke("diagnose_plugin", { pluginId: string }): Promise<DiagnosticStep[]>
invoke("generate_mcp_client_snippet", { callerId: string, clientKind: "muse" | "claude" | "cursor" | "generic" }): Promise<string>
```

### 2. Real-time Event Stream（Core → UI）

| 事件名 | Payload 关键字段 | 触发行为 |
|---|---|---|
| `approval:created` | `ApprovalItem` | 宿主自动拉起/更新右上角悬浮审批窗 + 托盘数字角标 + 系统通知 |
| `approval:resolved` | `{ approvalId, decision, resolvedBy }` | 移除审批队列项；队列空后 30s 销毁悬浮窗 |
| `hud:state_changed` | `{ active, caller, appName, appIcon?, step, maxSteps, actionText, leaseId? }` | 控制顶部 HUD 胶囊的创建、实时更新与 3s 后销毁 |
| `permission:revoked` | `{ kind: "app"\|"root"\|"caller"\|"lease", targetId, killedTasks }` | 刷新权限面板与托盘快控列表 |
| `emergency:triggered` | `{ ts, source, revokedLeases, killedProcesses }` | HUD 红闪反馈 + 托盘状态重置 + 通知 |
| `audit:appended` | `AuditEntry` | 主控台审计页打开时实时顶部插入 |
| `plugin:status_changed` | `{ pluginId, health: PluginHealth }` | 更新托盘内网插件绿灯与插件页诊断状态 |

### 3. Phase 1 CLI (`cs-ctl`) 对齐约定
Phase 1 交付的 `cs-ctl` 子命令（`cs-ctl status`、`cs-ctl approve <id> [--lease 5m]`、`cs-ctl deny <id>`、`cs-ctl revoke app <bundle_id>`、`cs-ctl emergency-stop`、`cs-ctl audit verify`、`cs-ctl plugin tailscale start`）全部直接调用上述同一套 Rust Core Service API，**保证 Phase 1 自动化测试通过即代表 Phase 2 全部后端接口完备可用**。
