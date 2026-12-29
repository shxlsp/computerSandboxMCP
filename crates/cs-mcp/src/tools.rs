use serde_json::{json, Value};

/// Full MCP 2025-06-18 catalog of 25 tools matching docs/04-mcp-and-ipc-spec.md & docs/06-shell-modes-and-allowlist.md.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        // Domain 1: Filesystem & Workspace
        json!({
            "name": "fs_list",
            "description": "List entries inside a directory within authorized workspace roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "depth": { "type": "integer", "minimum": 1, "maximum": 3 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "fs_glob",
            "description": "Find files matching a glob pattern inside effective workspace roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": { "type": "string" },
                    "cwd": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["pattern"]
            }
        }),
        json!({
            "name": "fs_grep",
            "description": "Search text by regex inside authorized workspace roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pattern": { "type": "string" },
                    "path": { "type": "string" },
                    "include": { "type": "string" },
                    "max_matches": { "type": "integer" }
                },
                "required": ["pattern", "path"]
            }
        }),
        json!({
            "name": "fs_read",
            "description": "Read a file with optional line range inside authorized workspace roots.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer" },
                    "end_line": { "type": "integer" },
                    "max_bytes": { "type": "integer" }
                },
                "required": ["path"]
            }
        }),
        json!({
            "name": "fs_edit",
            "description": "Apply targeted string replacements to a file inside workspace roots (shows Diff for approval).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "edits": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "old_text": { "type": "string" },
                                "new_text": { "type": "string" }
                            },
                            "required": ["old_text", "new_text"]
                        }
                    },
                    "dry_run": { "type": "boolean" }
                },
                "required": ["path", "edits"]
            }
        }),
        json!({
            "name": "fs_write",
            "description": "Write content to a file inside workspace roots (overwriting existing files is L3 and moves old copy to Trash).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" },
                    "create_dirs": { "type": "boolean" },
                    "overwrite": { "type": "boolean" }
                },
                "required": ["path", "content"]
            }
        }),
        json!({
            "name": "fs_delete",
            "description": "Delete target file(s)/dir(s) inside workspace roots (moves to Trash or permanently deletes per user settings). Always requires mandatory local confirmation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "recursive": { "type": "boolean" }
                },
                "required": ["paths"]
            }
        }),
        json!({
            "name": "workspace_list_roots",
            "description": "List standing workspace roots and active temporary TTL grants.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "workspace_request_access",
            "description": "Request directory access outside standing roots (L3 forced local approval). Pass ttl_seconds for temporary access or permanent: true to request permanent standing-root access; the local approver makes the final choice.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "reason": { "type": "string" },
                    "ttl_seconds": { "type": "integer", "description": "Temporary TTL in seconds (60..604800). Ignored if permanent is true." },
                    "permanent": { "type": "boolean", "description": "Set true to request permanent standing-root access (persists across restarts; still requires local approval)." }
                },
                "required": ["path", "reason"]
            }
        }),
        json!({
            "name": "workspace_get_access_request",
            "description": "Check status of a workspace directory access request.",
            "inputSchema": {
                "type": "object",
                "properties": { "request_id": { "type": "string" } },
                "required": ["request_id"]
            }
        }),
        // Domain 1B: Sandboxed Shell & Allowlist
        json!({
            "name": "shell_exec",
            "description": "Execute a command under the caller's shell_mode (sandboxed with optional allowlist rule, or trusted_host with self-protection and L4 confirm).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "argv": { "type": "array", "items": { "type": "string" } },
                    "command": { "type": "string" },
                    "cwd": { "type": "string" },
                    "tier": { "type": "string", "enum": ["readonly", "workspace_write", "network_write"] },
                    "timeout_seconds": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "shell_list_allowlist",
            "description": "List the caller's shell_mode and visible shell allowlist rules.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "shell_request_allowlist",
            "description": "Request a persistent or temporary shell allowlist rule (sandboxed mode only; L3 local approval, timeout auto-denies).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": { "type": "string" },
                    "description": { "type": "string" },
                    "cwd": { "type": "string" },
                    "program": { "type": "string" },
                    "argv_prefix": { "type": "array", "items": { "type": "string" }, "description": "Arguments after program (excluding argv[0]), e.g. ['tools/run.cjs']; a leading token duplicating program is stripped automatically." },
                    "argv_next_enum": { "type": "array", "items": { "type": "string" } },
                    "allow_extra_args": { "type": "boolean" },
                    "extra_read_paths": { "type": "array", "items": { "type": "string" } },
                    "allow_keychain_read": { "type": "boolean" },
                    "network_mode": { "type": "string", "enum": ["none", "proxy", "direct"] },
                    "allowed_domains": { "type": "array", "items": { "type": "string" } },
                    "allow_rfc1918": { "type": "boolean" },
                    "require_clean_git_files": { "type": "array", "items": { "type": "string" } },
                    "ttl_seconds": { "type": "integer", "description": "Temporary TTL in seconds (60..604800). Ignored if permanent is true." },
                    "permanent": { "type": "boolean" }
                },
                "required": ["reason", "cwd", "program"]
            }
        }),
        json!({
            "name": "shell_get_allowlist_request",
            "description": "Check status of a shell allowlist rule request.",
            "inputSchema": {
                "type": "object",
                "properties": { "request_id": { "type": "string" } },
                "required": ["request_id"]
            }
        }),
        // Domain 2: Computer Use
        json!({
            "name": "gui_ui_tree",
            "description": "Read the foreground authorized app's native accessibility tree (0..1000 coords, password fields and self excluded).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "max_nodes": { "type": "integer", "minimum": 10, "maximum": 120 }
                }
            }
        }),
        json!({
            "name": "gui_screenshot",
            "description": "Capture screen as JPEG with self-protection exclusion/redaction.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["window", "display"] },
                    "app_id": { "type": "string" },
                    "display_index": { "type": "integer" }
                }
            }
        }),
        json!({
            "name": "gui_mouse",
            "description": "Perform mouse action using normalized 0..1000 coords with Z-Order self-protection hit-testing. Passing an authorized expected_app_id/app_id automatically focuses that app if another window (including ComputerSandboxMCP) is in front.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["move", "click", "double_click", "right_click", "drag", "scroll"] },
                    "x": { "type": "number" },
                    "y": { "type": "number" },
                    "to_x": { "type": "number" },
                    "to_y": { "type": "number" },
                    "delta": { "type": "integer" },
                    "display_index": { "type": "integer" },
                    "expected_app_id": { "type": "string" },
                    "app_id": { "type": "string", "description": "Alias for expected_app_id." }
                },
                "required": ["action", "x", "y"]
            }
        }),
        json!({
            "name": "gui_keyboard",
            "description": "Type text or press hotkeys inside an authorized foreground app (escape hotkeys hard denied). Passing an authorized expected_app_id/app_id automatically focuses that app if another window (including ComputerSandboxMCP) is in front.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["type", "hotkey"] },
                    "text": { "type": "string" },
                    "keys": { "type": "array", "items": { "type": "string" } },
                    "expected_app_id": { "type": "string" },
                    "app_id": { "type": "string", "description": "Alias for expected_app_id." }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "gui_clipboard",
            "description": "Read or write system clipboard text (L2 sensitive).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": ["read", "write"] },
                    "text": { "type": "string" }
                },
                "required": ["action"]
            }
        }),
        json!({
            "name": "gui_open_app",
            "description": "Launch or focus an authorized desktop application (with optional http(s) URL for browsers).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "url": { "type": "string", "description": "Optional http(s) URL to open directly in the authorized app (e.g. a browser)." }
                },
                "required": ["app_id"]
            }
        }),
        json!({
            "name": "app_list_authorized",
            "description": "List authorized target desktop apps and their capability flags.",
            "inputSchema": { "type": "object", "properties": {} }
        }),
        json!({
            "name": "app_request_access",
            "description": "Request access to a desktop application (L3 forced local approval). Pass ttl_minutes for temporary access or permanent: true to request permanent access; the local approver makes the final choice.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "app_id": { "type": "string" },
                    "capabilities": { "type": "array", "items": { "type": "string" } },
                    "reason": { "type": "string" },
                    "ttl_minutes": { "type": "integer", "description": "Temporary TTL in minutes (1..1440). Ignored if permanent is true." },
                    "permanent": { "type": "boolean", "description": "Set true to request permanent app access (persists across restarts; still requires local approval)." }
                },
                "required": ["app_id", "capabilities", "reason"]
            }
        }),
        json!({
            "name": "app_get_access_request",
            "description": "Check status of a desktop app access request.",
            "inputSchema": {
                "type": "object",
                "properties": { "request_id": { "type": "string" } },
                "required": ["request_id"]
            }
        }),
        // Domain 3: Sandboxed Web
        json!({
            "name": "web_fetch",
            "description": "Fetch a public HTTP/HTTPS page with SSRF and Tailnet (100.64.0.0/10) protection.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "render_js": { "type": "boolean" }
                },
                "required": ["url"]
            }
        }),
        json!({
            "name": "web_search",
            "description": "Run a background web search without stealing user browser focus.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer" }
                },
                "required": ["query"]
            }
        }),
    ]
}
