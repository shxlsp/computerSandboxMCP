use crate::service::SandboxService;
use crate::tools::tool_definitions;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use axum::Router;
use cs_core::{CoreEvent, CsResult};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const PROTOCOL_VERSION: &str = "2025-06-18";
const SUPPORTED_PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

pub fn build_router(svc: Arc<SandboxService>) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_mcp_http)
                .get(handle_mcp_get)
                .delete(handle_mcp_delete),
        )
        .with_state(svc)
}

async fn handle_mcp_get() -> Response {
    let mut resp = (
        StatusCode::METHOD_NOT_ALLOWED,
        Json(json!({ "error": "METHOD_NOT_ALLOWED", "message": "use POST /mcp" })),
    )
        .into_response();
    resp.headers_mut()
        .insert(http::header::ALLOW, HeaderValue::from_static("POST, DELETE"));
    resp
}

async fn handle_mcp_delete(
    State(svc): State<Arc<SandboxService>>,
    headers: HeaderMap,
) -> Response {
    if !is_origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ORIGIN_DENIED" })),
        )
            .into_response();
    }
    if authenticate_headers(&svc, &headers).is_none() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "AUTH_INVALID" })),
        )
            .into_response();
    }
    (StatusCode::OK, Json(json!({ "closed": true }))).into_response()
}

pub async fn run_http_server(
    svc: Arc<SandboxService>,
    cancel: CancellationToken,
) -> CsResult<()> {
    let cfg = svc.store.config().clone();
    let addr: SocketAddr = format!("{}:{}", cfg.bind_addr, cfg.port)
        .parse()
        .map_err(|e| cs_core::CsError::invalid_args(format!("invalid bind addr: {e}")))?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("Computer Sandbox MCP listening on http://{addr}/mcp");
    let app = build_router(svc);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        cancel.cancelled().await;
    })
    .await
    .map_err(|e| cs_core::CsError::internal(format!("http server error: {e}")))?;
    Ok(())
}

/// Reject cross-origin browser requests to prevent DNS rebinding against localhost MCP.
fn is_origin_allowed(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    else {
        // Non-browser MCP clients do not send Origin.
        return true;
    };
    let lower = origin.trim().to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1")
        || lower.starts_with("https://127.0.0.1")
        || lower.starts_with("http://localhost")
        || lower.starts_with("https://localhost")
        || lower.starts_with("http://[::1]")
        || lower.contains(".ts.net")
}

fn authenticate_headers(
    svc: &SandboxService,
    headers: &HeaderMap,
) -> Option<cs_core::CallerRecord> {
    let auth = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let raw_token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
        .unwrap_or("");
    let snap = svc.store.snapshot.load();
    snap.authenticate_caller(raw_token).cloned()
}

async fn handle_mcp_http(
    State(svc): State<Arc<SandboxService>>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !is_origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "ORIGIN_DENIED", "message": "disallowed Origin header" })),
        )
            .into_response();
    }

    let Some(caller) = authenticate_headers(&svc, &headers) else {
        let _ = svc.audit.log(cs_audit::AuditEventInput {
            caller: "unknown".into(),
            peer: peer_addr.to_string(),
            domain: Some(cs_core::ToolDomain::System),
            tool: "auth".into(),
            risk: Some(cs_core::RiskLevel::L4),
            decision: "deny".into(),
            result: json!({ "error_code": "AUTH_INVALID" }),
            ..Default::default()
        });
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "AUTH_INVALID", "message": "bad or missing bearer token" })),
        )
            .into_response();
    };

    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "jsonrpc": "2.0", "id": Value::Null, "error": { "code": -32700, "message": "invalid JSON" } })),
        )
            .into_response();
    };

    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let req_id = req.get("id").cloned().unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    if method.starts_with("notifications/") || (req_id.is_null() && !method.is_empty()) {
        return StatusCode::ACCEPTED.into_response();
    }

    if method.is_empty() {
        return (
            StatusCode::OK,
            Json(json!({ "jsonrpc": "2.0", "id": req_id, "error": { "code": -32600, "message": "missing method" } })),
        )
            .into_response();
    }

    let is_init = method == "initialize";
    let reply = handle_rpc(&svc, &caller, &peer_addr.to_string(), method, req_id, params).await;
    let mut resp = (StatusCode::OK, Json(reply)).into_response();
    if is_init {
        let sid = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("cs_{}", Uuid::new_v4().simple()));
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("mcp-session-id", hv);
        }
        resp.headers_mut().insert(
            "mcp-protocol-version",
            HeaderValue::from_static(PROTOCOL_VERSION),
        );
    }
    resp
}

/// Stdio MCP bridge mode for local clients (Claude Desktop / Cursor / etc.).
pub async fn run_stdio_bridge(svc: Arc<SandboxService>, caller_id: &str) -> CsResult<()> {
    let caller = svc
        .store
        .snapshot
        .load()
        .callers
        .get(caller_id)
        .cloned()
        .ok_or_else(|| cs_core::CsError::auth(format!("unknown caller_id: {caller_id}")))?;
    if caller.frozen || caller.revoked {
        return Err(cs_core::CsError::auth("caller is frozen or revoked"));
    }

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = reader.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(trimmed) else {
            let err = json!({
                "jsonrpc": "2.0",
                "id": Value::Null,
                "error": { "code": -32700, "message": "invalid JSON" }
            });
            let out = serde_json::to_string(&err)? + "\n";
            stdout.write_all(out.as_bytes()).await?;
            stdout.flush().await?;
            continue;
        };
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let req_id = req.get("id").cloned().unwrap_or(Value::Null);
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        if method.starts_with("notifications/") || req_id.is_null() {
            continue;
        }
        let reply = handle_rpc(&svc, &caller, "stdio:local", method, req_id, params).await;
        let out = serde_json::to_string(&reply)? + "\n";
        stdout.write_all(out.as_bytes()).await?;
        stdout.flush().await?;
    }
    Ok(())
}

async fn handle_rpc(
    svc: &Arc<SandboxService>,
    caller: &cs_core::CallerRecord,
    peer: &str,
    method: &str,
    req_id: Value,
    params: Value,
) -> Value {
    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&client_ver) {
                client_ver
            } else {
                PROTOCOL_VERSION
            };
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": negotiated,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "computer-sandbox-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })
        }
        "ping" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        }),
        "tools/list" => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "tools": tool_definitions() }
        }),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(|v| v.as_str()) else {
                return json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32602, "message": "missing tool name" }
                });
            };
            let args = match params.get("arguments") {
                None => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32602, "message": "arguments must be an object" }
                    });
                }
            };
            let res = svc.call_tool(caller, peer, name, &args).await;
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": res
            })
        }
        other => json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": { "code": -32601, "message": format!("method not found: {other}") }
        }),
    }
}

pub type EventStream = tokio::sync::broadcast::Receiver<CoreEvent>;
