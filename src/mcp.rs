//! `/mcp`：MCP Streamable HTTP（2025-06-18）。每个请求先查 IP 白名单（403）、再查令牌（401），
//! 然后把 `tools/list`、`tools/call` 原样转给驱动；每个请求（含被拒的）记一行审计。
//!
//! 本服务对每个 POST 直接回 `application/json`（规范允许不开 SSE）；GET 返回 405。
//! `initialize` 时发 `Mcp-Session-Id`，DELETE 结束会话；不带会话头的请求也接受。

use crate::audit::{sanitize_args, AuditRecord};
use crate::auth::{normalize_ip, parse_bearer, verify_token};
use crate::driver::DriverError;
use crate::server::{AppState, Session};
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

pub const PROTOCOL_VERSION: &str = "2025-06-18";
pub const SUPPORTED_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26"];
pub const SESSION_HEADER: &str = "mcp-session-id";
/// `/mcp` 请求体上限（字节）。超出返回 413，审计记一行 `result=payload_too_large`；
/// 读请求体时的其他错误返回 400，记 `result=body_read_error`。
pub const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

struct Reply {
    status: StatusCode,
    body: Option<Value>,
    result: String,
    headers: Vec<(&'static str, String)>,
}

impl Reply {
    fn json(status: StatusCode, body: Value, result: impl Into<String>) -> Self {
        Self {
            status,
            body: Some(body),
            result: result.into(),
            headers: Vec::new(),
        }
    }
    fn empty(status: StatusCode, result: impl Into<String>) -> Self {
        Self {
            status,
            body: None,
            result: result.into(),
            headers: Vec::new(),
        }
    }
}

fn rpc_error(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({"code": code, "message": message});
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": err})
}

/// 驱动应答对应的审计结果：`ok`、工具返回的错误码，或 `rpc_error_<code>`。
pub fn classify_result(resp: &Value) -> String {
    if let Some(e) = resp.get("error") {
        return format!(
            "rpc_error_{}",
            e.get("code").and_then(Value::as_i64).unwrap_or(0)
        );
    }
    let r = &resp["result"];
    if r.get("isError").and_then(Value::as_bool) == Some(true) {
        // agent-desktop 的工具结果是 JSON 信封：{"ok":false,"error":{"code":"STALE_REF",...}}
        if let Some(text) = r["content"]
            .get(0)
            .and_then(|c| c.get("text"))
            .and_then(Value::as_str)
        {
            if let Ok(env) = serde_json::from_str::<Value>(text) {
                if let Some(code) = env["error"]["code"].as_str() {
                    return code.to_string();
                }
            }
        }
        return "tool_error".into();
    }
    "ok".into()
}

/// 读请求体的错误是不是超过上限（`http_body_util::LengthLimitError`，可能包在 axum 的错误里）。
pub fn is_length_limit(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur = Some(e);
    while let Some(x) = cur {
        if x.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        cur = x.source();
    }
    false
}

pub async fn handle(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let started = Instant::now();
    let ip = normalize_ip(peer.ip());
    let http_method = if method == Method::POST {
        String::new()
    } else {
        format!("HTTP {method}")
    };
    let mut audit = AuditRecord {
        time: crate::config::now_iso(),
        ip: ip.to_string(),
        token: String::new(),
        method: http_method,
        tool: String::new(),
        args: Value::Null,
        result: String::new(),
        duration_ms: 0,
        result_bytes: None,
        dropped: None,
    };

    // 显式请求体上限：超出不读完，记一行审计。读的过程中出错（客户端中途断开、读超时等）
    // 记 body_read_error（400），不混进 payload_too_large（#1990）
    let body: Bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            let too_large = is_length_limit(&e);
            let (status, code) = if too_large {
                (StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
            } else {
                (StatusCode::BAD_REQUEST, "body_read_error")
            };
            audit.args = Value::String(if too_large {
                let declared = headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .map(|v| format!("，声明 {v} 字节"))
                    .unwrap_or_default();
                format!("<请求体超过 {MAX_BODY_BYTES} 字节{declared}，未记录>")
            } else {
                format!("<读取请求体失败：{e}，未记录>")
            });
            audit.result = code.into();
            let body = serde_json::to_vec(&json!({"error": code})).unwrap();
            audit.duration_ms = started.elapsed().as_millis() as u64;
            audit.result_bytes = Some(body.len() as u64);
            st.audit.write(&audit);
            return (status, [("content-type", "application/json")], body).into_response();
        }
    };

    let parsed: Option<Value> = if body.is_empty() {
        None
    } else {
        serde_json::from_slice(&body).ok()
    };
    let msg = parsed.as_ref().filter(|v| v.is_object());
    let rpc_method = msg
        .and_then(|m| m.get("method"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    // method、tool 在写审计时统一按 200 字截断（AuditRecord::bounded）
    if method == Method::POST {
        audit.method = rpc_method.clone();
    }
    if rpc_method == "tools/call" {
        audit.tool = msg
            .and_then(|m| m["params"]["name"].as_str())
            .unwrap_or("")
            .to_string();
    }

    let reply = process(&st, ip, &method, &headers, parsed.as_ref(), &mut audit).await;

    // 参数只给通过了鉴权且能解析的请求记；其他只记大小
    audit.args = if audit.token.is_empty() {
        Value::String(format!("<未认证，参数 {} 字节未记录>", body.len()))
    } else if matches!(reply.result.as_str(), "parse_error" | "batch_not_supported") {
        Value::String(format!("<无法解析，参数 {} 字节未记录>", body.len()))
    } else if rpc_method == "tools/call" {
        msg.map(|m| sanitize_args(&m["params"]["arguments"]))
            .unwrap_or(Value::Null)
    } else {
        msg.and_then(|m| m.get("params"))
            .map(sanitize_args)
            .unwrap_or(Value::Null)
    };

    let body_bytes = reply
        .body
        .as_ref()
        .map(|b| serde_json::to_vec(b).unwrap_or_default());
    audit.result = reply.result.clone();
    audit.duration_ms = started.elapsed().as_millis() as u64;
    audit.result_bytes = body_bytes.as_ref().map(|b| b.len() as u64);
    st.audit.write(&audit);

    let mut resp = match body_bytes {
        Some(b) => (reply.status, [("content-type", "application/json")], b).into_response(),
        None => reply.status.into_response(),
    };
    for (k, v) in reply.headers {
        if let Ok(hv) = HeaderValue::from_str(&v) {
            resp.headers_mut().insert(k, hv);
        }
    }
    resp
}

async fn process(
    st: &Arc<AppState>,
    ip: std::net::IpAddr,
    method: &Method,
    headers: &HeaderMap,
    parsed: Option<&Value>,
    audit: &mut AuditRecord,
) -> Reply {
    let null = Value::Null;
    let id = parsed.and_then(|m| m.get("id")).unwrap_or(&null).clone();

    if st.is_shutting_down() {
        return Reply::json(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "shutting_down"}),
            "shutting_down",
        );
    }

    // 0. 浏览器来源（MCP 2025-06-18 要求校验 Origin，防 DNS 重绑定）：带了非本机 Origin 直接拒；
    //    不带 Origin 的客户端（Loki、命令行、Agent）不受影响
    if let Some(o) = headers.get("origin") {
        if !crate::settings::origin_is_local(o.to_str().unwrap_or(""), None) {
            return Reply::json(
                StatusCode::FORBIDDEN,
                json!({"error": "origin_not_allowed"}),
                "origin_not_allowed",
            );
        }
    }

    // 1. IP 白名单（只作用于 /mcp）
    let (allow, tokens) = {
        let c = st.cfg.read().unwrap();
        (
            c.allowlist(),
            c.tokens
                .iter()
                .map(|t| (t.name.clone(), t.sha256.clone()))
                .collect::<Vec<_>>(),
        )
    };
    if !allow.allows(ip) {
        return Reply::json(
            StatusCode::FORBIDDEN,
            json!({"error": "ip_not_allowed"}),
            "ip_not_allowed",
        );
    }

    // 2. 令牌
    let presented = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(parse_bearer);
    let Some(presented) = presented else {
        let mut r = Reply::json(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            "token_missing",
        );
        r.headers
            .push(("www-authenticate", "Bearer realm=\"loki-cua\"".into()));
        return r;
    };
    let Some(token_name) = verify_token(
        presented,
        tokens.iter().map(|(n, h)| (n.as_str(), h.as_str())),
    ) else {
        let mut r = Reply::json(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            "token_invalid",
        );
        r.headers.push((
            "www-authenticate",
            "Bearer realm=\"loki-cua\", error=\"invalid_token\"".into(),
        ));
        return r;
    };
    audit.token = token_name.clone();

    // 3. 协议版本头
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
    {
        if !SUPPORTED_VERSIONS.contains(&v) {
            return Reply::json(
                StatusCode::BAD_REQUEST,
                rpc_error(
                    &id,
                    -32600,
                    "unsupported MCP-Protocol-Version",
                    Some(json!({"supported": SUPPORTED_VERSIONS})),
                ),
                "unsupported_protocol_version",
            );
        }
    }

    // 4. 会话
    let session_id = headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if let Some(sid) = &session_id {
        if !st.touch_session(sid, &token_name) {
            return Reply::json(
                StatusCode::NOT_FOUND,
                json!({"error": "session_not_found"}),
                "session_not_found",
            );
        }
    }

    match *method {
        Method::POST => {}
        Method::DELETE => {
            return match session_id {
                Some(sid) => {
                    st.sessions.lock().unwrap().remove(&sid);
                    Reply::empty(StatusCode::OK, "ok")
                }
                None => Reply::json(
                    StatusCode::BAD_REQUEST,
                    json!({"error": "missing_session"}),
                    "missing_session",
                ),
            };
        }
        _ => {
            let mut r = Reply::empty(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
            r.headers.push(("allow", "POST, DELETE".into()));
            return r;
        }
    }

    let Some(msg) = parsed else {
        return Reply::json(
            StatusCode::BAD_REQUEST,
            rpc_error(&null, -32700, "Parse error", None),
            "parse_error",
        );
    };
    if msg.is_array() {
        return Reply::json(
            StatusCode::BAD_REQUEST,
            rpc_error(
                &null,
                -32600,
                "JSON-RPC batch is not supported (MCP 2025-06-18)",
                None,
            ),
            "batch_not_supported",
        );
    }
    let Some(m) = msg.get("method").and_then(Value::as_str) else {
        // 客户端发来的应答：接受
        return Reply::empty(StatusCode::ACCEPTED, "ok");
    };
    if msg.get("id").is_none() {
        // 通知
        return Reply::empty(StatusCode::ACCEPTED, "ok");
    }

    match m {
        "initialize" => {
            let asked = msg["params"]["protocolVersion"]
                .as_str()
                .unwrap_or(PROTOCOL_VERSION);
            let version = if SUPPORTED_VERSIONS.contains(&asked) {
                asked
            } else {
                PROTOCOL_VERSION
            };
            let mut result = json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "loki-cua", "version": crate::VERSION},
            });
            if let Some(ins) = st.driver.instructions() {
                result["instructions"] = Value::String(ins);
            }
            let sid = st.new_session(Session::new(&token_name, &audit.ip));
            let mut r = Reply::json(
                StatusCode::OK,
                json!({"jsonrpc": "2.0", "id": id, "result": result}),
                "ok",
            );
            r.headers.push(("mcp-session-id", sid));
            r
        }
        "ping" => Reply::json(
            StatusCode::OK,
            json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            "ok",
        ),
        "tools/list" | "tools/call" => {
            let params = msg.get("params").cloned();
            let exclusive = m == "tools/call";
            match st.driver.call(m, params, exclusive).await {
                Ok(mut resp) => {
                    let result = classify_result(&resp);
                    resp["id"] = id;
                    Reply::json(StatusCode::OK, resp, result)
                }
                Err(e) => driver_error_reply(&id, &e),
            }
        }
        _ => Reply::json(
            StatusCode::OK,
            rpc_error(&id, -32601, "Method not found", None),
            "method_not_found",
        ),
    }
}

fn driver_error_reply(id: &Value, e: &DriverError) -> Reply {
    let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    Reply::json(
        status,
        rpc_error(id, -32000, e.code(), Some(json!({"reason": e.message()}))),
        e.code(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn length_limit_detected_through_wrappers() {
        let e = axum::body::to_bytes(axum::body::Body::from(vec![0u8; 10]), 5)
            .await
            .unwrap_err();
        assert!(is_length_limit(&e));
        let io = axum::Error::new(std::io::Error::other("connection reset"));
        assert!(!is_length_limit(&io));
    }

    #[test]
    fn classify() {
        assert_eq!(classify_result(&json!({"result": {"content": []}})), "ok");
        assert_eq!(
            classify_result(&json!({"error": {"code": -32602, "message": "x"}})),
            "rpc_error_-32602"
        );
        let env = json!({"ok": false, "error": {"code": "STALE_REF"}}).to_string();
        assert_eq!(
            classify_result(
                &json!({"result": {"isError": true, "content": [{"type": "text", "text": env}]}})
            ),
            "STALE_REF"
        );
        assert_eq!(
            classify_result(
                &json!({"result": {"isError": true, "content": [{"type": "text", "text": "plain"}]}})
            ),
            "tool_error"
        );
    }
}
