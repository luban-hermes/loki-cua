//! HTTP 服务：`/healthz`、`/mcp`、`/settings`、`/shutdown`、`/api/settings/*`（R14-15）。

use crate::audit::Audit;
use crate::auth;
use crate::config::{now_iso, Config, TokenEntry};
use crate::driver::DriverManager;
use crate::paths::DataPaths;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// 会话多久没有请求就不算“当前连接”。
pub const SESSION_IDLE: Duration = Duration::from_secs(600);

#[derive(Clone, Debug)]
pub struct Session {
    pub token: String,
    pub ip: String,
    pub last_seen: Instant,
}

impl Session {
    pub fn new(token: &str, ip: &str) -> Self {
        Self {
            token: token.into(),
            ip: ip.into(),
            last_seen: Instant::now(),
        }
    }
}

pub struct AppState {
    pub paths: DataPaths,
    pub cfg: RwLock<Config>,
    pub audit: Audit,
    pub driver: Arc<DriverManager>,
    pub sessions: Mutex<HashMap<String, Session>>,
    /// 新建 / 重置后还没确认保存的令牌明文（只显示一次，确认或重启后清掉）
    pub pending_tokens: Mutex<Vec<(String, String)>>,
    pub listen: SocketAddr,
    pub started_at: String,
    shutting_down: AtomicBool,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl AppState {
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn new_session(&self, s: Session) -> String {
        let id = auth::generate_token();
        let mut g = self.sessions.lock().unwrap();
        g.retain(|_, v| v.last_seen.elapsed() < SESSION_IDLE * 6);
        g.insert(id.clone(), s);
        id
    }

    /// 刷新会话；会话不存在或不是这个令牌建立的返回 false（按 404 处理）。
    pub fn touch_session(&self, id: &str, token: &str) -> bool {
        match self.sessions.lock().unwrap().get_mut(id) {
            Some(s) if s.token == token => {
                s.last_seen = Instant::now();
                true
            }
            _ => false,
        }
    }

    /// 当前连接：最近 10 分钟有请求的 MCP 会话。
    pub fn active_sessions(&self) -> Vec<Session> {
        self.sessions
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.last_seen.elapsed() < SESSION_IDLE)
            .cloned()
            .collect()
    }

    /// 改配置：校验通过才保存并替换内存里的配置。
    pub fn update_config(
        &self,
        f: impl FnOnce(&mut Config) -> Result<(), String>,
    ) -> Result<Config, String> {
        let mut g = self.cfg.write().unwrap();
        let mut next = g.clone();
        f(&mut next)?;
        next.validate()?;
        next.save(&self.paths.config())
            .map_err(|e| format!("保存配置失败：{e}"))?;
        *g = next.clone();
        Ok(next)
    }

    /// 开始停止：拒绝新请求、断开所有连接、停驱动。由调用 `run` 的一方收尾退出。
    pub fn request_shutdown(&self) {
        if !self.shutting_down.swap(true, Ordering::SeqCst) {
            crate::log_info!("收到停止请求：断开所有连接、停止驱动、退出");
            self.sessions.lock().unwrap().clear();
            let _ = self.shutdown_tx.send(true);
        }
    }
}

/// 首次启动或没有令牌时生成「默认」令牌，明文放进 pending（只显示一次）。
pub fn ensure_default_token(cfg: &mut Config) -> Option<(String, String)> {
    if !cfg.tokens.is_empty() {
        return None;
    }
    let t = auth::generate_token();
    cfg.tokens.push(TokenEntry {
        name: "默认".into(),
        sha256: auth::hash_token(&t),
        created_at: now_iso(),
    });
    Some(("默认".into(), t))
}

pub struct ServeOptions {
    pub paths: DataPaths,
    pub config: Config,
    pub pending_tokens: Vec<(String, String)>,
    pub driver: Arc<DriverManager>,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/settings", get(crate::settings::page))
        .route("/shutdown", post(crate::settings::shutdown))
        .nest("/api/settings", crate::settings::api_router(state.clone()))
        // 只作用于上面这些路由（及 404）；/mcp 自己按上限读请求体并记审计，加在 layer 之后
        .layer(middleware::from_fn(read_body_first))
        .route("/mcp", any(crate::mcp::handle))
        .with_state(state)
}

/// 设置页、`/shutdown`、`/api/settings/*` 的请求体上限（字节），和 `/mcp` 相同。
pub const MAX_BODY_BYTES: usize = crate::mcp::MAX_BODY_BYTES;

/// 先把请求体读完（不超过 [`MAX_BODY_BYTES`]），再交给后面的本机来源校验和处理函数（#2001）。
///
/// 校验不过（403 跨站 / 非本机 / 缺自定义头）、内容类型不对（415）等分支不读请求体就回包时，
/// hyper 只试读一次请求体，没读到就关连接；请求体晚到时本端内核回 RST。macOS 上客户端（ureq）
/// 每次读响应前都会 setsockopt 设读超时，连接已被重置时返回 EINVAL（os error 22），
/// 已到的响应头也读不出来。先读完再回包，连接保持一致，keep-alive 也能接着用。
/// 超过上限或读失败时回 413 / 400 并带 `Connection: close`（这时只能断开）。
async fn read_body_first(req: Request, next: Next) -> Response {
    // 声明的长度已超上限：不等请求体，直接回 413
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return close_with(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    }
    let (parts, body) = req.into_parts();
    match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(bytes) => {
            next.run(Request::from_parts(parts, Body::from(bytes)))
                .await
        }
        Err(e) if crate::mcp::is_length_limit(&e) => {
            close_with(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large")
        }
        Err(_) => close_with(StatusCode::BAD_REQUEST, "body_read_error"),
    }
}

/// 请求体没读完就回包：带 `Connection: close`，回完即断开。
fn close_with(status: StatusCode, code: &str) -> Response {
    let mut r = (status, Json(json!({"error": code}))).into_response();
    r.headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("close"));
    r
}

async fn healthz(State(st): State<Arc<AppState>>) -> Json<Value> {
    let d = st.driver.status();
    Json(json!({
        "ok": true,
        "version": crate::VERSION,
        "driver": d.name,
        "driver_state": d.state,
    }))
}

/// 已绑定的监听器上跑服务，直到收到停止请求。返回前已停驱动、删 runtime.json。
pub async fn run(
    listener: tokio::net::TcpListener,
    opts: ServeOptions,
) -> std::io::Result<Arc<AppState>> {
    let (state, fut) = start(listener, opts)?;
    fut.await;
    Ok(state)
}

/// 启动服务，返回状态和“直到退出”的 future（测试里用来拿端口）。
pub fn start(
    listener: tokio::net::TcpListener,
    opts: ServeOptions,
) -> std::io::Result<(Arc<AppState>, impl std::future::Future<Output = ()>)> {
    let listen = listener.local_addr()?;
    let (tx, mut rx) = tokio::sync::watch::channel(false);
    let audit = Audit::new(opts.paths.audit_dir(), opts.config.audit_retention_days);
    let state = Arc::new(AppState {
        paths: opts.paths.clone(),
        cfg: RwLock::new(opts.config),
        audit,
        driver: opts.driver,
        sessions: Mutex::new(HashMap::new()),
        pending_tokens: Mutex::new(opts.pending_tokens),
        listen,
        started_at: now_iso(),
        shutting_down: AtomicBool::new(false),
        shutdown_tx: tx,
    });
    write_runtime(&state.paths, listen.port(), &state.started_at)?;
    // 审计清理：启动时一次，之后每天零点
    let removed = state.audit.cleanup(chrono::Local::now().date_naive());
    if !removed.is_empty() {
        crate::log_info!("清理过期审计：{}", removed.join(", "));
    }
    let st2 = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(crate::audit::until_next_midnight(chrono::Local::now())).await;
            let removed = st2.audit.cleanup(chrono::Local::now().date_naive());
            if !removed.is_empty() {
                crate::log_info!("零点清理过期审计：{}", removed.join(", "));
            }
        }
    });
    state.driver.launch();

    let app = router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let st3 = state.clone();
    let fut = async move {
        let mut rx2 = rx.clone();
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            while !*rx2.borrow() {
                if rx2.changed().await.is_err() {
                    break;
                }
            }
        });
        let server = tokio::spawn(async move {
            let _ = server.await;
        });
        // 等停止信号
        while !*rx.borrow() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        // 停驱动：正在排队或执行的请求立即失败返回，连接随之断开
        st3.driver.stop().await;
        // 最多再等 3 秒让连接关掉，然后不再等
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
        remove_runtime(&st3.paths);
        crate::log_info!("已停止");
    };
    Ok((state, fut))
}

pub fn write_runtime(paths: &DataPaths, port: u16, started_at: &str) -> std::io::Result<()> {
    let v = json!({"port": port, "pid": std::process::id(), "started_at": started_at});
    crate::paths::write_atomic(
        &paths.runtime(),
        serde_json::to_string(&v).unwrap().as_bytes(),
    )
}

pub fn remove_runtime(paths: &DataPaths) {
    let _ = std::fs::remove_file(paths.runtime());
}
