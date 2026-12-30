//! 设置页（R14-22）与 `/api/settings/*`、`/shutdown`：只允许本机回环来源，其他来源一律 403，不要令牌。
//!
//! 另外防浏览器跨站：`Host` 必须是 127.0.0.1 / localhost / [::1]（防 DNS 重绑定），
//! 带 `Origin` 时必须是本机地址且端口等于插件当前监听的端口（本机别的端口上的网页不行）；
//! 会改设置的请求还必须带 `X-Loki-CUA: 1` 头（跨站表单发不出）。

use crate::audit::{AuditFilter, RECENT_LIMIT};
use crate::auth::{self, is_loopback, Allowlist};
use crate::config::{now_iso, ProxyConfig, ProxyMode, TokenEntry};
use crate::server::AppState;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

pub mod permissions;

pub const SETTINGS_HTML: &str = include_str!("../assets/settings.html");
pub const CSRF_HEADER: &str = "x-loki-cua";

fn host_is_local(host: &str) -> bool {
    let h = host.trim();
    let name = if let Some(rest) = h.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inner, _)) => inner,
            None => return false,
        }
    } else {
        h.rsplit_once(':').map(|(n, _)| n).unwrap_or(h)
    };
    let name = name.to_ascii_lowercase();
    name == "localhost"
        || name
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// `Origin` 是否本机地址；给了 `port` 时还要求端口一致（没写端口按 80）。
pub fn origin_is_local(origin: &str, port: Option<u16>) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    let hostport = rest.trim_end_matches('/');
    if !host_is_local(hostport) {
        return false;
    }
    let Some(want) = port else {
        return true;
    };
    let given = match hostport.rsplit_once(':') {
        // `[::1]` 这种不带端口的 IPv6 字面量，冒号在方括号里
        Some((h, p)) if !p.contains(']') && !(h.starts_with('[') && !h.ends_with(']')) => {
            p.parse::<u16>().ok()
        }
        _ => Some(80),
    };
    given == Some(want)
}

/// 本机来源检查（不核对 Origin 端口）。`mutating` 为 true 时还要求 `X-Loki-CUA: 1`。
pub fn check_local(peer: IpAddr, headers: &HeaderMap, mutating: bool) -> Result<(), &'static str> {
    check_local_on(peer, headers, mutating, None)
}

/// 本机来源检查；`port` 为插件当前监听端口，带 `Origin` 时端口必须一致。
pub fn check_local_on(
    peer: IpAddr,
    headers: &HeaderMap,
    mutating: bool,
    port: Option<u16>,
) -> Result<(), &'static str> {
    if !is_loopback(peer) {
        return Err("forbidden_non_loopback");
    }
    if let Some(h) = headers.get("host") {
        let h = h.to_str().unwrap_or("");
        if !host_is_local(h) {
            return Err("forbidden_host");
        }
    }
    if let Some(o) = headers.get("origin") {
        if !origin_is_local(o.to_str().unwrap_or(""), port) {
            return Err("forbidden_origin");
        }
    }
    if mutating && headers.get(CSRF_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return Err("forbidden_missing_header");
    }
    Ok(())
}

fn forbidden(code: &str) -> Response {
    (StatusCode::FORBIDDEN, Json(json!({"error": code}))).into_response()
}

async fn guard_api(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let mutating = !matches!(*req.method(), Method::GET | Method::HEAD);
    if let Err(c) = check_local_on(peer.ip(), req.headers(), mutating, Some(st.listen.port())) {
        return forbidden(c);
    }
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert("cache-control", "no-store".parse().unwrap());
    resp
}

pub async fn page(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(c) = check_local_on(peer.ip(), &headers, false, Some(st.listen.port())) {
        return forbidden(c);
    }
    let mut r = Html(SETTINGS_HTML).into_response();
    let h = r.headers_mut();
    h.insert("x-frame-options", "DENY".parse().unwrap());
    h.insert(
        "content-security-policy",
        "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"
            .parse()
            .unwrap(),
    );
    h.insert("cache-control", "no-store".parse().unwrap());
    r
}

/// `POST /shutdown`：断开所有连接 → 停驱动 → 退出码 0。Loki 客户端直接调用，不要求自定义头。
pub async fn shutdown(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(c) = check_local_on(peer.ip(), &headers, false, Some(st.listen.port())) {
        return forbidden(c);
    }
    let st2 = st.clone();
    tokio::spawn(async move {
        // 先让本响应发出去
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        st2.request_shutdown();
    });
    Json(json!({"ok": true})).into_response()
}

pub fn api_router(app: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/state", get(state))
        .route("/tokens", post(create_token))
        .route("/tokens/ack", post(ack_token))
        .route("/tokens/{name}", delete(delete_token))
        .route("/tokens/{name}/reset", post(reset_token))
        .route("/allowlist", put(put_allowlist))
        .route("/listen", put(put_listen))
        .route("/proxy", put(put_proxy))
        .route("/audit-retention", put(put_retention))
        .route("/audit", get(audit_list))
        .route("/audit/export", get(audit_export))
        .route("/driver/retry", post(driver_retry))
        .route("/permissions", get(permissions::get_permissions))
        .route("/permissions/open", post(permissions::open_settings))
        .layer(middleware::from_fn_with_state(app, guard_api))
}

fn bad(code: &str, message: impl Into<String>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({"error": code, "message": message.into()})),
    )
        .into_response()
}

async fn state(State(st): State<Arc<AppState>>) -> Json<Value> {
    let cfg = st.cfg.read().unwrap().clone();
    let pcfg = cfg.proxy.clone();
    // 识别系统代理可能要起子进程或阻塞（WPAD），放到阻塞线程，结果缓存 30 秒
    let detected = tokio::task::spawn_blocking(move || crate::proxy::effective_cached(&pcfg).1)
        .await
        .unwrap_or_default();
    let sessions = st.active_sessions();
    let pending: Vec<Value> = st
        .pending_tokens
        .lock()
        .unwrap()
        .iter()
        .map(|(n, t)| json!({"name": n, "token": t}))
        .collect();
    let restart_required = cfg.port != st.listen.port()
        || cfg.listen_addr.parse::<IpAddr>().ok() != Some(st.listen.ip());
    Json(json!({
        "version": crate::VERSION,
        "platform": crate::driver::current_platform(),
        "permissions_supported": permissions::supported(),
        "data_dir": st.paths.root.display().to_string(),
        "driver": st.driver.status(),
        "listen": {"addr": st.listen.ip().to_string(), "port": st.listen.port()},
        "config_listen": {"addr": cfg.listen_addr, "port": cfg.port},
        "restart_required": restart_required,
        "lan_ips": crate::netinfo::lan_ips(),
        "connections": sessions.len(),
        "connection_list": sessions.iter().map(|s| json!({"ip": s.ip, "token": s.token})).collect::<Vec<_>>(),
        "tokens": cfg.tokens.iter().map(|t| json!({"name": t.name, "created_at": t.created_at})).collect::<Vec<_>>(),
        "pending_tokens": pending,
        "ip_allowlist": cfg.ip_allowlist,
        "audit_retention_days": cfg.audit_retention_days,
        "proxy": {
            "mode": cfg.proxy.mode,
            "manual_url": crate::proxy::mask_url(&cfg.proxy.manual_url),
            "github_mirror": cfg.proxy.github_mirror,
            "pypi_mirror": cfg.proxy.pypi_mirror,
            "detected": detected,
        },
        "started_at": st.started_at,
    }))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn create_token(State(st): State<Arc<AppState>>, Json(b): Json<NameBody>) -> Response {
    let name = match auth::validate_token_name(&b.name) {
        Ok(n) => n,
        Err(m) => return bad("invalid_name", m),
    };
    let token = auth::generate_token();
    let hash = auth::hash_token(&token);
    let n2 = name.clone();
    let r = st.update_config(move |c| {
        if c.tokens.iter().any(|t| t.name == n2) {
            return Err("已有同名令牌".into());
        }
        c.tokens.push(TokenEntry {
            name: n2,
            sha256: hash,
            created_at: now_iso(),
        });
        Ok(())
    });
    match r {
        Ok(_) => {
            crate::log_info!("新建令牌「{name}」");
            Json(json!({"name": name, "token": token})).into_response()
        }
        Err(m) => bad("invalid_name", m),
    }
}

async fn reset_token(State(st): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let token = auth::generate_token();
    let hash = auth::hash_token(&token);
    let n2 = name.clone();
    let r = st.update_config(move |c| {
        let t = c
            .tokens
            .iter_mut()
            .find(|t| t.name == n2)
            .ok_or("没有这个令牌")?;
        t.sha256 = hash;
        t.created_at = now_iso();
        Ok(())
    });
    match r {
        Ok(_) => {
            st.pending_tokens
                .lock()
                .unwrap()
                .retain(|(n, _)| n != &name);
            // 用旧令牌建立的会话作废
            st.sessions.lock().unwrap().retain(|_, s| s.token != name);
            crate::log_info!("重置令牌「{name}」");
            Json(json!({"name": name, "token": token})).into_response()
        }
        Err(m) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "token_not_found", "message": m})),
        )
            .into_response(),
    }
}

async fn ack_token(State(st): State<Arc<AppState>>, Json(b): Json<NameBody>) -> Json<Value> {
    st.pending_tokens
        .lock()
        .unwrap()
        .retain(|(n, _)| n != &b.name);
    Json(json!({"ok": true}))
}

async fn delete_token(State(st): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let n2 = name.clone();
    let r = st.update_config(move |c| {
        if !c.tokens.iter().any(|t| t.name == n2) {
            return Err("not_found".into());
        }
        if c.tokens.len() <= 1 {
            return Err("last".into());
        }
        c.tokens.retain(|t| t.name != n2);
        Ok(())
    });
    match r {
        Ok(_) => {
            st.pending_tokens
                .lock()
                .unwrap()
                .retain(|(n, _)| n != &name);
            st.sessions.lock().unwrap().retain(|_, s| s.token != name);
            crate::log_info!("删除令牌「{name}」");
            Json(json!({"ok": true})).into_response()
        }
        Err(m) if m == "last" => (
            StatusCode::CONFLICT,
            Json(json!({"error": "last_token", "message": "至少保留一个令牌"})),
        )
            .into_response(),
        Err(m) if m == "not_found" => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "token_not_found", "message": "没有这个令牌"})),
        )
            .into_response(),
        Err(m) => bad("save_failed", m),
    }
}

#[derive(Deserialize)]
struct AllowBody {
    lines: Vec<String>,
}

async fn put_allowlist(State(st): State<Arc<AppState>>, Json(b): Json<AllowBody>) -> Response {
    let lines: Vec<String> = b
        .lines
        .iter()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if let Err(line) = Allowlist::parse(&lines) {
        return bad(
            "invalid_cidr",
            format!("这一行不是有效的 IP 或 CIDR：{line}"),
        );
    }
    match st.update_config(|c| {
        c.ip_allowlist = lines.clone();
        Ok(())
    }) {
        Ok(c) => {
            crate::log_info!("IP 白名单改为：{:?}", c.ip_allowlist);
            Json(json!({"ok": true, "ip_allowlist": c.ip_allowlist})).into_response()
        }
        Err(m) => bad("save_failed", m),
    }
}

#[derive(Deserialize)]
struct ListenBody {
    addr: String,
    port: u16,
}

async fn put_listen(State(st): State<Arc<AppState>>, Json(b): Json<ListenBody>) -> Response {
    if b.addr.trim().parse::<IpAddr>().is_err() {
        return bad("invalid_addr", "监听地址要是 IP，如 0.0.0.0、127.0.0.1、::");
    }
    if b.port == 0 {
        return bad("invalid_port", "端口要在 1–65535 之间");
    }
    match st.update_config(|c| {
        c.listen_addr = b.addr.trim().to_string();
        c.port = b.port;
        Ok(())
    }) {
        Ok(_) => Json(json!({"ok": true, "restart_required": true})).into_response(),
        Err(m) => bad("save_failed", m),
    }
}

#[derive(Deserialize)]
struct ProxyBody {
    mode: ProxyMode,
    #[serde(default)]
    manual_url: Option<String>,
    #[serde(default)]
    github_mirror: String,
    #[serde(default)]
    pypi_mirror: String,
}

async fn put_proxy(State(st): State<Arc<AppState>>, Json(b): Json<ProxyBody>) -> Response {
    let current = st.cfg.read().unwrap().proxy.clone();
    // 页面回显的是打码地址（scheme://***@host:port）：host:port 没变才沿用旧的用户名密码；
    // 改了主机或端口还保留 ***@ 的，返回 422 要求重新填写（#1990）
    let manual_url = match b.manual_url {
        Some(u) => match unmask_manual_url(u.trim(), &current.manual_url) {
            Ok(u) => u,
            Err((code, m)) => return bad(code, m),
        },
        None => current.manual_url.clone(),
    };
    if b.mode == ProxyMode::Manual {
        if let Err(m) = crate::proxy::validate_manual_url(&manual_url) {
            return bad("invalid_proxy", m);
        }
    }
    let mirror = b.github_mirror.trim().to_string();
    if !mirror.is_empty() {
        if let Err(m) = crate::download::validate_mirror(&mirror) {
            return bad("invalid_mirror", m);
        }
    }
    let pypi = b.pypi_mirror.trim().to_string();
    if !pypi.is_empty() {
        if let Err(m) = crate::download::validate_pypi_mirror(&pypi) {
            return bad("invalid_pypi_mirror", m);
        }
    }
    let p = ProxyConfig {
        mode: b.mode,
        manual_url,
        github_mirror: mirror,
        pypi_mirror: pypi,
    };
    match st.update_config(|c| {
        c.proxy = p.clone();
        Ok(())
    }) {
        Ok(_) => {
            st.driver.set_proxy(p);
            Json(json!({"ok": true})).into_response()
        }
        Err(m) => bad("save_failed", m),
    }
}

/// 把设置页提交的（可能打码的）手动代理地址还原成要保存的地址。
///
/// 打码地址（`scheme://***@host:port`）只在 `host:port` 和旧地址相同时沿用旧的用户名密码；
/// 主机或端口改了就要求重新填写（返回 `proxy_credentials_required`），免得把旧账号发给新主机（#1990）。
/// 出错时返回（错误码，说明）。
pub fn unmask_manual_url(submitted: &str, current: &str) -> Result<String, (&'static str, String)> {
    const RETYPE: &str = "代理地址里的 *** 是打码后的用户名密码，请重新填写完整地址";
    if !submitted.contains("***@") {
        return Ok(submitted.to_string());
    }
    if submitted == crate::proxy::mask_url(current) {
        return Ok(current.to_string());
    }
    let cur = current
        .split_once("://")
        .and_then(|(_, rest)| rest.rsplit_once('@'));
    let (Some((cred, cur_host)), Some((scheme, rest))) = (cur, submitted.split_once("://")) else {
        return Err(("invalid_proxy", RETYPE.into()));
    };
    let host = rest
        .strip_prefix("***@")
        .ok_or_else(|| ("invalid_proxy", RETYPE.to_string()))?;
    if authority(host) != authority(cur_host) {
        return Err((
            "proxy_credentials_required",
            "代理的主机或端口改了，请重新填写用户名和密码（不会把原来的账号用在新地址上）".into(),
        ));
    }
    Ok(format!("{scheme}://{cred}@{host}"))
}

/// 比较用的 `host:port`：去掉结尾的 `/`，主机名不分大小写。
fn authority(hostport: &str) -> String {
    hostport.trim().trim_end_matches('/').to_ascii_lowercase()
}

#[derive(Deserialize)]
struct RetentionBody {
    days: u32,
}

async fn put_retention(State(st): State<Arc<AppState>>, Json(b): Json<RetentionBody>) -> Response {
    if !(1..=365).contains(&b.days) {
        return bad("invalid_days", "保留天数要在 1–365 之间");
    }
    match st.update_config(|c| {
        c.audit_retention_days = b.days;
        Ok(())
    }) {
        Ok(_) => {
            st.audit.set_retention(b.days);
            st.audit.cleanup(chrono::Local::now().date_naive());
            Json(json!({"ok": true})).into_response()
        }
        Err(m) => bad("save_failed", m),
    }
}

async fn audit_list(State(st): State<Arc<AppState>>, Query(f): Query<AuditFilter>) -> Json<Value> {
    let st2 = st.clone();
    let items = tokio::task::spawn_blocking(move || st2.audit.recent(&f, RECENT_LIMIT))
        .await
        .unwrap_or_default();
    Json(json!({"items": items}))
}

async fn audit_export(State(st): State<Arc<AppState>>) -> Response {
    let today = chrono::Local::now().date_naive();
    let path = st.audit.file_for(today);
    let (body, size) =
        tokio::task::spawn_blocking(move || crate::audit::read_tail(&path, EXPORT_MAX_BYTES))
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
    let fname = format!("loki-cua-audit-{}.jsonl", today.format("%Y-%m-%d"));
    let mut resp = (
        [
            (
                "content-type",
                "application/x-ndjson; charset=utf-8".to_string(),
            ),
            (
                "content-disposition",
                format!("attachment; filename=\"{fname}\""),
            ),
        ],
        body,
    )
        .into_response();
    if size > EXPORT_MAX_BYTES {
        // 文件太大时只导出最后一段；完整文件在数据目录 audit/ 下
        if let Ok(v) = format!("{size}").parse() {
            resp.headers_mut().insert("x-loki-cua-truncated-from", v);
        }
    }
    resp
}

/// 导出今天审计的上限（字节），超出只导出最后这么多（从完整的一行开始）。
pub const EXPORT_MAX_BYTES: u64 = 16 * 1024 * 1024;

async fn driver_retry(State(st): State<Arc<AppState>>) -> Response {
    if st.driver.retry() {
        Json(json!({"ok": true})).into_response()
    } else {
        (
            StatusCode::CONFLICT,
            Json(json!({"error": "not_retryable", "message": "驱动当前状态不能重试"})),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn loopback_only() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "192.0.2.5".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        assert!(check_local(lo, &hm(&[("host", "127.0.0.1:18780")]), false).is_ok());
        assert!(check_local(mapped, &HeaderMap::new(), false).is_ok());
        assert!(check_local(v6, &hm(&[("host", "[::1]:18780")]), false).is_ok());
        assert_eq!(
            check_local(lan, &hm(&[("host", "127.0.0.1:18780")]), false),
            Err("forbidden_non_loopback")
        );
        assert_eq!(
            check_local(
                "::ffff:192.0.2.5".parse().unwrap(),
                &HeaderMap::new(),
                false
            ),
            Err("forbidden_non_loopback")
        );
    }

    #[test]
    fn host_and_origin() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(check_local(lo, &hm(&[("host", "localhost:18780")]), false).is_ok());
        assert!(check_local(lo, &hm(&[("host", "LOCALHOST")]), false).is_ok());
        // DNS 重绑定：域名解析到 127.0.0.1
        assert_eq!(
            check_local(lo, &hm(&[("host", "evil.example:18780")]), false),
            Err("forbidden_host")
        );
        assert_eq!(
            check_local(lo, &hm(&[("host", "192.0.2.5:18780")]), false),
            Err("forbidden_host")
        );
        assert!(check_local(
            lo,
            &hm(&[
                ("host", "127.0.0.1:18780"),
                ("origin", "http://127.0.0.1:18780")
            ]),
            false
        )
        .is_ok());
        assert_eq!(
            check_local(
                lo,
                &hm(&[
                    ("host", "127.0.0.1:18780"),
                    ("origin", "https://evil.example")
                ]),
                false
            ),
            Err("forbidden_origin")
        );
        assert_eq!(
            check_local(lo, &hm(&[("origin", "null")]), false),
            Err("forbidden_origin")
        );
    }

    #[test]
    fn origin_port_must_match() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let ok = |o: &str| {
            check_local_on(
                lo,
                &hm(&[("host", "127.0.0.1:18780"), ("origin", o)]),
                false,
                Some(18780),
            )
        };
        assert!(ok("http://127.0.0.1:18780").is_ok());
        assert!(ok("http://localhost:18780").is_ok());
        assert!(ok("http://[::1]:18780").is_ok());
        assert_eq!(ok("http://localhost:5173"), Err("forbidden_origin"));
        assert_eq!(ok("http://127.0.0.1"), Err("forbidden_origin"));
        assert_eq!(ok("http://[::1]"), Err("forbidden_origin"));
        assert!(origin_is_local("http://[::1]", Some(80)));
        assert!(origin_is_local("http://localhost:5173", None));
        assert!(!origin_is_local("http://evil.example:18780", Some(18780)));
    }

    #[test]
    fn unmask_proxy_url() {
        let cur = "socks5://u:secret@192.0.2.1:1080";
        // 没改：沿用
        assert_eq!(
            unmask_manual_url("socks5://***@192.0.2.1:1080", cur).unwrap(),
            cur
        );
        // 只改了协议、host:port 不变：沿用旧账号
        assert_eq!(
            unmask_manual_url("http://***@192.0.2.1:1080", cur).unwrap(),
            "http://u:secret@192.0.2.1:1080"
        );
        // #1990：改了主机或端口，要求重填，不把旧账号接到新地址
        for changed in [
            "socks5://***@192.0.2.9:1081",
            "socks5://***@192.0.2.9:1080",
            "socks5://***@192.0.2.1:1081",
            "http://***@198.51.100.3:3128",
        ] {
            let (code, msg) = unmask_manual_url(changed, cur).unwrap_err();
            assert_eq!(code, "proxy_credentials_required", "{changed}");
            assert!(msg.contains("重新填写用户名和密码"), "{msg}");
        }
        // 主机名大小写、结尾 / 不算改
        assert_eq!(
            unmask_manual_url(
                "socks5://***@Proxy.Example:1080/",
                "socks5://u:p@proxy.example:1080"
            )
            .unwrap(),
            "socks5://u:p@Proxy.Example:1080/"
        );
        // 新地址不打码：原样
        assert_eq!(
            unmask_manual_url("http://a:b@192.0.2.2:8080", cur).unwrap(),
            "http://a:b@192.0.2.2:8080"
        );
        // 旧地址没有账号，却提交了 ***@
        assert_eq!(
            unmask_manual_url("http://***@192.0.2.2:8080", "http://192.0.2.1:8080")
                .unwrap_err()
                .0,
            "invalid_proxy"
        );
    }

    #[test]
    fn mutating_needs_header() {
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            check_local(lo, &hm(&[("host", "127.0.0.1:1")]), true),
            Err("forbidden_missing_header")
        );
        assert!(check_local(
            lo,
            &hm(&[("host", "127.0.0.1:1"), ("x-loki-cua", "1")]),
            true
        )
        .is_ok());
    }
}
