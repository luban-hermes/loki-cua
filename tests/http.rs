//! 端到端（进程内）测试：起真实 HTTP 服务 + 假驱动（examples/mock_driver.rs）。

use loki_cua::config::Config;
use loki_cua::driver::{DriverManager, DriverOptions};
use loki_cua::paths::DataPaths;
use loki_cua::server::{ensure_default_token, AppState, ServeOptions};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn mock_bin() -> PathBuf {
    // 测试程序在目标目录的某层子目录里；向上找 examples/mock_driver
    let name = format!("mock_driver{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().unwrap();
    for dir in exe.ancestors() {
        let p = dir.join("examples").join(&name);
        if p.exists() {
            return p;
        }
    }
    panic!(
        "找不到假驱动 examples/{name}（从 {} 向上找）",
        exe.display()
    );
}

struct Srv {
    st: Arc<AppState>,
    addr: SocketAddr,
    token: String,
    done: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

struct Opts {
    has_desktop: bool,
    queue_timeout: Duration,
    bind: &'static str,
    /// 给了就走真实的下载流程（不用假驱动），代理设成不用
    spec: Option<loki_cua::driver::DriverSpec>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            has_desktop: true,
            queue_timeout: Duration::from_secs(120),
            bind: "127.0.0.1:0",
            spec: None,
        }
    }
}

async fn start(o: Opts) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let paths = DataPaths::new(dir.path());
    paths.ensure().unwrap();
    let mut cfg = Config::default();
    let (_, token) = ensure_default_token(&mut cfg).unwrap();
    if o.spec.is_some() {
        cfg.proxy.mode = loki_cua::config::ProxyMode::None;
    }
    cfg.save(&paths.config()).unwrap();
    let dopts = DriverOptions {
        queue_timeout: o.queue_timeout,
        call_timeout: Duration::from_secs(30),
        init_timeout: Duration::from_secs(10),
        has_desktop: o.has_desktop,
        override_cmd: if o.spec.is_some() {
            None
        } else {
            Some((mock_bin(), vec![]))
        },
    };
    let real_download = o.spec.is_some();
    let driver = DriverManager::new(o.spec, paths.drivers_dir(), dopts, cfg.proxy.clone());
    let listener = tokio::net::TcpListener::bind(o.bind).await.unwrap();
    let opts = ServeOptions {
        paths,
        config: cfg,
        pending_tokens: vec![("默认".into(), token.clone())],
        driver,
    };
    let (st, fut) = loki_cua::server::start(listener, opts).unwrap();
    let addr = st.listen;
    let done = tokio::spawn(fut);
    let s = Srv {
        st,
        addr,
        token,
        done,
        _dir: dir,
    };
    if o.has_desktop && !real_download {
        s.wait_driver("ready").await;
    }
    s
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    fn header(&self, k: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .map(|(_, v)| v.clone())
    }
}

async fn http(
    method: &str,
    url: String,
    headers: Vec<(&'static str, String)>,
    body: Option<String>,
) -> Resp {
    let method = method.to_string();
    tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(60))
            .build();
        let mut req = agent.request(&method, &url);
        for (k, v) in &headers {
            req = req.set(k, v);
        }
        let r = match body {
            Some(b) => req.send_string(&b),
            None => req.call(),
        };
        let resp = match r {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("请求失败：{e}"),
        };
        let status = resp.status();
        let headers = resp
            .headers_names()
            .into_iter()
            .map(|n| {
                let v = resp.header(&n).unwrap_or("").to_string();
                (n, v)
            })
            .collect();
        Resp {
            status,
            headers,
            body: resp.into_string().unwrap_or_default(),
        }
    })
    .await
    .unwrap()
}

impl Srv {
    fn url(&self, p: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), p)
    }

    async fn mcp_with(&self, token: Option<&str>, msg: Value) -> Resp {
        let mut h = vec![
            ("content-type", "application/json".to_string()),
            ("accept", "application/json, text/event-stream".to_string()),
        ];
        if let Some(t) = token {
            h.push(("authorization", format!("Bearer {t}")));
        }
        http("POST", self.url("/mcp"), h, Some(msg.to_string())).await
    }

    async fn mcp(&self, msg: Value) -> Resp {
        self.mcp_with(Some(&self.token.clone()), msg).await
    }

    async fn call(&self, tool: &str, args: Value) -> Resp {
        self.mcp(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})).await
    }

    async fn api(&self, method: &str, path: &str, body: Option<Value>) -> Resp {
        let mut h = vec![("x-loki-cua", "1".to_string())];
        if body.is_some() {
            h.push(("content-type", "application/json".to_string()));
        }
        http(
            method,
            self.url(&format!("/api/settings{path}")),
            h,
            body.map(|b| b.to_string()),
        )
        .await
    }

    fn audit(&self) -> Vec<Value> {
        let f = self.st.audit.file_for(chrono::Local::now().date_naive());
        std::fs::read_to_string(f)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    async fn wait_driver(&self, state: &str) {
        let t0 = Instant::now();
        loop {
            let s = self.st.driver.status();
            if s.state == state {
                return;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "驱动没有进入 {state}：{s:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn stop(self) {
        self.st.request_shutdown();
        tokio::time::timeout(Duration::from_secs(10), self.done)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn healthz_needs_no_token() {
    let s = start(Opts::default()).await;
    let r = http("GET", s.url("/healthz"), vec![], None).await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["version"], loki_cua::VERSION);
    assert_eq!(v["driver_state"], "ready");
    assert!(v["driver"].as_str().unwrap().starts_with("mock_driver"));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn token_required_and_audited() {
    let s = start(Opts::default()).await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    // 不带令牌
    let r = s.mcp_with(None, list.clone()).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.json()["error"], "unauthorized");
    assert!(r.header("www-authenticate").unwrap().starts_with("Bearer"));
    // 令牌不对 / 截断 / 多一位 / 拿摘要当令牌
    let hash = loki_cua::auth::hash_token(&s.token);
    for bad in [
        "x".to_string(),
        s.token[..s.token.len() - 1].to_string(),
        format!("{}A", s.token),
        hash.clone(),
    ] {
        let r = s.mcp_with(Some(&bad), list.clone()).await;
        assert_eq!(r.status, 401, "令牌 {bad} 应被拒");
    }
    // Basic 方案、空 Bearer
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![
            ("authorization", format!("Basic {}", s.token)),
            ("content-type", "application/json".into()),
        ],
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 401);
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![("authorization", "Bearer ".into())],
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 401);
    // GET 也要令牌
    let r = http("GET", s.url("/mcp"), vec![], None).await;
    assert_eq!(r.status, 401);
    // 正确令牌（方案名大小写不敏感）
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![
            ("authorization", format!("bearer {}", s.token)),
            ("content-type", "application/json".into()),
        ],
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 200);

    let a = s.audit();
    assert_eq!(a.len(), 9);
    assert_eq!(a[0]["result"], "token_missing");
    assert_eq!(a[0]["token"], "");
    assert_eq!(a[0]["ip"], "127.0.0.1");
    assert_eq!(a[0]["method"], "tools/list");
    for x in &a[1..5] {
        assert_eq!(x["result"], "token_invalid");
        assert_eq!(x["token"], "");
    }
    assert_eq!(a[7]["method"], "HTTP GET");
    assert_eq!(a[8]["result"], "ok");
    assert_eq!(a[8]["token"], "默认");
    // 审计和配置里都不出现令牌明文
    let audit_text =
        std::fs::read_to_string(s.st.audit.file_for(chrono::Local::now().date_naive())).unwrap();
    assert!(!audit_text.contains(&s.token));
    let cfg_text = std::fs::read_to_string(s.st.paths.config()).unwrap();
    assert!(!cfg_text.contains(&s.token));
    assert!(cfg_text.contains(&hash));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_passthrough_and_audit_fields() {
    let s = start(Opts::default()).await;
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}))
        .await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["id"], 1);
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(v["result"]["serverInfo"]["name"], "loki-cua");
    assert_eq!(v["result"]["instructions"], "mock instructions");
    let sid = r.header("mcp-session-id").expect("应返回会话号");
    // initialized 通知 → 202
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![
            ("authorization", format!("Bearer {}", s.token)),
            ("mcp-session-id", sid.clone()),
            ("content-type", "application/json".into()),
        ],
        Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 202);
    assert_eq!(s.st.active_sessions().len(), 1);

    // tools/list 原样
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": "abc", "method": "tools/list"}))
        .await;
    let v = r.json();
    assert_eq!(v["id"], "abc");
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["echo", "sleep", "shot", "fail", "crash"]);

    // tools/call 原样转发、原样返回
    let long = "长".repeat(250);
    let r = s
        .call("echo", json!({"text": long, "keys": ["ctrl", "l"]}))
        .await;
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["id"], 7);
    let echoed: Value =
        serde_json::from_str(v["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(echoed["text"], long);

    let r = s.call("shot", json!({})).await;
    assert_eq!(r.json()["result"]["content"][0]["type"], "image");
    let r = s.call("fail", json!({})).await;
    assert_eq!(r.status, 200);
    let r = s.call("nope", json!({})).await;
    assert_eq!(r.json()["error"]["code"], -32602);
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": 9, "method": "resources/list"}))
        .await;
    assert_eq!(r.json()["error"]["code"], -32601);
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": 10, "method": "ping"}))
        .await;
    assert_eq!(r.json()["result"], json!({}));
    // 批量请求不支持
    let r = s
        .mcp(json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
        .await;
    assert_eq!(r.status, 400);
    // 协议版本头不认
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![
            ("authorization", format!("Bearer {}", s.token)),
            ("mcp-protocol-version", "1999-01-01".into()),
        ],
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 400);
    // 结束会话后再用 → 404
    let r = http(
        "DELETE",
        s.url("/mcp"),
        vec![
            ("authorization", format!("Bearer {}", s.token)),
            ("mcp-session-id", sid.clone()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    let r = http(
        "POST",
        s.url("/mcp"),
        vec![
            ("authorization", format!("Bearer {}", s.token)),
            ("mcp-session-id", sid),
        ],
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 404);

    let a = s.audit();
    let echo = a.iter().find(|x| x["tool"] == "echo").unwrap();
    assert_eq!(echo["method"], "tools/call");
    assert_eq!(echo["token"], "默认");
    assert_eq!(echo["result"], "ok");
    assert_eq!(
        echo["args"]["text"],
        format!("{}…(原长 250)", "长".repeat(200))
    );
    assert_eq!(echo["args"]["keys"], json!(["ctrl", "l"]));
    assert!(echo["duration_ms"].is_u64());
    assert!(chrono::DateTime::parse_from_rfc3339(echo["time"].as_str().unwrap()).is_ok());
    let shot = a.iter().find(|x| x["tool"] == "shot").unwrap();
    assert!(shot["result_bytes"].as_u64().unwrap() > 4000);
    assert!(!serde_json::to_string(shot).unwrap().contains("BwcH")); // 不存原图
    assert_eq!(
        a.iter().find(|x| x["tool"] == "fail").unwrap()["result"],
        "STALE_REF"
    );
    assert_eq!(
        a.iter().find(|x| x["tool"] == "nope").unwrap()["result"],
        "rpc_error_-32602"
    );
    assert!(a.iter().any(|x| x["result"] == "batch_not_supported"));
    assert!(a.iter().any(|x| x["result"] == "session_not_found"));
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn allowlist_applies_to_mcp_only() {
    let s = start(Opts::default()).await;
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    for (lines, expect) in [
        (json!(["192.0.2.0/24"]), 403),
        (json!(["2001:db8::/32", "::1/128"]), 403),
        (json!(["127.0.0.0/8"]), 200),
        (json!(["127.0.0.1"]), 200),
        (json!(["192.0.2.0/24", "127.0.0.1/32"]), 200),
        (json!([]), 200),
    ] {
        let r = s
            .api("PUT", "/allowlist", Some(json!({"lines": lines})))
            .await;
        assert_eq!(r.status, 200, "{}", r.body);
        let r = s.mcp(ping.clone()).await;
        assert_eq!(r.status, expect, "白名单 {lines}");
        if expect == 403 {
            assert_eq!(r.json()["error"], "ip_not_allowed");
            // 白名单外即使令牌错也是 403（先查 IP）
            let r = s.mcp_with(Some("bad"), ping.clone()).await;
            assert_eq!(r.status, 403);
        }
        // 设置页、健康检查不受白名单影响
        assert_eq!(
            http("GET", s.url("/healthz"), vec![], None).await.status,
            200
        );
        assert_eq!(s.api("GET", "/state", None).await.status, 200);
    }
    let r = s
        .api(
            "PUT",
            "/allowlist",
            Some(json!({"lines": ["192.0.2.0/33"]})),
        )
        .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.json()["error"], "invalid_cidr");
    let a = s.audit();
    let denied: Vec<&Value> = a
        .iter()
        .filter(|x| x["result"] == "ip_not_allowed")
        .collect();
    assert_eq!(denied.len(), 4);
    assert!(denied
        .iter()
        .all(|x| x["ip"] == "127.0.0.1" && x["token"] == ""));
    // 配置已保存
    let cfg = Config::load(&s.st.paths.config()).unwrap().unwrap();
    assert!(cfg.ip_allowlist.is_empty());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn token_management() {
    let s = start(Opts::default()).await;
    let ping = json!({"jsonrpc": "2.0", "id": 1, "method": "ping"});
    let st = s.api("GET", "/state", None).await.json();
    assert_eq!(st["tokens"][0]["name"], "默认");
    assert_eq!(st["pending_tokens"][0]["token"], s.token);
    // 确认后不再显示明文
    s.api("POST", "/tokens/ack", Some(json!({"name": "默认"})))
        .await;
    assert_eq!(
        s.api("GET", "/state", None).await.json()["pending_tokens"],
        json!([])
    );

    // 新建
    let r = s
        .api("POST", "/tokens", Some(json!({"name": "同事 A"})))
        .await;
    assert_eq!(r.status, 200);
    let t2 = r.json()["token"].as_str().unwrap().to_string();
    assert_eq!(s.mcp_with(Some(&t2), ping.clone()).await.status, 200);
    assert_eq!(
        s.api("POST", "/tokens", Some(json!({"name": "同事 A"})))
            .await
            .status,
        422
    );
    assert_eq!(
        s.api("POST", "/tokens", Some(json!({"name": ""})))
            .await
            .status,
        422
    );
    assert_eq!(
        s.api("POST", "/tokens", Some(json!({"name": "字".repeat(31)})))
            .await
            .status,
        422
    );
    let names: Vec<String> = s.api("GET", "/state", None).await.json()["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["默认", "同事 A"]);
    let cfg_text = std::fs::read_to_string(s.st.paths.config()).unwrap();
    assert!(!cfg_text.contains(&t2));

    // 重置：旧的失效、新的可用
    let r = s
        .api("POST", &format!("/tokens/{}/reset", urlenc("同事 A")), None)
        .await;
    assert_eq!(r.status, 200);
    let t3 = r.json()["token"].as_str().unwrap().to_string();
    assert_eq!(s.mcp_with(Some(&t2), ping.clone()).await.status, 401);
    assert_eq!(s.mcp_with(Some(&t3), ping.clone()).await.status, 200);

    // 删除
    let r = s
        .api("DELETE", &format!("/tokens/{}", urlenc("同事 A")), None)
        .await;
    assert_eq!(r.status, 200);
    assert_eq!(s.mcp_with(Some(&t3), ping.clone()).await.status, 401);
    assert_eq!(
        s.api("DELETE", &format!("/tokens/{}", urlenc("没有")), None)
            .await
            .status,
        404
    );
    // 至少保留一个
    let r = s
        .api("DELETE", &format!("/tokens/{}", urlenc("默认")), None)
        .await;
    assert_eq!(r.status, 409);
    assert_eq!(r.json()["error"], "last_token");
    assert_eq!(s.mcp(ping).await.status, 200);
    s.stop().await;
}

fn urlenc(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_cross_site_protection() {
    let s = start(Opts::default()).await;
    // 页面本身
    let r = http("GET", s.url("/settings"), vec![], None).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("Loki CUA 插件设置"));
    assert_eq!(r.header("x-frame-options").as_deref(), Some("DENY"));
    // 改设置不带自定义头 → 403
    let r = http(
        "POST",
        s.url("/api/settings/tokens"),
        vec![("content-type", "application/json".into())],
        Some(json!({"name": "x"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    // DNS 重绑定：Host 不是本机 → 403
    let r = http(
        "GET",
        s.url("/api/settings/state"),
        vec![("host", "evil.example:18780".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    let r = http(
        "GET",
        s.url("/settings"),
        vec![("host", "evil.example".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    // 跨站 Origin → 403（含 /shutdown）
    let r = http(
        "POST",
        s.url("/shutdown"),
        vec![("origin", "https://evil.example".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    let r = http(
        "PUT",
        s.url("/api/settings/allowlist"),
        vec![
            ("origin", "http://evil.example".into()),
            ("x-loki-cua", "1".into()),
            ("content-type", "application/json".into()),
        ],
        Some(json!({"lines": []}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    // 本机别的端口上的网页（开发服务器等）→ 403；本端口的设置页 → 通过
    let r = http(
        "POST",
        s.url("/shutdown"),
        vec![("origin", "http://localhost:5173".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "forbidden_origin");
    let r = http(
        "GET",
        s.url("/api/settings/state"),
        vec![("origin", "http://127.0.0.1:1".into())],
        None,
    )
    .await;
    assert_eq!(r.status, 403);
    let r = http(
        "GET",
        s.url("/api/settings/state"),
        vec![("origin", format!("http://127.0.0.1:{}", s.addr.port()))],
        None,
    )
    .await;
    assert_eq!(r.status, 200);
    // 表单方式（非 JSON）→ 拒绝
    let r = http(
        "POST",
        s.url("/api/settings/tokens"),
        vec![
            ("x-loki-cua", "1".into()),
            ("content-type", "application/x-www-form-urlencoded".into()),
        ],
        Some("name=x".into()),
    )
    .await;
    assert!(r.status >= 400);
    assert!(!s.st.is_shutting_down());
    s.stop().await;
}

/// 原始 TCP：同一条连接上先发一个会被拒绝的请求（请求头先发，`delay` 后再发请求体），
/// 再发一个正常的 `GET /api/settings/state`（`Connection: close`），返回读到的全部响应文本。
///
/// 服务端拒绝前必须读完请求体：否则 hyper 只试读一次请求体，没读到就关连接，晚到的请求体
/// 让对端回 RST，客户端读响应可能失败（macOS 上 ureq 读头时 setsockopt 返回 EINVAL，#2001），
/// 第二个请求也拿不到响应。
fn rejected_then_reused(port: u16, head: String, body: &'static str, delay: Duration) -> String {
    use std::io::{Read, Write};
    let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_nodelay(true).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let head = format!(
        "{head}Host: 127.0.0.1:{port}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes()).unwrap();
    std::thread::sleep(delay);
    // 连接已被关掉时写可能失败；不在这里断言，看后面读到什么
    let _ = c.write_all(body.as_bytes());
    let _ = c.write_all(
        format!(
            "GET /api/settings/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    );
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match c.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => {
                out.extend_from_slice(format!("\n<读失败：{e}>").as_bytes());
                break;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 响应文本里依次出现的状态码。
fn statuses(text: &str) -> Vec<u16> {
    text.match_indices("HTTP/1.1 ")
        .filter_map(|(i, _)| text.get(i + 9..i + 12)?.parse().ok())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn rejected_settings_request_drains_body_and_keeps_connection() {
    let s = start(Opts::default()).await;
    let port = s.addr.port();
    let delay = Duration::from_millis(300);
    let cases: Vec<(&str, String, &'static str, u16)> = vec![
        (
            "跨站 Origin 改白名单",
            "PUT /api/settings/allowlist HTTP/1.1\r\nOrigin: http://evil.example\r\nX-Loki-CUA: 1\r\nContent-Type: application/json\r\n".into(),
            r#"{"lines":[]}"#,
            403,
        ),
        (
            "缺自定义头建令牌",
            "POST /api/settings/tokens HTTP/1.1\r\nContent-Type: application/json\r\n".into(),
            r#"{"name":"x"}"#,
            403,
        ),
        (
            "表单方式建令牌",
            "POST /api/settings/tokens HTTP/1.1\r\nX-Loki-CUA: 1\r\nContent-Type: application/x-www-form-urlencoded\r\n".into(),
            "name=x",
            415,
        ),
        (
            "跨站 Origin 停止插件",
            "POST /shutdown HTTP/1.1\r\nOrigin: http://192.0.2.10\r\nContent-Type: application/json\r\n".into(),
            "{}",
            403,
        ),
    ];
    for (name, head, body, want) in cases {
        let text =
            tokio::task::spawn_blocking(move || rejected_then_reused(port, head, body, delay))
                .await
                .unwrap();
        assert_eq!(
            statuses(&text),
            vec![want, 200],
            "{name}：拒绝后连接应保持可用、第二个请求正常返回；实际响应：\n{text}"
        );
    }
    // 声明的请求体超过上限：不读，回 413 并说明要断开
    let text = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let head = format!(
            "POST /api/settings/tokens HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Loki-CUA: 1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            loki_cua::mcp::MAX_BODY_BYTES + 1
        );
        c.write_all(head.as_bytes()).unwrap();
        let mut out = Vec::new();
        let _ = c.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    })
    .await
    .unwrap();
    assert_eq!(statuses(&text), vec![413], "{text}");
    assert!(
        text.to_ascii_lowercase().contains("connection: close"),
        "{text}"
    );
    assert!(text.contains("payload_too_large"), "{text}");
    assert!(!s.st.is_shutting_down());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_rejects_non_loopback() {
    let ips = loki_cua::netinfo::lan_ips();
    let lan = ips
        .iter()
        .find(|i| !i.contains(':'))
        .cloned()
        .expect("测试机需要一个非回环 IPv4");
    let s = start(Opts {
        bind: "0.0.0.0:0",
        ..Default::default()
    })
    .await;
    let port = s.addr.port();
    let base = format!("http://{lan}:{port}");
    for (m, p) in [
        ("GET", "/settings"),
        ("GET", "/api/settings/state"),
        ("POST", "/shutdown"),
        ("GET", "/api/settings/audit"),
    ] {
        let r = http(
            m,
            format!("{base}{p}"),
            vec![("x-loki-cua", "1".into())],
            None,
        )
        .await;
        assert_eq!(r.status, 403, "{m} {p} 从 {lan} 访问应 403");
        assert_eq!(r.json()["error"], "forbidden_non_loopback");
    }
    // 同一来源访问 /mcp：令牌对就能用，审计记的是局域网 IP
    let r = http(
        "POST",
        format!("{base}/mcp"),
        vec![("authorization", format!("Bearer {}", s.token))],
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(s.audit().last().unwrap()["ip"], lan);
    // 白名单只放回环 → 局域网来源 403
    assert_eq!(
        s.api("PUT", "/allowlist", Some(json!({"lines": ["127.0.0.1"]})))
            .await
            .status,
        200
    );
    let r = http(
        "POST",
        format!("{base}/mcp"),
        vec![("authorization", format!("Bearer {}", s.token))],
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    assert!(!s.st.is_shutting_down());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn calls_are_queued_one_at_a_time() {
    let s = Arc::new(start(Opts::default()).await);
    let mut hs = Vec::new();
    for _ in 0..3 {
        let s2 = s.clone();
        hs.push(tokio::spawn(async move {
            s2.call("sleep", json!({"ms": 300})).await
        }));
    }
    let mut spans = Vec::new();
    for h in hs {
        let r = h.await.unwrap();
        assert_eq!(r.status, 200);
        let t: Value =
            serde_json::from_str(r.json()["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        spans.push((t["start"].as_u64().unwrap(), t["end"].as_u64().unwrap()));
    }
    spans.sort();
    for w in spans.windows(2) {
        assert!(w[1].0 >= w[0].1, "两个调用重叠了：{spans:?}");
    }
    // tools/list 不排队：执行长调用时列工具不用等
    let s2 = s.clone();
    let long = tokio::spawn(async move { s2.call("sleep", json!({"ms": 1500})).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t0 = Instant::now();
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        .await;
    assert_eq!(r.status, 200);
    assert!(t0.elapsed() < Duration::from_millis(1000));
    assert_eq!(long.await.unwrap().status, 200);
    let s = Arc::try_unwrap(s).ok().unwrap();
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn queue_timeout_returns_503() {
    let s = Arc::new(
        start(Opts {
            queue_timeout: Duration::from_millis(300),
            ..Default::default()
        })
        .await,
    );
    let s2 = s.clone();
    let first = tokio::spawn(async move { s2.call("sleep", json!({"ms": 1500})).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let r = s.call("echo", json!({"text": "排队"})).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.json()["error"]["message"], "queue_timeout");
    assert_eq!(first.await.unwrap().status, 200);
    let a = s.audit();
    let q = a.iter().find(|x| x["result"] == "queue_timeout").unwrap();
    assert_eq!(q["tool"], "echo");
    assert_eq!(q["token"], "默认");
    let s = Arc::try_unwrap(s).ok().unwrap();
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn driver_restarts_once_then_unavailable() {
    let s = start(Opts::default()).await;
    let r = s.call("crash", json!({})).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.json()["error"]["message"], "driver_unavailable");
    // 自动重启一次（等看护任务记下重启后再等就绪）
    let t0 = Instant::now();
    while s.st.driver.status().restarts < 1 {
        assert!(t0.elapsed() < Duration::from_secs(20), "驱动没有自动重启");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    s.wait_driver("ready").await;
    assert_eq!(s.st.driver.status().restarts, 1);
    assert_eq!(s.call("echo", json!({"a": 1})).await.status, 200);
    // 再退出 → 不再重启
    let r = s.call("crash", json!({})).await;
    assert_eq!(r.status, 503);
    s.wait_driver("error").await;
    let st = s.st.driver.status();
    assert_eq!(st.reason_code, Some("driver_unavailable"));
    assert!(st.detail.contains("重启一次后仍退出"), "{}", st.detail);
    assert!(st.can_retry);
    let r = s.call("echo", json!({})).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.json()["error"]["message"], "driver_unavailable");
    assert_eq!(
        http("GET", s.url("/healthz"), vec![], None).await.json()["driver_state"],
        "error"
    );
    // 设置页显示原因
    let st = s.api("GET", "/state", None).await.json();
    assert_eq!(st["driver"]["reason_code"], "driver_unavailable");
    assert!(st["driver"]["stderr_tail"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l.as_str().unwrap().contains("crashing")));
    // 手动重试后恢复
    assert_eq!(s.api("POST", "/driver/retry", None).await.status, 200);
    s.wait_driver("ready").await;
    assert_eq!(s.call("echo", json!({})).await.status, 200);
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_desktop_session() {
    let s = start(Opts {
        has_desktop: false,
        ..Default::default()
    })
    .await;
    s.wait_driver("error").await;
    assert_eq!(s.st.driver.status().reason_code, Some("no_desktop_session"));
    let r = s.call("echo", json!({})).await;
    assert_eq!(r.status, 503);
    assert_eq!(r.json()["error"]["message"], "no_desktop_session");
    let r = s
        .mcp(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .await;
    assert_eq!(r.status, 503);
    assert_eq!(
        http("GET", s.url("/healthz"), vec![], None).await.json()["driver_state"],
        "error"
    );
    assert_eq!(s.audit().last().unwrap()["result"], "no_desktop_session");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_write_failure_does_not_block() {
    let s = start(Opts::default()).await;
    let dir = s.st.audit.dir().to_path_buf();
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::write(&dir, b"blocker").unwrap();
    let r = s.call("echo", json!({"x": 1})).await;
    assert_eq!(r.status, 200);
    std::fs::remove_file(&dir).unwrap();
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_list_filter_export_and_retention() {
    let s = start(Opts::default()).await;
    s.call("echo", json!({"t": 1})).await;
    s.call("shot", json!({})).await;
    s.mcp_with(
        None,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo"}}),
    )
    .await;
    let all = s.api("GET", "/audit", None).await.json();
    assert_eq!(all["items"].as_array().unwrap().len(), 3);
    assert_eq!(all["items"][0]["result"], "token_missing");
    let f = s.api("GET", "/audit?tool=shot", None).await.json();
    assert_eq!(f["items"].as_array().unwrap().len(), 1);
    let f = s
        .api("GET", &format!("/audit?token={}", urlenc("默认")), None)
        .await
        .json();
    assert_eq!(f["items"].as_array().unwrap().len(), 2);
    let f = s.api("GET", "/audit?ip=198.51.100.9", None).await.json();
    assert_eq!(f["items"].as_array().unwrap().len(), 0);
    let r = s.api("GET", "/audit/export", None).await;
    assert_eq!(r.status, 200);
    assert!(r
        .header("content-disposition")
        .unwrap()
        .contains("attachment"));
    assert_eq!(r.body.lines().count(), 3);
    // 保留天数
    assert_eq!(
        s.api("PUT", "/audit-retention", Some(json!({"days": 0})))
            .await
            .status,
        422
    );
    assert_eq!(
        s.api("PUT", "/audit-retention", Some(json!({"days": 366})))
            .await
            .status,
        422
    );
    let old =
        s.st.audit
            .file_for(chrono::Local::now().date_naive() - chrono::Duration::days(10));
    std::fs::write(&old, b"{}\n").unwrap();
    assert_eq!(
        s.api("PUT", "/audit-retention", Some(json!({"days": 7})))
            .await
            .status,
        200
    );
    assert!(!old.exists());
    assert_eq!(
        Config::load(&s.st.paths.config())
            .unwrap()
            .unwrap()
            .audit_retention_days,
        7
    );
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_and_listen_settings() {
    let s = start(Opts::default()).await;
    let r = s.api("PUT", "/proxy", Some(json!({"mode": "manual", "manual_url": "socks5://u:secret@192.0.2.12:1080", "github_mirror": "https://ghfast.top/"}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let st = s.api("GET", "/state", None).await.json();
    assert_eq!(st["proxy"]["mode"], "manual");
    assert_eq!(st["proxy"]["manual_url"], "socks5://***@192.0.2.12:1080");
    assert_eq!(st["proxy"]["detected"]["source"], "手动");
    assert!(!s.api("GET", "/state", None).await.body.contains("secret"));
    // 回传打码地址时保留原密码
    let r = s.api("PUT", "/proxy", Some(json!({"mode": "manual", "manual_url": "socks5://***@192.0.2.12:1080", "github_mirror": ""}))).await;
    assert_eq!(r.status, 200);
    assert_eq!(
        Config::load(&s.st.paths.config())
            .unwrap()
            .unwrap()
            .proxy
            .manual_url,
        "socks5://u:secret@192.0.2.12:1080"
    );
    // #1990：改了主机端口（仍是 ***@）：422 要求重填，不把原账号接到新地址，配置不变
    let r = s.api("PUT", "/proxy", Some(json!({"mode": "manual", "manual_url": "socks5://***@192.0.2.13:1081", "github_mirror": ""}))).await;
    assert_eq!(r.status, 422, "{}", r.body);
    assert_eq!(r.json()["error"], "proxy_credentials_required");
    assert_eq!(
        Config::load(&s.st.paths.config())
            .unwrap()
            .unwrap()
            .proxy
            .manual_url,
        "socks5://u:secret@192.0.2.12:1080"
    );
    // 新主机带上重新填写的账号：照常保存
    let r = s.api("PUT", "/proxy", Some(json!({"mode": "manual", "manual_url": "socks5://v:other@192.0.2.13:1081", "github_mirror": ""}))).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        Config::load(&s.st.paths.config())
            .unwrap()
            .unwrap()
            .proxy
            .manual_url,
        "socks5://v:other@192.0.2.13:1081"
    );
    // https:// 代理拒绝并提示
    let r = s
        .api(
            "PUT",
            "/proxy",
            Some(json!({"mode": "manual", "manual_url": "https://192.0.2.1:8443"})),
        )
        .await;
    assert_eq!(r.status, 422);
    assert!(r.json()["message"].as_str().unwrap().contains("http://"));
    assert_eq!(
        s.api(
            "PUT",
            "/proxy",
            Some(json!({"mode": "manual", "manual_url": "192.0.2.1"}))
        )
        .await
        .status,
        422
    );
    assert_eq!(
        s.api(
            "PUT",
            "/proxy",
            Some(json!({"mode": "none", "github_mirror": "ghfast.top"}))
        )
        .await
        .status,
        422
    );
    // PyPI 镜像（S2）：要 https://；保存后回显并写进配置；不填 = 官方 PyPI
    for bad in [
        "pypi.tuna.tsinghua.edu.cn/simple",
        "http://192.0.2.5/simple",
        "https://a b/simple",
    ] {
        let r = s
            .api(
                "PUT",
                "/proxy",
                Some(json!({"mode": "none", "pypi_mirror": bad})),
            )
            .await;
        assert_eq!(r.status, 422, "{bad}");
        assert!(r.body.contains("invalid_pypi_mirror"), "{}", r.body);
    }
    // 带账号的地址（R2-S2）：422「不支持带账号的 PyPI 镜像地址」，不写进配置、设置页不回显
    let r = s
        .api(
            "PUT",
            "/proxy",
            Some(json!({"mode": "none", "pypi_mirror": "https://user:s3cret@192.0.2.10/simple"})),
        )
        .await;
    assert_eq!(r.status, 422, "{}", r.body);
    assert!(r.body.contains("invalid_pypi_mirror"), "{}", r.body);
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("不支持带账号的 PyPI 镜像地址"),
        "{}",
        r.body
    );
    assert!(!r.body.contains("s3cret"), "{}", r.body);
    let st = s.api("GET", "/state", None).await;
    assert!(!st.body.contains("s3cret"), "{}", st.body);
    assert_eq!(st.json()["proxy"]["pypi_mirror"], "");
    let r = s
        .api(
            "PUT",
            "/proxy",
            Some(json!({"mode": "none", "pypi_mirror": " https://pypi.tuna.tsinghua.edu.cn/simple "})),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        s.api("GET", "/state", None).await.json()["proxy"]["pypi_mirror"],
        "https://pypi.tuna.tsinghua.edu.cn/simple"
    );
    assert_eq!(
        Config::load(&s.st.paths.config())
            .unwrap()
            .unwrap()
            .proxy
            .pypi_mirror,
        "https://pypi.tuna.tsinghua.edu.cn/simple"
    );
    assert_eq!(
        s.api("PUT", "/proxy", Some(json!({"mode": "none"})))
            .await
            .status,
        200
    );
    assert_eq!(
        s.api("GET", "/state", None).await.json()["proxy"]["pypi_mirror"],
        ""
    );
    assert_eq!(
        s.api("GET", "/state", None).await.json()["proxy"]["detected"]["source"],
        "不用代理"
    );
    assert_eq!(
        s.api("PUT", "/proxy", Some(json!({"mode": "system"})))
            .await
            .status,
        200
    );
    // 监听设置：保存但要重启
    let r = s
        .api(
            "PUT",
            "/listen",
            Some(json!({"addr": "127.0.0.1", "port": 18999})),
        )
        .await;
    assert_eq!(r.json()["restart_required"], true);
    let st = s.api("GET", "/state", None).await.json();
    assert_eq!(st["restart_required"], true);
    assert_eq!(st["config_listen"]["port"], 18999);
    assert_eq!(
        s.api(
            "PUT",
            "/listen",
            Some(json!({"addr": "localhost", "port": 1}))
        )
        .await
        .status,
        422
    );
    assert_eq!(
        s.api(
            "PUT",
            "/listen",
            Some(json!({"addr": "0.0.0.0", "port": 0}))
        )
        .await
        .status,
        422
    );
    assert!(st["lan_ips"].is_array());
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_disconnects_and_removes_runtime() {
    let s = Arc::new(start(Opts::default()).await);
    let rt: Value =
        serde_json::from_str(&std::fs::read_to_string(s.st.paths.runtime()).unwrap()).unwrap();
    assert_eq!(rt["port"], s.addr.port());
    assert_eq!(rt["pid"], std::process::id());
    assert!(chrono::DateTime::parse_from_rfc3339(rt["started_at"].as_str().unwrap()).is_ok());
    // 一个正在执行、一个在排队
    let s1 = s.clone();
    let busy = tokio::spawn(async move { s1.call("sleep", json!({"ms": 20000})).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s2 = s.clone();
    let queued = tokio::spawn(async move { s2.call("echo", json!({})).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = Instant::now();
    let r = http("POST", s.url("/shutdown"), vec![], None).await;
    assert_eq!(r.status, 200);
    // 正在执行和排队的请求都很快结束（驱动被停）
    let b = tokio::time::timeout(Duration::from_secs(8), busy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(b.status, 503);
    let q = tokio::time::timeout(Duration::from_secs(8), queued)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(q.status, 503);
    assert!(t0.elapsed() < Duration::from_secs(8));
    let s = Arc::try_unwrap(s).ok().unwrap();
    let addr = s.addr;
    let paths = s.st.paths.clone();
    tokio::time::timeout(Duration::from_secs(10), s.done)
        .await
        .unwrap()
        .unwrap();
    assert!(!paths.runtime().exists());
    // 端口已关闭
    assert!(std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
}

/// 原样发一个 POST /mcp（body 不是 JSON 也行）。
async fn raw_mcp(s: &Srv, token: Option<&str>, body: String) -> Resp {
    let mut h = vec![("content-type", "application/json".to_string())];
    if let Some(t) = token {
        h.push(("authorization", format!("Bearer {t}")));
    }
    http("POST", s.url("/mcp"), h, Some(body)).await
}

/// #1990：客户端发了一半请求体就断开：记 body_read_error，不记成 payload_too_large。
#[tokio::test(flavor = "multi_thread")]
async fn truncated_body_is_body_read_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = start(Opts::default()).await;
    let mut c = tokio::net::TcpStream::connect(s.addr).await.unwrap();
    let head = format!(
        "POST /mcp HTTP/1.1\r\nhost: 127.0.0.1:{}\r\ncontent-type: application/json\r\ncontent-length: 1000\r\n\r\n{{\"jsonrpc\"",
        s.addr.port()
    );
    c.write_all(head.as_bytes()).await.unwrap();
    c.shutdown().await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut buf)).await;
    let t0 = Instant::now();
    let a = loop {
        let a = s.audit();
        if !a.is_empty() || t0.elapsed() > Duration::from_secs(5) {
            break a;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(a[0]["result"], "body_read_error");
    assert!(a[0]["args"]
        .as_str()
        .unwrap()
        .starts_with("<读取请求体失败："));
    // 超过上限的仍是 413 payload_too_large
    let r = raw_mcp(&s, None, "x".repeat(loki_cua::mcp::MAX_BODY_BYTES + 1)).await;
    assert_eq!(r.status, 413);
    assert_eq!(s.audit()[1]["result"], "payload_too_large");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn audit_lines_are_bounded() {
    use loki_cua::audit::MAX_LINE_BYTES;
    let s = start(Opts::default()).await;
    // ① 不带令牌：几十万个短字符串的 args
    let many = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "echo", "arguments": {"list": vec!["ab"; 300_000]}}});
    let r = s.mcp_with(None, many).await;
    assert_eq!(r.status, 401);
    // ② 不带令牌：超长 params.name
    let long_name = "n".repeat(1_500_000);
    let r = s
        .mcp_with(
            None,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": long_name}}),
        )
        .await;
    assert_eq!(r.status, 401);
    // ③ 令牌不对：超长 method
    let r = s
        .mcp_with(
            Some("wrong"),
            json!({"jsonrpc": "2.0", "id": 3, "method": "m".repeat(1_000_000)}),
        )
        .await;
    assert_eq!(r.status, 401);
    // ④ 已认证但参数很大：args 整段换成 …(原长 N)
    let r = s.call("echo", json!({"items": vec!["ab"; 100_000]})).await;
    assert_eq!(r.status, 200);
    // ⑤ 已认证但解析不了
    let r = raw_mcp(
        &s,
        Some(&s.token.clone()),
        format!("{{{}", "x".repeat(500_000)),
    )
    .await;
    assert_eq!(r.status, 400);
    // ⑥ 超过请求体上限：413，记 payload_too_large
    let r = raw_mcp(&s, None, "x".repeat(loki_cua::mcp::MAX_BODY_BYTES + 1024)).await;
    assert_eq!(r.status, 413);
    assert_eq!(r.json()["error"], "payload_too_large");

    let f = s.st.audit.file_for(chrono::Local::now().date_naive());
    let text = std::fs::read_to_string(f).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 6);
    for l in &lines {
        assert!(l.len() <= MAX_LINE_BYTES, "审计行 {} 字节超过上限", l.len());
    }
    let a = s.audit();
    assert_eq!(a[0]["result"], "token_missing");
    assert_eq!(a[0]["tool"], "echo");
    let args0 = a[0]["args"].as_str().unwrap();
    assert!(
        args0.starts_with("<未认证，参数 ") && args0.ends_with(" 字节未记录>"),
        "{args0}"
    );
    assert!(!text.contains("\"ab\""));
    let tool1 = a[1]["tool"].as_str().unwrap();
    assert_eq!(tool1, format!("{}…(原长 1500000)", "n".repeat(200)));
    assert_eq!(a[2]["result"], "token_invalid");
    assert!(a[2]["method"]
        .as_str()
        .unwrap()
        .ends_with("…(原长 1000000)"));
    assert_eq!(a[3]["result"], "ok");
    assert_eq!(a[3]["token"], "默认");
    assert!(a[3]["args"].as_str().unwrap().starts_with("…(原长 "));
    assert_eq!(a[4]["result"], "parse_error");
    assert!(a[4]["args"]
        .as_str()
        .unwrap()
        .starts_with("<无法解析，参数 "));
    assert_eq!(a[5]["result"], "payload_too_large");
    assert_eq!(a[5]["token"], "");
    // 设置页能正常列出
    let list = s.api("GET", "/audit", None).await;
    assert_eq!(list.status, 200);
    assert_eq!(list.json()["items"].as_array().unwrap().len(), 6);
    s.stop().await;
}

/// 本地小 HTTP 服务：每个请求都回同一份内容。返回下载地址。
fn serve_bytes(body: Vec<u8>) -> String {
    use std::io::{BufRead, BufReader, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            while r.read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let mut s = s;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&body);
        }
    });
    format!("http://{addr}/agent-desktop-linux-x64.tar.gz")
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_download_is_rejected() {
    let url = serve_bytes(b"not the real driver".to_vec());
    let spec = loki_cua::driver::DriverSpec {
        driver: "agent-desktop".into(),
        repo: String::new(),
        version: "v1.4.1".into(),
        license: String::new(),
        url,
        // 上游 v1.4.1 linux 包的摘要开头，与服务返回的内容对不上
        sha256: "c23fe4e4".to_string() + &"0".repeat(56),
        size: None,
        archive: "tar.gz".into(),
        bin: "agent-desktop".into(),
        args: vec!["mcp".into()],
        ..Default::default()
    };
    let s = start(Opts {
        spec: Some(spec),
        ..Default::default()
    })
    .await;
    s.wait_driver("error").await;
    let st = s.st.driver.status();
    assert_eq!(st.reason_code, Some("download_failed"), "{st:?}");
    assert!(st.detail.contains("SHA-256 不一致"), "{}", st.detail);
    assert!(st.can_retry);
    let h = http("GET", s.url("/healthz"), vec![], None).await.json();
    assert_eq!(h["driver_state"], "error");
    // .part、压缩包、解压目录都不存在
    let drivers = s.st.paths.drivers_dir();
    let dl = drivers.join(".download");
    let left: Vec<_> = std::fs::read_dir(&dl)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "下载目录有残留：{left:?}");
    assert!(!drivers.join("agent-desktop").exists());
    // 调用 MCP 返回驱动不可用
    let r = s.call("desktop_screenshot", json!({})).await;
    assert_eq!(r.status, 503);
    s.stop().await;
}

/// #1990：drivers.toml 的 size 小于实际下载内容时立刻中止，不留 `.part`。
#[tokio::test(flavor = "multi_thread")]
async fn oversized_download_is_aborted() {
    let url = serve_bytes(vec![b'x'; 64 * 1024]);
    let spec = loki_cua::driver::DriverSpec {
        driver: "agent-desktop".into(),
        repo: String::new(),
        version: "v1.4.1".into(),
        license: String::new(),
        url,
        sha256: "0".repeat(64),
        size: Some(1000),
        archive: "tar.gz".into(),
        bin: "agent-desktop".into(),
        args: vec!["mcp".into()],
        ..Default::default()
    };
    let s = start(Opts {
        spec: Some(spec),
        ..Default::default()
    })
    .await;
    s.wait_driver("error").await;
    let st = s.st.driver.status();
    assert_eq!(st.reason_code, Some("download_failed"), "{st:?}");
    assert!(st.detail.contains("超过上限 1000 字节"), "{}", st.detail);
    let dl = s.st.paths.drivers_dir().join(".download");
    let left: Vec<_> = std::fs::read_dir(&dl)
        .map(|rd| rd.flatten().map(|e| e.file_name()).collect())
        .unwrap_or_default();
    assert!(left.is_empty(), "下载目录有残留：{left:?}");
    s.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_origin_and_session_binding() {
    let s = start(Opts::default()).await;
    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let h = |token: &str, extra: Vec<(&'static str, String)>| {
        let mut v = vec![
            ("content-type", "application/json".to_string()),
            ("accept", "application/json, text/event-stream".to_string()),
            ("authorization", format!("Bearer {token}")),
        ];
        v.extend(extra);
        v
    };
    // 带非本机 Origin → 403，即使令牌对
    let tok = s.token.clone();
    let r = http(
        "POST",
        s.url("/mcp"),
        h(&tok, vec![("origin", "https://evil.example".into())]),
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    assert_eq!(r.json()["error"], "origin_not_allowed");
    assert_eq!(s.audit().last().unwrap()["result"], "origin_not_allowed");
    // 本机 Origin、不带 Origin → 正常
    let r = http(
        "POST",
        s.url("/mcp"),
        h(&tok, vec![("origin", "http://localhost:6274".into())]),
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 200);
    // 会话绑定令牌：令牌 B 拿令牌 A 的会话 → 404
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}});
    let r = s.mcp(init).await;
    let sid = r.header("mcp-session-id").unwrap();
    let b = s
        .api("POST", "/tokens", Some(json!({"name": "同事"})))
        .await
        .json();
    let tok_b = b["token"].as_str().unwrap().to_string();
    let r = http(
        "POST",
        s.url("/mcp"),
        h(&tok_b, vec![("mcp-session-id", sid.clone())]),
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 404);
    assert_eq!(r.json()["error"], "session_not_found");
    let r = http(
        "POST",
        s.url("/mcp"),
        h(&tok, vec![("mcp-session-id", sid)]),
        Some(list.to_string()),
    )
    .await;
    assert_eq!(r.status, 200);
    s.stop().await;
}

/// #1883：设置页 macOS 授权一节。只有 macOS 显示；授权状态问驱动的只读工具 `check_permissions`，
/// 不走 /mcp、不记审计；读不到时给「未知」和原因；打开系统设置只认两个面板。
#[tokio::test(flavor = "multi_thread")]
async fn macos_permission_section() {
    let mac = cfg!(target_os = "macos");
    let s = start(Opts::default()).await;
    let csrf = || {
        vec![
            ("x-loki-cua", "1".to_string()),
            ("content-type", "application/json".to_string()),
        ]
    };
    let st = http("GET", s.url("/api/settings/state"), vec![], None)
        .await
        .json();
    assert_eq!(st["permissions_supported"], mac);
    let r = http("GET", s.url("/api/settings/permissions"), vec![], None).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["supported"], mac);
    // 假驱动没有 check_permissions：状态未知，原因带上驱动的报错
    let p = loki_cua::settings::permissions::read(&s.st.driver).await;
    assert_eq!((p.accessibility, p.screen_recording), (None, None));
    assert!(
        p.detail.contains("unknown tool check_permissions"),
        "{}",
        p.detail
    );
    if mac {
        assert_eq!(r.json()["accessibility"], Value::Null);
    }
    // 不记审计（不是远程 /mcp 调用）
    assert!(!s.audit().iter().any(|a| a["tool"] == "check_permissions"));
    // 打开系统设置：不带自定义头 403、面板不认识 422、非 macOS 409
    let r = http(
        "POST",
        s.url("/api/settings/permissions/open"),
        vec![("content-type", "application/json".into())],
        Some(json!({"pane": "accessibility"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 403);
    let r = http(
        "POST",
        s.url("/api/settings/permissions/open"),
        csrf(),
        Some(json!({"pane": "camera"}).to_string()),
    )
    .await;
    assert_eq!(r.status, 422);
    assert_eq!(r.json()["error"], "invalid_pane");
    if !mac {
        let r = http(
            "POST",
            s.url("/api/settings/permissions/open"),
            csrf(),
            Some(json!({"pane": "screen_recording"}).to_string()),
        )
        .await;
        assert_eq!(r.status, 409);
        assert_eq!(r.json()["error"], "not_supported");
    }
    // 设置页里有这一节
    let page = http("GET", s.url("/settings"), vec![], None).await;
    assert!(page.body.contains("macOS 授权") && page.body.contains("屏幕录制"));
    s.stop().await;

    // 没有桌面会话：驱动没起，读授权给出原因、不卡住
    let s = start(Opts {
        has_desktop: false,
        ..Default::default()
    })
    .await;
    s.wait_driver("error").await;
    let t = std::time::Instant::now();
    let p = loki_cua::settings::permissions::read(&s.st.driver).await;
    assert!(t.elapsed() < Duration::from_secs(3));
    assert_eq!(p.accessibility, None);
    assert!(p.detail.contains("驱动未就绪"), "{}", p.detail);
    s.stop().await;
}
