//! `loki-cua serve`（默认）/ `loki-cua version`。
//! 退出码：0 正常；2 端口被占用（port_in_use）；3 配置文件损坏（不自动覆盖）；1 其他启动错误。

use loki_cua::config::Config;
use loki_cua::driver::{DriverManager, DriverOptions};
use loki_cua::paths::{data_dir, DataPaths};
use loki_cua::server::{ensure_default_token, ServeOptions};
use loki_cua::{log_error, log_info, log_warn};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "用法：loki-cua [serve|version]\n  serve    启动插件服务（默认）\n  version  显示版本\n";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("serve") => serve(),
        Some("version") | Some("--version") | Some("-V") => {
            println!("loki-cua {}", loki_cua::VERSION);
            ExitCode::SUCCESS
        }
        Some("help") | Some("--help") | Some("-h") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("未知命令：{other}\n{USAGE}");
            ExitCode::from(1)
        }
    }
}

fn serve() -> ExitCode {
    let paths = DataPaths::new(data_dir());
    if let Err(e) = paths.ensure() {
        eprintln!("无法创建数据目录 {}：{e}", paths.root.display());
        return ExitCode::from(1);
    }
    loki_cua::logger::init(&paths.log());
    log_info!(
        "loki-cua {} 启动，数据目录 {}",
        loki_cua::VERSION,
        paths.root.display()
    );

    // 配置：损坏时退出码 3，不覆盖
    let mut first_start = false;
    let mut cfg = match Config::load(&paths.config()) {
        Ok(Some(c)) => c,
        Ok(None) => {
            log_info!("首次启动，生成默认配置");
            first_start = true;
            Config::default()
        }
        Err(e) => {
            log_error!(
                "config_corrupt：配置文件损坏（{}）：{e}。不会自动覆盖，请修正或删除后重启",
                paths.config().display()
            );
            return ExitCode::from(3);
        }
    };
    let pending: Vec<(String, String)> = ensure_default_token(&mut cfg).into_iter().collect();
    if !pending.is_empty() {
        log_info!("已生成令牌「默认」（明文只在设置页显示一次）");
    }
    if first_start || !pending.is_empty() {
        if let Err(e) = cfg.save(&paths.config()) {
            log_error!("保存配置失败：{e}");
            return ExitCode::from(1);
        }
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            log_error!("启动运行时失败：{e}");
            return ExitCode::from(1);
        }
    };
    let code = rt.block_on(async move {
        let ip: IpAddr = match cfg.listen_addr.parse() {
            Ok(ip) => ip,
            Err(_) => {
                log_error!("监听地址不对：{}", cfg.listen_addr);
                return ExitCode::from(3);
            }
        };
        let addr = SocketAddr::new(ip, cfg.port);
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                log_error!("port_in_use：端口 {} 已被占用（{addr}），启动失败", cfg.port);
                return ExitCode::from(2);
            }
            Err(e) => {
                log_error!("监听 {addr} 失败：{e}");
                return ExitCode::from(1);
            }
        };
        log_info!("监听 {addr}（/mcp 要令牌；/settings、/shutdown、/api/settings 只允许本机）");
        if cfg.listen_addr == "0.0.0.0" || cfg.listen_addr == "::" {
            log_warn!("正在监听所有网卡：拿到令牌的人可以操作这台电脑的桌面，请保管好令牌，按需设置 IP 白名单");
        }

        let mut dopts = DriverOptions::default();
        if let Some(bin) = std::env::var_os("LOKI_CUA_DRIVER_BIN").filter(|v| !v.is_empty()) {
            let args = std::env::var("LOKI_CUA_DRIVER_ARGS").unwrap_or_else(|_| "mcp".into());
            log_warn!("开发用：驱动改用 {:?} {args}", bin);
            dopts.override_cmd = Some((PathBuf::from(bin), args.split_whitespace().map(str::to_string).collect()));
        }
        let driver = DriverManager::new(
            loki_cua::driver::spec_for_current(),
            paths.drivers_dir(),
            dopts,
            cfg.proxy.clone(),
        );
        let opts = ServeOptions { paths: paths.clone(), config: cfg, pending_tokens: pending, driver };
        let (state, fut) = match loki_cua::server::start(listener, opts) {
            Ok(x) => x,
            Err(e) => {
                log_error!("启动失败：{e}");
                return ExitCode::from(1);
            }
        };
        // Ctrl+C / SIGTERM 与 /shutdown 走同一套停止流程
        let st = state.clone();
        tokio::spawn(async move {
            wait_signal().await;
            st.request_shutdown();
        });
        fut.await;
        ExitCode::SUCCESS
    });
    // 驱动下载在 spawn_blocking 里，停止时不等它下完（否则要等上百 MB 下载结束才退出）
    rt.shutdown_timeout(std::time::Duration::from_secs(1));
    code
}

#[cfg(unix)]
async fn wait_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = match signal(SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

#[cfg(not(unix))]
async fn wait_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
