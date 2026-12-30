//! 进程级测试：退出码（0 / 2 port_in_use / 3 配置损坏）、runtime.json、首次启动的默认令牌、version。

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_loki-cua");

fn mock_bin() -> PathBuf {
    let name = format!("mock_driver{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .map(|d| d.join("examples").join(&name))
        .find(|p| p.exists())
        .expect("找不到假驱动")
}

fn cmd(data: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.env("LOKI_CUA_DATA_DIR", data)
        .env("LOKI_CUA_DRIVER_BIN", mock_bin())
        .env("LOKI_CUA_DRIVER_ARGS", "")
        .env("DISPLAY", ":99")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_cfg(data: &Path, body: &str) {
    std::fs::create_dir_all(data).unwrap();
    std::fs::write(data.join("config.toml"), body).unwrap();
}

fn wait_exit(child: &mut Child, secs: u64) -> Option<i32> {
    let t0 = Instant::now();
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            return st.code();
        }
        if t0.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn get(port: u16, path: &str) -> Result<String, String> {
    ureq::get(&format!("http://127.0.0.1:{port}{path}"))
        .timeout(Duration::from_secs(5))
        .call()
        .map_err(|e| e.to_string())
        .and_then(|r| r.into_string().map_err(|e| e.to_string()))
}

#[test]
fn version_command() {
    let out = Command::new(BIN).arg("version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("loki-cua {}", env!("CARGO_PKG_VERSION"))
    );
    let out = Command::new(BIN).arg("bogus").output().unwrap();
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn port_in_use_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let holder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = holder.local_addr().unwrap().port();
    write_cfg(
        dir.path(),
        &format!("listen_addr = \"127.0.0.1\"\nport = {port}\n"),
    );
    let mut child = cmd(dir.path()).spawn().unwrap();
    assert_eq!(wait_exit(&mut child, 20), Some(2));
    let log = std::fs::read_to_string(dir.path().join("loki-cua.log")).unwrap();
    assert!(log.contains("port_in_use"), "{log}");
    assert!(!dir.path().join("runtime.json").exists());
    drop(holder);
}

#[test]
fn corrupt_config_exits_3_and_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let garbage = "port = \"not a number\"\n[[tokens]\n";
    write_cfg(dir.path(), garbage);
    let mut child = cmd(dir.path()).spawn().unwrap();
    assert_eq!(wait_exit(&mut child, 20), Some(3));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        garbage
    );
    let log = std::fs::read_to_string(dir.path().join("loki-cua.log")).unwrap();
    assert!(log.contains("config_corrupt"), "{log}");
}

#[test]
fn first_start_runtime_and_shutdown_exit_0() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    write_cfg(
        dir.path(),
        &format!("listen_addr = \"127.0.0.1\"\nport = {port}\n"),
    );
    let mut child = cmd(dir.path()).spawn().unwrap();
    let t0 = Instant::now();
    let health = loop {
        if let Ok(b) = get(port, "/healthz") {
            break b;
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "插件没有起来");
        std::thread::sleep(Duration::from_millis(100));
    };
    let h: serde_json::Value = serde_json::from_str(&health).unwrap();
    assert_eq!(h["ok"], true);
    // 数据目录结构
    for p in [
        "config.toml",
        "audit",
        "drivers",
        "runtime.json",
        "loki-cua.log",
    ] {
        assert!(dir.path().join(p).exists(), "缺少 {p}");
    }
    let rt: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("runtime.json")).unwrap())
            .unwrap();
    assert_eq!(rt["port"], port);
    assert_eq!(rt["pid"], child.id());
    // 首次启动生成「默认」令牌，只存摘要；明文在设置页待确认列表里
    let cfg = std::fs::read_to_string(dir.path().join("config.toml")).unwrap();
    assert!(cfg.contains("name = \"默认\""));
    let state: serde_json::Value =
        serde_json::from_str(&get(port, "/api/settings/state").unwrap()).unwrap();
    let token = state["pending_tokens"][0]["token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(token.len(), 43);
    assert!(!cfg.contains(&token));
    assert!(!std::fs::read_to_string(dir.path().join("loki-cua.log"))
        .unwrap()
        .contains(&token));
    // /shutdown → 退出码 0，runtime.json 删除
    let r = ureq::post(&format!("http://127.0.0.1:{port}/shutdown"))
        .call()
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(wait_exit(&mut child, 20), Some(0));
    assert!(!dir.path().join("runtime.json").exists());
    // 再启动：不再生成新令牌、不再显示明文
    let mut child = cmd(dir.path()).spawn().unwrap();
    let t0 = Instant::now();
    while get(port, "/healthz").is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(100));
    }
    let state: serde_json::Value =
        serde_json::from_str(&get(port, "/api/settings/state").unwrap()).unwrap();
    assert_eq!(state["pending_tokens"], serde_json::json!([]));
    assert_eq!(state["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        cfg
    );
    ureq::post(&format!("http://127.0.0.1:{port}/shutdown"))
        .call()
        .unwrap();
    assert_eq!(wait_exit(&mut child, 20), Some(0));
}

#[cfg(unix)]
#[test]
fn sigterm_exits_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    write_cfg(
        dir.path(),
        &format!("listen_addr = \"127.0.0.1\"\nport = {port}\n"),
    );
    let mut child = cmd(dir.path()).spawn().unwrap();
    let t0 = Instant::now();
    while get(port, "/healthz").is_err() {
        assert!(t0.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(100));
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    assert_eq!(wait_exit(&mut child, 20), Some(0));
    assert!(!dir.path().join("runtime.json").exists());
}
