//! macOS 驱动：trycua/cua 的 Cua Driver（R14-19，只装核心 `CuaDriver.app`，不装 AGPL 的 `cua-perception`、`cua-som`）。
//!
//! 下载、核对走通用流程（[`crate::driver`]）。这里是两部分：
//! - **插件私有的 daemon**（[`Daemon`]）：macOS 上 `cua-driver mcp` 不带 `--direct` 时只是代理，
//!   真正干活的是 daemon；上游默认会用 `open` 拉起 `/Applications/CuaDriver.app` 并用默认 socket。
//!   插件改为自己拉起**核对过的包内** `CuaDriver.app`：
//!   `/usr/bin/open -n -g <drivers/…/CuaDriver.app> --args serve --socket <私有 socket> --pid-file <私有 pid 文件>`，
//!   驱动命令是 `cua-driver mcp --socket <同一 socket>`；socket、pid 文件在 `<数据目录>/drivers/run/`（0700）。
//!   启动前核对 socket 上的 daemon 是插件那份（pid 文件里的进程的可执行文件就是包内 `cua-driver`），
//!   不是就先停掉再拉；插件停止、驱动重启时 `cua-driver stop --socket … [--expected-pid <pid>]`，不行按 pid 结束
//!   （按 pid 结束前每次都再核对一遍归属）。
//!   `ensure` 和 `stop` 用同一把锁串行执行；插件停止（[`Daemon::shutdown`]）会让进行中的 `ensure`
//!   在拉起的 daemon 一出现就停掉它，之后的 `ensure` 一律拒绝（#2014 R2-S1）。
//!   daemon 经 LaunchServices 以 `CuaDriver.app` 身份运行，授权记在 `com.trycua.driver` 上，
//!   和用户自己装的 Cua Driver（`/Applications`、默认 socket）互不相干。
//! - 设置页的授权部分：
//!   - 授权状态：调驱动自己的只读工具 `check_permissions`（`{"prompt": false}`，不弹窗），
//!     读 `structuredContent.accessibility` / `screen_recording`，授权对象按 `source.attribution` 决定
//!     （`driver-daemon` 是 CuaDriver；`caller` / `host` 是启动插件的程序）。
//!   - 打开系统设置：`open x-apple.systempreferences:…Privacy_Accessibility` / `…Privacy_ScreenCapture`。

use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 读授权状态用的 MCP 工具与参数（只读，不弹系统授权框）。
pub const PERMISSION_TOOL: &str = "check_permissions";

pub fn permission_request_params() -> Value {
    json!({"name": PERMISSION_TOOL, "arguments": {"prompt": false}})
}

/// 设置页要打开的系统设置面板。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Accessibility,
    ScreenRecording,
}

impl Pane {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accessibility" => Some(Pane::Accessibility),
            "screen_recording" => Some(Pane::ScreenRecording),
            _ => None,
        }
    }

    /// 「系统设置 › 隐私与安全性」对应面板的地址（macOS 13+ 同样认这个 scheme）。
    pub fn url(self) -> &'static str {
        match self {
            Pane::Accessibility => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
            }
            Pane::ScreenRecording => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
            }
        }
    }
}

/// 设置页显示的授权状态；`None` 表示读不到（驱动没就绪、工具报错）。
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Permissions {
    pub accessibility: Option<bool>,
    pub screen_recording: Option<bool>,
    /// 驱动报告的授权归属：`driver-daemon`（记在 CuaDriver 上）、`caller`（记在启动它的程序上）等
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
    /// 授权要给谁（按 `attribution`）：`CuaDriver` 或「启动插件的程序（…）」；读不到时为空
    #[serde(skip_serializing_if = "String::is_empty")]
    pub grant_target: String,
    pub detail: String,
}

/// 从驱动对 `tools/call check_permissions` 的 JSON-RPC 应答里读授权状态。
pub fn parse_permissions(resp: &Value) -> Permissions {
    let r = &resp["result"];
    if resp.get("error").is_some() || r["isError"] == true || !r.is_object() {
        let msg = resp["error"]["message"]
            .as_str()
            .map(str::to_string)
            .or_else(|| r["content"][0]["text"].as_str().map(str::to_string))
            .unwrap_or_else(|| "驱动没有返回授权状态".into());
        let msg: String = msg.chars().take(200).collect();
        return Permissions {
            detail: format!("读不到授权状态：{msg}"),
            ..Default::default()
        };
    }
    let s = &r["structuredContent"];
    let p = Permissions {
        accessibility: s["accessibility"].as_bool(),
        screen_recording: s["screen_recording"].as_bool(),
        attribution: s["source"]["attribution"].as_str().map(str::to_string),
        grant_target: grant_target(&s["source"]),
        detail: String::new(),
    };
    let detail = match (p.accessibility, p.screen_recording) {
        (Some(true), Some(true)) => "两项都已授权".to_string(),
        (None, _) | (_, None) => "驱动没有返回授权状态".to_string(),
        _ => format!(
            "在「系统设置 › 隐私与安全性」里给 {} 打开缺少的授权，然后重启插件",
            p.grant_target
        ),
    };
    Permissions { detail, ..p }
}

/// 授权要给谁：按驱动报告的 `source.attribution`。
/// `driver-daemon`（或没报）→ CuaDriver；`caller` / `host` → 启动插件的程序（有 `responsible_executable` 就写出来）。
fn grant_target(source: &Value) -> String {
    match source["attribution"].as_str() {
        Some("caller") | Some("host") => {
            match source["responsible_executable"]
                .as_str()
                .filter(|x| !x.is_empty())
            {
                Some(exe) => {
                    let name: String = exe.chars().take(200).collect();
                    format!("启动插件的程序（{name}）")
                }
                None => "启动插件的程序".to_string(),
            }
        }
        _ => "CuaDriver".to_string(),
    }
}

/// `drivers.toml` 里参数的占位符：插件私有 socket、pid 文件。
pub const SOCKET_PLACEHOLDER: &str = "{socket}";
pub const PID_FILE_PLACEHOLDER: &str = "{pid_file}";

/// macOS 的 Unix socket 路径上限（`sun_path` 104 字节，含结尾的 0）。
pub const MAX_SOCKET_PATH: usize = 103;

/// 插件私有 daemon 的文件：都在 `<drivers>/run/` 下（0700）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonPaths {
    pub dir: PathBuf,
    pub socket: PathBuf,
    pub pid_file: PathBuf,
    /// daemon 的 stdout / stderr（`open --stdout/--stderr`）
    pub log: PathBuf,
}

impl DaemonPaths {
    pub fn new(drivers_dir: &Path, driver: &str) -> Self {
        let dir = drivers_dir.join("run");
        Self {
            socket: dir.join(format!("{driver}.sock")),
            pid_file: dir.join(format!("{driver}.pid")),
            log: dir.join(format!("{driver}-daemon.log")),
            dir,
        }
    }
}

/// 把参数里的 `{socket}`、`{pid_file}` 换成插件私有的路径。
pub fn fill_placeholders(args: &[String], p: &DaemonPaths) -> Vec<String> {
    args.iter()
        .map(|a| {
            a.replace(SOCKET_PLACEHOLDER, &p.socket.display().to_string())
                .replace(PID_FILE_PLACEHOLDER, &p.pid_file.display().to_string())
        })
        .collect()
}

/// `/usr/bin/open` 的参数：按**路径**拉起包内的 `CuaDriver.app`（不用 `-a` 按名字找，免得找到别的副本），
/// `-n` 新实例（已在运行的实例会丢掉参数）、`-g` 不抢前台；`--env` 传给 daemon 的环境变量（关遥测），
/// 输出写到插件私有的日志。
pub fn open_args(
    app: &Path,
    daemon_args: &[String],
    env: &BTreeMap<String, String>,
    log: &Path,
) -> Vec<String> {
    let mut a: Vec<String> = vec!["-n".into(), "-g".into()];
    for (k, v) in env {
        a.push("--env".into());
        a.push(format!("{k}={v}"));
    }
    let log = log.display().to_string();
    a.extend(["--stdout".into(), log.clone(), "--stderr".into(), log]);
    a.push(app.display().to_string());
    a.push("--args".into());
    a.extend(daemon_args.iter().cloned());
    a
}

/// 怎么拉起 daemon：macOS 用 `/usr/bin/open`（LaunchServices，授权记在 CuaDriver.app 上）；
/// 测试里直接运行 `bin`（假驱动自己转入后台）。两种都是「拉起命令很快退出，daemon 独立运行」。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launcher {
    Open,
    Direct,
}

/// 插件私有的 Cua Driver daemon。
#[derive(Debug, Clone)]
pub struct Daemon {
    /// 包内 `CuaDriver.app/Contents/MacOS/cua-driver`：daemon 进程的可执行文件，也用来发 `stop`
    pub bin: PathBuf,
    /// 包内 `CuaDriver.app`
    pub app: PathBuf,
    /// `serve …` 参数（占位符已替换）
    pub args: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub paths: DaemonPaths,
    pub launcher: Launcher,
    /// 拉起后等 socket 可连、pid 文件对上的最长时间
    pub wait: Duration,
    /// 查进程的可执行文件（测试可替换）
    pub exe_of: fn(i32) -> Option<PathBuf>,
    /// `ensure` / `stop` 串行用的锁和「插件正在停止」标记（克隆出来的副本共用）
    gate: Arc<Gate>,
}

#[derive(Debug, Default)]
struct Gate {
    lock: Mutex<()>,
    /// [`Daemon::shutdown`] 之后为真：进行中的 `ensure` 尽快停掉拉起的 daemon，之后的 `ensure` 直接拒绝
    closed: AtomicBool,
}

/// 插件已在停止时 `ensure` 返回的错误。
pub const SHUTTING_DOWN: &str = "插件正在停止，不再拉起 daemon";

impl Daemon {
    pub fn new(
        bin: PathBuf,
        app: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        paths: DaemonPaths,
    ) -> Self {
        Self {
            bin,
            app,
            args,
            env,
            paths,
            launcher: Launcher::Open,
            wait: Duration::from_secs(15),
            exe_of: pid_exe,
            gate: Arc::default(),
        }
    }

    fn closed(&self) -> bool {
        self.gate.closed.load(Ordering::SeqCst)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ()> {
        self.gate.lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 拉起 daemon 的命令（程序，参数）。
    pub fn launch_command(&self) -> (PathBuf, Vec<String>) {
        match self.launcher {
            Launcher::Open => (
                PathBuf::from("/usr/bin/open"),
                open_args(&self.app, &self.args, &self.env, &self.paths.log),
            ),
            Launcher::Direct => (self.bin.clone(), self.args.clone()),
        }
    }

    /// 结束 daemon 的命令：`cua-driver stop --socket <私有 socket>`；知道插件那份的 pid 时加
    /// `--expected-pid <pid>`（上游 0.89.0 起支持：只在 socket 上的 daemon 就是这个 pid 时才停）。
    pub fn stop_command(&self, expected_pid: Option<i32>) -> (PathBuf, Vec<String>) {
        let mut a = vec![
            "stop".into(),
            "--socket".into(),
            self.paths.socket.display().to_string(),
        ];
        if let Some(pid) = expected_pid {
            a.push("--expected-pid".into());
            a.push(pid.to_string());
        }
        (self.bin.clone(), a)
    }

    /// socket 上有没有 daemon 在监听。
    pub fn listening(&self) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::net::UnixStream::connect(&self.paths.socket).is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn pid_from_file(&self) -> Option<i32> {
        std::fs::read_to_string(&self.paths.pid_file)
            .ok()?
            .trim()
            .parse::<i32>()
            .ok()
            .filter(|p| *p > 0)
    }

    /// pid 文件里的进程还活着，且它的可执行文件就是包内的 `cua-driver`：返回它的 pid。
    pub fn owned_pid(&self) -> Option<i32> {
        let pid = self.pid_from_file()?;
        if !alive(pid) {
            return None;
        }
        let exe = (self.exe_of)(pid)?;
        let ours = std::fs::canonicalize(&self.bin).ok()?;
        let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
        (exe == ours).then_some(pid)
    }

    fn log_tail(&self) -> String {
        let t = std::fs::read_to_string(&self.paths.log).unwrap_or_default();
        let lines: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).collect();
        let tail = lines[lines.len().saturating_sub(3)..].join(" | ");
        tail.chars().take(500).collect()
    }

    /// 确保私有 socket 上运行的是插件这份 daemon：是就沿用；不是就先停掉；没有就拉起并等它就绪。
    /// 和 [`Daemon::stop`] 串行；插件已在停止时返回 [`SHUTTING_DOWN`]，等待就绪期间插件开始停止的，
    /// 等拉起的 daemon 一出现（写了 pid 文件或开始监听）就停掉它再返回错误。
    pub fn ensure(&self, log: &dyn Fn(&str)) -> Result<(), String> {
        let _g = self.lock();
        if self.closed() {
            return Err(SHUTTING_DOWN.into());
        }
        let sock_len = self.paths.socket.as_os_str().len();
        if sock_len > MAX_SOCKET_PATH {
            return Err(format!(
                "数据目录路径太长，socket 路径 {} 字节，超过 {MAX_SOCKET_PATH}：{}",
                sock_len,
                self.paths.socket.display()
            ));
        }
        std::fs::create_dir_all(&self.paths.dir)
            .map_err(|e| format!("建目录失败：{}：{e}", self.paths.dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ =
                std::fs::set_permissions(&self.paths.dir, std::fs::Permissions::from_mode(0o700));
        }
        if self.listening() {
            if let Some(pid) = self.owned_pid() {
                log(&format!("沿用插件自己的 daemon（pid {pid}）"));
                return Ok(());
            }
            log("私有 socket 上的 daemon 不是插件这份，先停掉");
            self.stop_locked()?;
            // 停别人的 daemon 可能要十几秒，期间插件开始停止的，不再拉起新的（#2035 S1）
            if self.closed() {
                return Err(SHUTTING_DOWN.into());
            }
        }
        // 没有 daemon 在监听：清掉上次留下的 socket、pid 文件
        let _ = std::fs::remove_file(&self.paths.socket);
        let _ = std::fs::remove_file(&self.paths.pid_file);
        let _ = std::fs::remove_file(&self.paths.log);
        let (prog, args) = self.launch_command();
        log(&format!(
            "拉起包内 daemon：{} {}",
            prog.display(),
            args.join(" ")
        ));
        let st = std::process::Command::new(&prog)
            .args(&args)
            .envs(&self.env)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| format!("拉起 daemon 失败：{}：{e}", prog.display()))?;
        if !st.success() {
            return Err(format!("拉起包内 {} 失败（{st}）", self.app.display()));
        }
        let deadline = Instant::now() + self.wait;
        loop {
            if self.closed() {
                // 插件开始停止：daemon 是独立进程、不随插件退出，等它一出现就停掉（最多等到就绪上限）
                while !self.listening() && self.owned_pid().is_none() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let r = self.stop_locked();
                log("插件正在停止，已停掉刚拉起的 daemon");
                r?;
                return Err(SHUTTING_DOWN.into());
            }
            if self.listening() && self.owned_pid().is_some() {
                log(&format!(
                    "daemon 已就绪（pid {}，socket {}）",
                    self.owned_pid().unwrap_or(0),
                    self.paths.socket.display()
                ));
                return Ok(());
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let listening = self.listening();
        let _ = self.stop_locked();
        let tail = self.log_tail();
        Err(format!(
            "daemon 在 {} 秒内没有就绪（socket {}：{}）{}",
            self.wait.as_secs(),
            self.paths.socket.display(),
            if listening {
                "有进程监听，但不是插件这份"
            } else {
                "没有监听"
            },
            if tail.is_empty() {
                String::new()
            } else {
                format!("；daemon 输出：{tail}")
            }
        ))
    }

    /// 插件停止：之后不再拉起 daemon，进行中的 [`Daemon::ensure`] 停掉它拉起的那份，然后结束 daemon。
    /// 返回时私有 socket 上没有插件的 daemon、`run/` 下没有 pid 文件（除非结束不了，此时返回错误）。
    pub fn shutdown(&self) -> Result<(), String> {
        self.gate.closed.store(true, Ordering::SeqCst);
        self.stop()
    }

    /// 结束私有 socket 上的 daemon（驱动重启时用；等进行中的 `ensure` 结束后再停）。
    pub fn stop(&self) -> Result<(), String> {
        let _g = self.lock();
        self.stop_locked()
    }

    /// 先 `cua-driver stop --socket …`（知道 pid 时带 `--expected-pid`），不行再按 pid（只结束插件自己那份）。
    /// 调用方持有 `gate.lock`。
    fn stop_locked(&self) -> Result<(), String> {
        let owned = self.owned_pid();
        if self.listening() {
            let (prog, args) = self.stop_command(owned);
            if let Ok(mut c) = std::process::Command::new(&prog)
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                let deadline = Instant::now() + Duration::from_secs(5);
                loop {
                    match c.try_wait() {
                        Ok(Some(_)) | Err(_) => break,
                        Ok(None) if Instant::now() >= deadline => {
                            let _ = c.kill();
                            let _ = c.wait();
                            break;
                        }
                        Ok(None) => std::thread::sleep(Duration::from_millis(50)),
                    }
                }
            }
        }
        let gone = |me: &Self| !me.listening() && owned.map(|p| !alive(p)).unwrap_or(true);
        let deadline = Instant::now() + Duration::from_secs(3);
        while !gone(self) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(pid) = owned.filter(|p| alive(*p)) {
            // 只在它仍是插件那份时按 pid 结束（防 pid 被别的进程复用）
            if self.owned_pid() == Some(pid) {
                signal(pid, false);
                let deadline = Instant::now() + Duration::from_secs(2);
                while alive(pid) && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                // SIGKILL 前再核对一次归属（2 秒里 pid 可能已被复用）
                if alive(pid) && self.owned_pid() == Some(pid) {
                    signal(pid, true);
                }
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !gone(self) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = std::fs::remove_file(&self.paths.pid_file);
        if self.listening() {
            return Err(format!(
                "私有 socket 上的 daemon 结束不了：{}",
                self.paths.socket.display()
            ));
        }
        let _ = std::fs::remove_file(&self.paths.socket);
        Ok(())
    }
}

fn alive(pid: i32) -> bool {
    #[cfg(unix)]
    {
        // SAFETY：信号 0 只检查进程是否存在
        unsafe { libc::kill(pid, 0) == 0 }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn signal(pid: i32, hard: bool) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid, if hard { libc::SIGKILL } else { libc::SIGTERM });
    }
    #[cfg(not(unix))]
    let _ = (pid, hard);
}

/// 进程的可执行文件路径（macOS `proc_pidpath`，Linux `/proc/<pid>/exe`）。
pub fn pid_exe(pid: i32) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY：缓冲区大小按 PROC_PIDPATHINFO_MAXSIZE
        let n = unsafe {
            libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32)
        };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        use std::os::unix::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_vec(buf)))
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

/// 打开系统设置的对应面板（只在 macOS 上可用）。
pub fn open_pane(pane: Pane) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let st = std::process::Command::new("/usr/bin/open")
            .arg(pane.url())
            .status()
            .map_err(|e| format!("打开系统设置失败：{e}"))?;
        if st.success() {
            Ok(())
        } else {
            Err(format!("打开系统设置失败（{st}）"))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pane;
        Err("只有 macOS 有这项设置".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_granted_and_missing() {
        let v = json!({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}],
            "structuredContent":{"accessibility":true,"screen_recording":false,"accessibility_scope":"per_app",
            "source":{"attribution":"driver-daemon"}}}});
        let p = parse_permissions(&v);
        assert_eq!(p.accessibility, Some(true));
        assert_eq!(p.screen_recording, Some(false));
        assert_eq!(p.attribution.as_deref(), Some("driver-daemon"));
        assert!(p.detail.contains("CuaDriver"), "{}", p.detail);
        let v =
            json!({"result":{"structuredContent":{"accessibility":true,"screen_recording":true}}});
        let p = parse_permissions(&v);
        assert_eq!(
            (p.accessibility, p.screen_recording),
            (Some(true), Some(true))
        );
        assert_eq!(p.detail, "两项都已授权");
    }

    #[test]
    fn parse_errors_give_unknown() {
        for v in [
            json!({"error":{"code":-32601,"message":"Method not found"}}),
            json!({"result":{"isError":true,"content":[{"type":"text","text":"unknown tool"}]}}),
            json!({"result":{"content":[]}}),
            json!(null),
        ] {
            let p = parse_permissions(&v);
            assert_eq!(p.accessibility, None, "{v}");
            assert_eq!(p.screen_recording, None, "{v}");
            assert!(!p.detail.is_empty());
        }
        let p = parse_permissions(&json!({"error":{"message":"Method not found"}}));
        assert!(p.detail.contains("Method not found"));
    }

    #[test]
    fn grant_target_follows_attribution() {
        let ask = |src: Value| {
            parse_permissions(&json!({"result":{"structuredContent":{
                "accessibility": false, "screen_recording": true, "source": src}}}))
            .detail
        };
        assert!(ask(json!({"attribution":"driver-daemon"})).contains("给 CuaDriver 打开"));
        assert!(ask(json!({})).contains("给 CuaDriver 打开"));
        let d = ask(
            json!({"attribution":"caller","responsible_executable":"/Applications/Loki.app/Contents/MacOS/loki"}),
        );
        assert!(
            d.contains("启动插件的程序（/Applications/Loki.app/Contents/MacOS/loki）"),
            "{d}"
        );
        assert!(!d.contains("CuaDriver"), "{d}");
        let p = parse_permissions(&json!({"result":{"structuredContent":{
            "accessibility": true, "screen_recording": true, "source": {"attribution":"caller"}}}}));
        assert_eq!(p.grant_target, "启动插件的程序");
        let d = ask(json!({"attribution":"host"}));
        assert!(
            d.contains("给 启动插件的程序 打开") || d.contains("给启动插件的程序"),
            "{d}"
        );
        assert!(!d.contains("CuaDriver"), "{d}");
    }

    #[cfg(unix)] // 路径按 Unix 写（daemon 只用于 macOS）
    #[test]
    fn daemon_paths_and_open_args() {
        let p = DaemonPaths::new(Path::new("/U/a/loki-cua/drivers"), "cua-driver");
        assert_eq!(
            p.socket,
            Path::new("/U/a/loki-cua/drivers/run/cua-driver.sock")
        );
        assert_eq!(
            p.pid_file,
            Path::new("/U/a/loki-cua/drivers/run/cua-driver.pid")
        );
        let args: Vec<String> = ["serve", "--socket", "{socket}", "--pid-file", "{pid_file}"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let filled = fill_placeholders(&args, &p);
        assert_eq!(
            filled,
            [
                "serve",
                "--socket",
                "/U/a/loki-cua/drivers/run/cua-driver.sock",
                "--pid-file",
                "/U/a/loki-cua/drivers/run/cua-driver.pid"
            ]
        );
        let app = Path::new("/U/a/loki-cua/drivers/cua-driver/0.89.0/x/CuaDriver.app");
        let env: BTreeMap<String, String> = [(
            "CUA_DRIVER_RS_TELEMETRY_ENABLED".to_string(),
            "false".to_string(),
        )]
        .into();
        let a = open_args(app, &filled, &env, &p.log);
        assert_eq!(
            a,
            [
                "-n",
                "-g",
                "--env",
                "CUA_DRIVER_RS_TELEMETRY_ENABLED=false",
                "--stdout",
                "/U/a/loki-cua/drivers/run/cua-driver-daemon.log",
                "--stderr",
                "/U/a/loki-cua/drivers/run/cua-driver-daemon.log",
                "/U/a/loki-cua/drivers/cua-driver/0.89.0/x/CuaDriver.app",
                "--args",
                "serve",
                "--socket",
                "/U/a/loki-cua/drivers/run/cua-driver.sock",
                "--pid-file",
                "/U/a/loki-cua/drivers/run/cua-driver.pid"
            ]
        );
        // 按路径拉起包内的 app，不用 -a 按名字找，也不碰 /Applications
        assert!(!a
            .iter()
            .any(|x| x == "-a" || x.starts_with("/Applications")));
        let d = Daemon::new(
            app.join("Contents/MacOS/cua-driver"),
            app.to_path_buf(),
            filled,
            env,
            p.clone(),
        );
        let (prog, la) = d.launch_command();
        assert_eq!(prog, Path::new("/usr/bin/open"));
        assert_eq!(la, a);
        let (prog, sa) = d.stop_command(None);
        assert_eq!(prog, app.join("Contents/MacOS/cua-driver"));
        assert_eq!(
            sa,
            [
                "stop",
                "--socket",
                "/U/a/loki-cua/drivers/run/cua-driver.sock"
            ]
        );
        // 知道插件那份的 pid：只停这个 pid（上游 `--expected-pid`，R2-S4）
        let (_, sa) = d.stop_command(Some(4242));
        assert_eq!(
            sa,
            [
                "stop",
                "--socket",
                "/U/a/loki-cua/drivers/run/cua-driver.sock",
                "--expected-pid",
                "4242"
            ]
        );
    }

    #[test]
    fn pid_exe_of_self() {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let me = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
            let got = pid_exe(std::process::id() as i32).unwrap();
            assert_eq!(std::fs::canonicalize(got).unwrap(), me);
        }
        assert!(pid_exe(i32::MAX).is_none());
    }

    #[test]
    fn socket_path_too_long_rejected() {
        let long = Path::new("/tmp").join("x".repeat(120));
        let p = DaemonPaths::new(&long, "cua-driver");
        let d = Daemon::new(
            long.join("b"),
            long.join("a.app"),
            vec![],
            BTreeMap::new(),
            p,
        );
        let e = d.ensure(&|_| {}).unwrap_err();
        assert!(e.contains("socket 路径"), "{e}");
        assert!(!long.exists());
    }

    /// 用假驱动走一遍 daemon 生命周期：拉起 → 沿用 → 停止；socket 上不是插件那份时先停再拉、最后报错；拉起失败报错。
    #[cfg(unix)]
    mod lifecycle {
        use super::super::*;
        use std::cell::RefCell;
        use std::os::unix::fs::PermissionsExt;

        thread_local! {
            /// 假的「进程可执行文件」：测试里 daemon 是 python 进程，用它冒充包内 cua-driver
            static FAKE_EXE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        }

        fn fake_exe_of(pid: i32) -> Option<PathBuf> {
            let _ = pid;
            FAKE_EXE.with(|f| f.borrow().clone())
        }

        const FAKE: &str = r#"#!/bin/sh
cmd="$1"; shift
sock=""; pidf=""; exp=""
while [ $# -gt 0 ]; do
  case "$1" in
    --socket) sock="$2"; shift 2 ;;
    --pid-file) pidf="$2"; shift 2 ;;
    --expected-pid) exp="$2"; shift 2 ;;
    *) shift ;;
  esac
done
dir="$(dirname "$0")"
calls="$dir/calls.txt"
case "$cmd" in
  serve)
    echo "serve $sock $pidf" >> "$calls"
    [ -n "$FAIL_SERVE" ] && exit 3
    # SERVE_DELAY：daemon 过这么多秒才写 pid 文件、开始监听（模拟首次 TCC 等启动慢）
    # IGNORE_TERM：daemon 不理 SIGTERM（只能 SIGKILL）
    nohup python3 -c '
import socket, os, sys, time, signal
open(sys.argv[3], "w").write(str(os.getpid()))
if os.environ.get("IGNORE_TERM"): signal.signal(signal.SIGTERM, signal.SIG_IGN)
time.sleep(float(os.environ.get("SERVE_DELAY") or 0))
# <sock>.daemonpid 在 bind 之前写：socket 一能连上，假 stop 就知道该停谁（上游是 daemon 自己处理 stop 请求）
open(sys.argv[1] + ".daemonpid", "w").write(str(os.getpid()))
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(8)
# pid 文件在开始监听之后写（与上游一致）
open(sys.argv[2], "w").write(str(os.getpid()))
while True:
    c, _ = s.accept(); c.close()
' "$sock" "$pidf" "$dir/launched.pid" >/dev/null 2>&1 &
    exit 0 ;;
  stop)
    echo "stop $sock $exp" >> "$calls"
    # 有 hold_stop 文件时等 release_stop 出现再往下走（测试用来卡在「停掉别人的 daemon」这一步）
    while [ -f "$dir/hold_stop" ] && [ ! -f "$dir/release_stop" ]; do sleep 0.02; done
    # 有 fail_stop 文件时 stop 子命令失败（只能按 pid 结束）
    [ -f "$dir/fail_stop" ] && exit 1
    # 上游 --expected-pid：socket 上的 daemon 不是这个 pid 就不停
    if [ -f "$sock.daemonpid" ]; then
      d="$(cat "$sock.daemonpid")"
      if [ -z "$exp" ] || [ "$exp" = "$d" ]; then kill "$d"; rm -f "$sock.daemonpid"; fi
    fi
    exit 0 ;;
esac
exit 2
"#;

        /// 由子进程写出可执行脚本（#2016）：测试进程自己不打开它的写句柄。
        /// 在测试进程里 `fs::write` 再执行时，别的用例线程恰好 fork 出的子进程会继承这个写句柄
        /// （O_CLOEXEC 要到子进程 exec 时才关），执行就会得到 ETXTBSY（Text file busy）。
        /// 子进程写完退出后，没有任何进程再持有写句柄。
        fn write_script(path: &Path, body: &str) {
            use std::io::Write;
            let mut c = std::process::Command::new("/bin/sh")
                .args(["-c", r#"cat > "$1" && chmod 755 "$1""#, "sh"])
                .arg(path)
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            c.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
            assert!(c.wait().unwrap().success(), "写不出 {}", path.display());
        }

        fn setup(dir: &Path) -> Daemon {
            let bin = dir.join("cua-driver");
            write_script(&bin, FAKE);
            let paths = DaemonPaths::new(&dir.join("drivers"), "cua-driver");
            let args = fill_placeholders(
                &["serve", "--socket", "{socket}", "--pid-file", "{pid_file}"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
                &paths,
            );
            let mut d = Daemon::new(
                bin.clone(),
                dir.join("CuaDriver.app"),
                args,
                BTreeMap::new(),
                paths,
            );
            d.launcher = Launcher::Direct;
            d.exe_of = fake_exe_of;
            d.wait = Duration::from_secs(10);
            FAKE_EXE.with(|f| *f.borrow_mut() = Some(bin));
            d
        }

        /// 最近一次拉起的 daemon 进程（写 pid 文件之前就记下）
        fn launched(dir: &Path) -> Option<i32> {
            std::fs::read_to_string(dir.join("launched.pid"))
                .ok()?
                .trim()
                .parse()
                .ok()
        }

        fn raw_calls(dir: &Path) -> Vec<String> {
            std::fs::read_to_string(dir.join("calls.txt"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }

        /// `run/` 下的 pid 文件（`*.pid`）
        fn pid_files(d: &Daemon) -> Vec<PathBuf> {
            std::fs::read_dir(&d.paths.dir)
                .map(|r| {
                    r.filter_map(|e| e.ok().map(|e| e.path()))
                        .filter(|p| p.extension().is_some_and(|x| x == "pid"))
                        .collect()
                })
                .unwrap_or_default()
        }

        fn calls(dir: &Path) -> Vec<String> {
            std::fs::read_to_string(dir.join("calls.txt"))
                .unwrap_or_default()
                .lines()
                .map(|l| l.split(' ').next().unwrap().to_string())
                .collect()
        }

        #[test]
        fn launch_reuse_stop() {
            let dir = tempfile::tempdir().unwrap();
            let d = setup(dir.path());
            let logs = std::sync::Mutex::new(vec![]);
            let log = |l: &str| logs.lock().unwrap().push(l.to_string());
            d.ensure(&log).unwrap();
            assert!(d.listening());
            let pid = d.owned_pid().expect("应是插件那份");
            assert_eq!(calls(dir.path()), ["serve"]);
            // run 目录 0700
            let mode = std::fs::metadata(&d.paths.dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
            // 再次 ensure：沿用，不重复拉起
            d.ensure(&log).unwrap();
            assert_eq!(calls(dir.path()), ["serve"]);
            assert!(logs.lock().unwrap().iter().any(|l| l.contains("沿用")));
            d.stop().unwrap();
            assert!(!d.listening());
            assert!(!d.paths.pid_file.exists());
            assert_eq!(calls(dir.path()), ["serve", "stop"]);
            // 知道 pid：stop 带 --expected-pid（R2-S4）
            let stop_line = &raw_calls(dir.path())[1];
            assert!(stop_line.ends_with(&format!(" {pid}")), "{stop_line}");
            assert!(!alive(pid), "daemon {pid} 应已结束");
            // 没有 daemon 时 stop 不报错、不发 stop
            d.stop().unwrap();
            assert_eq!(calls(dir.path()), ["serve", "stop"]);
        }

        #[test]
        fn foreign_daemon_stopped_and_rejected() {
            let dir = tempfile::tempdir().unwrap();
            let mut d = setup(dir.path());
            d.ensure(&|_| {}).unwrap();
            // 现在冒充「socket 上的进程不是包内 cua-driver」
            FAKE_EXE.with(|f| {
                *f.borrow_mut() = Some(PathBuf::from(
                    "/Applications/CuaDriver.app/Contents/MacOS/cua-driver",
                ))
            });
            assert!(d.owned_pid().is_none());
            d.wait = Duration::from_secs(2);
            let e = d.ensure(&|_| {}).unwrap_err();
            assert!(e.contains("不是插件这份"), "{e}");
            // 先停掉旧的、拉起新的，核对不过又停掉：最后 socket 上没有 daemon
            assert_eq!(calls(dir.path()), ["serve", "stop", "serve", "stop"]);
            assert!(!d.listening());
        }

        /// R2-S1：`ensure` 正在等 daemon 就绪时插件停止，最后没有 daemon、`run/` 下没有 pid 文件，
        /// 之后的 `ensure` 不再拉起。
        #[test]
        fn shutdown_during_ensure_leaves_no_daemon() {
            let dir = tempfile::tempdir().unwrap();
            let mut d = setup(dir.path());
            d.env.insert("SERVE_DELAY".into(), "1.5".into());
            let d = Arc::new(d);
            let bin = d.bin.clone();
            let d2 = d.clone();
            let t = std::thread::spawn(move || {
                FAKE_EXE.with(|f| *f.borrow_mut() = Some(bin));
                d2.ensure(&|_| {})
            });
            // 等 ensure 拉起 daemon、进入等待就绪（daemon 进程已在，还没写 pid 文件、没监听）
            let t0 = Instant::now();
            while launched(dir.path()).is_none() {
                assert!(t0.elapsed() < Duration::from_secs(5), "daemon 没有拉起");
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!d.listening());
            assert!(!d.paths.pid_file.exists());
            let pid = launched(dir.path()).unwrap();
            d.shutdown().unwrap();
            let r = t.join().unwrap();
            assert_eq!(r.unwrap_err(), SHUTTING_DOWN);
            assert!(!d.listening());
            assert!(pid_files(&d).is_empty(), "{:?}", pid_files(&d));
            let t0 = Instant::now();
            while alive(pid) && t0.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!alive(pid), "daemon {pid} 停止后仍在运行");
            // 停止之后不再拉起
            assert_eq!(d.ensure(&|_| {}).unwrap_err(), SHUTTING_DOWN);
            assert_eq!(
                calls(dir.path()).iter().filter(|c| *c == "serve").count(),
                1
            );
            assert!(pid_files(&d).is_empty());
        }

        /// #2035 S1：`ensure` 正在停 socket 上不是插件这份的 daemon 时插件开始停止：
        /// 停完直接返回 [`SHUTTING_DOWN`]，不再拉起新的 daemon（没有第二次 serve）。
        #[test]
        fn shutdown_while_stopping_foreign_daemon_no_serve() {
            let dir = tempfile::tempdir().unwrap();
            let d = setup(dir.path());
            d.ensure(&|_| {}).unwrap();
            let pid = d.owned_pid().unwrap();
            // 让假 stop 卡住，直到测试放行
            std::fs::write(dir.path().join("hold_stop"), "").unwrap();
            let d = Arc::new(d);
            let d2 = d.clone();
            // 新线程里没设 FAKE_EXE：socket 上的 daemon 看起来不是插件这份，ensure 会先停掉它
            let t = std::thread::spawn(move || d2.ensure(&|_| {}));
            let t0 = Instant::now();
            while calls(dir.path()).len() < 2 {
                assert!(
                    t0.elapsed() < Duration::from_secs(5),
                    "ensure 没有去停别人的 daemon"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!(calls(dir.path()), ["serve", "stop"]);
            // 停止落在「停掉别人的 daemon」这一步：先置停止标记，再放行假 stop
            let d3 = d.clone();
            let s = std::thread::spawn(move || d3.shutdown());
            let t0 = Instant::now();
            while !d.closed() {
                assert!(
                    t0.elapsed() < Duration::from_secs(5),
                    "shutdown 没有置停止标记"
                );
                std::thread::sleep(Duration::from_millis(5));
            }
            std::fs::write(dir.path().join("release_stop"), "").unwrap();
            assert_eq!(t.join().unwrap().unwrap_err(), SHUTTING_DOWN);
            s.join().unwrap().unwrap();
            // 别人的 daemon 停掉之后没有再 serve，也没有多余的 stop
            assert_eq!(calls(dir.path()), ["serve", "stop"]);
            assert!(!d.listening());
            assert!(pid_files(&d).is_empty(), "{:?}", pid_files(&d));
            let t0 = Instant::now();
            while alive(pid) && t0.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!alive(pid), "daemon {pid} 停止后仍在运行");
            assert_eq!(d.ensure(&|_| {}).unwrap_err(), SHUTTING_DOWN);
            assert_eq!(calls(dir.path()), ["serve", "stop"]);
        }

        /// 插件停止发生在 `ensure` 拿到锁之前：不拉起 daemon。驱动重启用的 `stop` 不影响之后的 `ensure`。
        #[test]
        fn shutdown_before_ensure_and_restart_stop() {
            let dir = tempfile::tempdir().unwrap();
            let d = setup(dir.path());
            d.ensure(&|_| {}).unwrap();
            d.stop().unwrap();
            // 驱动重启：stop 之后还能再拉起
            d.ensure(&|_| {}).unwrap();
            assert_eq!(calls(dir.path()), ["serve", "stop", "serve"]);
            let pid = d.owned_pid().unwrap();
            // 克隆出来的副本共用「正在停止」标记
            d.clone().shutdown().unwrap();
            assert!(!alive(pid));
            assert_eq!(d.ensure(&|_| {}).unwrap_err(), SHUTTING_DOWN);
            assert_eq!(calls(dir.path()), ["serve", "stop", "serve", "stop"]);
            assert!(pid_files(&d).is_empty());
            assert!(!d.listening());
        }

        thread_local! {
            /// 第几次查可执行文件之后改口说「不是插件那份」（模拟 pid 被复用）
            static FLIP_AFTER: std::cell::Cell<u32> = const { std::cell::Cell::new(u32::MAX) };
        }

        fn flipping_exe_of(pid: i32) -> Option<PathBuf> {
            let n = FLIP_AFTER.with(|c| {
                let n = c.get();
                c.set(n.saturating_sub(1));
                n
            });
            if n == 0 {
                Some(PathBuf::from("/usr/bin/somebody-else"))
            } else {
                fake_exe_of(pid)
            }
        }

        /// R2-S4：daemon 不理 `stop` 和 SIGTERM 时按 SIGKILL 结束；SIGKILL 前归属变了（pid 被复用）就不杀。
        #[test]
        fn sigkill_rechecks_owner() {
            let dir = tempfile::tempdir().unwrap();
            let mut d = setup(dir.path());
            d.env.insert("IGNORE_TERM".into(), "1".into());
            d.ensure(&|_| {}).unwrap();
            let pid = d.owned_pid().unwrap();
            // 让 `stop` 子命令失败：只能按 pid 结束
            std::fs::write(dir.path().join("fail_stop"), "").unwrap();
            // 归属一直对得上：SIGTERM 不理，SIGKILL 结束
            d.stop().unwrap();
            assert!(!alive(pid));
            assert!(pid_files(&d).is_empty());

            d.ensure(&|_| {}).unwrap();
            let pid = d.owned_pid().unwrap();
            // stop 里第 1 次（开头）、第 2 次（SIGTERM 前）核对都是插件那份，第 3 次（SIGKILL 前）不是了
            d.exe_of = flipping_exe_of;
            FLIP_AFTER.with(|c| c.set(2));
            let e = d.stop().unwrap_err();
            assert!(e.contains("结束不了"), "{e}");
            assert!(alive(pid), "归属变了不应 SIGKILL");
            signal(pid, true);
        }

        #[test]
        fn launch_failure_reported() {
            let dir = tempfile::tempdir().unwrap();
            let mut d = setup(dir.path());
            d.env.insert("FAIL_SERVE".into(), "1".into());
            let e = d.ensure(&|_| {}).unwrap_err();
            assert!(e.contains("失败"), "{e}");
            assert!(!d.listening());
        }
    }

    #[test]
    fn panes() {
        assert_eq!(Pane::parse("accessibility"), Some(Pane::Accessibility));
        assert_eq!(Pane::parse("screen_recording"), Some(Pane::ScreenRecording));
        assert_eq!(Pane::parse("camera"), None);
        assert!(Pane::Accessibility.url().ends_with("Privacy_Accessibility"));
        assert!(Pane::ScreenRecording
            .url()
            .ends_with("Privacy_ScreenCapture"));
        assert_eq!(
            permission_request_params(),
            json!({"name":"check_permissions","arguments":{"prompt":false}})
        );
        #[cfg(not(target_os = "macos"))]
        assert!(open_pane(Pane::Accessibility).is_err());
    }
}
