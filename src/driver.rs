//! 驱动管理（R14-19、R14-20）：按 `drivers.toml` 下载锁定版本、核对 SHA-256，
//! 以 stdio MCP 子进程运行，一台电脑一个驱动进程；`tools/call` 全局排队；
//! 驱动退出自动重启一次，再退出返回 `driver_unavailable`；没有桌面会话不启动驱动。

use crate::config::ProxyConfig;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::oneshot;

/// 编译进插件的驱动清单。
pub const DRIVERS_TOML: &str = include_str!("../drivers.toml");

/// 当前系统-架构（与发布包命名一致）。
pub fn current_platform() -> &'static str {
    if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        "windows-x64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x64"
    } else if cfg!(target_os = "windows") {
        "windows-other"
    } else if cfg!(target_os = "macos") {
        "macos-other"
    } else {
        "linux-other"
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct DriverSpec {
    pub driver: String,
    /// 安装方式：`release`（默认，下载 GitHub Release 的 tar.gz 解出可执行文件）或
    /// `uv-tool`（Windows-MCP：先下 uv，再按内置哈希锁定清单 `uv venv` + `uv pip install --require-hashes`，见 `drivers::windows`）。
    #[serde(default)]
    pub installer: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub sha256: String,
    /// 下载包的大小（字节）。下载时超过它立刻中止；不写时按 [`crate::download::DEFAULT_MAX_DOWNLOAD_BYTES`]（#1990）。
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub archive: String,
    #[serde(default)]
    pub bin: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// 启动驱动时额外设置的环境变量（如关掉驱动自带的遥测）。
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// `uv-tool`：PyPI 包名（版本是 `version`，锁死）
    #[serde(default)]
    pub package: String,
    /// `uv-tool`：Python 版本（由 uv 下载管理）
    #[serde(default)]
    pub python: String,
    /// `uv-tool`：依赖只取这个时间点以前发布的版本（`uv --exclude-newer`），每次装出来一样。必填，RFC 3339
    #[serde(default)]
    pub exclude_newer: String,
    /// `uv-tool`：锁定版本的 uv
    #[serde(default)]
    pub uv: Option<UvSpec>,
    /// macOS Cua Driver：插件自己拉起的包内 daemon（见 [`crate::drivers::macos::Daemon`]）
    #[serde(default)]
    pub daemon: Option<DaemonSpec>,
}

/// 插件自己拉起、看护的 daemon（macOS Cua Driver）：驱动命令只是连它的代理。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct DaemonSpec {
    /// 包内 `.app` 的相对路径（`bin` 必须在它的 `Contents/MacOS/` 下）
    pub app: String,
    /// `serve` 参数，必须带 `--socket {socket}`；可用 `{pid_file}`
    pub args: Vec<String>,
}

/// 参数里有没有 `--socket {socket}`（插件私有 socket）。
pub fn has_private_socket(args: &[String]) -> bool {
    args.windows(2)
        .any(|w| w[0] == "--socket" && w[1] == crate::drivers::macos::SOCKET_PLACEHOLDER)
}

/// 锁定版本的 astral-sh/uv（GitHub Release 的 zip）。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct UvSpec {
    pub version: String,
    #[serde(default)]
    pub repo: String,
    #[serde(default)]
    pub license: String,
    pub url: String,
    pub sha256: String,
    /// 下载包的字节数（超过就中止，#1990）；不写按 512 MB
    #[serde(default)]
    pub size: Option<u64>,
    pub archive: String,
    pub bin: String,
}

impl UvSpec {
    pub fn max_download_bytes(&self) -> u64 {
        self.size
            .unwrap_or(crate::download::DEFAULT_MAX_DOWNLOAD_BYTES)
    }
}

pub const INSTALLER_RELEASE: &str = "release";
pub const INSTALLER_UV_TOOL: &str = "uv-tool";

impl DriverSpec {
    /// 本版本是否已接入（有下载地址）。
    pub fn downloadable(&self) -> bool {
        if self.is_uv_tool() {
            self.uv.as_ref().map(|u| !u.url.is_empty()).unwrap_or(false)
        } else {
            !self.url.is_empty()
        }
    }

    /// 下载最多允许的字节数：写了 `size` 用它，否则 512 MB。
    pub fn max_download_bytes(&self) -> u64 {
        self.size
            .unwrap_or(crate::download::DEFAULT_MAX_DOWNLOAD_BYTES)
    }
    pub fn is_uv_tool(&self) -> bool {
        self.installer == INSTALLER_UV_TOOL
    }
}

fn sha256_ok(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// 压缩包里的相对路径：不能为空、不能是绝对路径、不能含 `..`。
fn safe_rel_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.starts_with('\\')
        && !p.contains(':')
        && p.split(['/', '\\']).all(|c| !c.is_empty() && c != "..")
}

/// 锁定的版本号只许字母数字和 `.`、`-`、`+`（不许 `>=`、`*`、`~` 之类的范围写法）。
fn exact_version(v: &str) -> bool {
    !v.is_empty()
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
}

pub fn parse_drivers(text: &str) -> Result<HashMap<String, DriverSpec>, String> {
    let map: HashMap<String, DriverSpec> = toml::from_str(text).map_err(|e| e.to_string())?;
    for (k, s) in &map {
        if !matches!(
            s.installer.as_str(),
            "" | INSTALLER_RELEASE | INSTALLER_UV_TOOL
        ) {
            return Err(format!("{k}: 不认识的 installer {}", s.installer));
        }
        if !s.downloadable() {
            continue;
        }
        if !exact_version(&s.version) || !safe_rel_path(&s.bin) {
            return Err(format!("{k}: version / bin 不对"));
        }
        if s.is_uv_tool() {
            let uv = s.uv.as_ref().ok_or_else(|| format!("{k}: 缺少 uv"))?;
            if s.package.is_empty() || s.python.is_empty() {
                return Err(format!("{k}: package / python 不完整"));
            }
            // 依赖解析的截止时间必须写，且是 RFC 3339（漏写会失去可复现性）
            if chrono::DateTime::parse_from_rfc3339(&s.exclude_newer).is_err() {
                return Err(format!("{k}: exclude_newer 要写 RFC 3339 时间"));
            }
            if !sha256_ok(&uv.sha256) {
                return Err(format!("{k}: uv sha256 格式不对"));
            }
            if !exact_version(&uv.version) || uv.archive != "zip" || !safe_rel_path(&uv.bin) {
                return Err(format!("{k}: uv 的 version / archive / bin 不对"));
            }
            if !uv.url.starts_with("https://github.com/") {
                return Err(format!("{k}: uv 只从 GitHub Release 下载"));
            }
            if uv.size == Some(0) {
                return Err(format!("{k}: uv size 要大于 0"));
            }
        } else {
            if !sha256_ok(&s.sha256) {
                return Err(format!("{k}: sha256 格式不对"));
            }
            if s.archive != "tar.gz" {
                return Err(format!("{k}: archive 只支持 tar.gz"));
            }
            if !s.url.starts_with("https://github.com/") {
                return Err(format!("{k}: 只从 GitHub Release 下载"));
            }
            if s.size == Some(0) {
                return Err(format!("{k}: size 要大于 0"));
            }
        }
        if let Some(d) = &s.daemon {
            // daemon 必须是包内核对过的 .app，驱动和 daemon 都只用插件私有 socket（不走上游默认 socket、
            // 不让上游去拉 /Applications 下的副本）
            if !safe_rel_path(&d.app)
                || !d.app.ends_with(".app")
                || !s.bin.starts_with(&format!("{}/Contents/MacOS/", d.app))
            {
                return Err(format!(
                    "{k}: daemon.app 要是包内的 .app，bin 在它的 Contents/MacOS/ 下"
                ));
            }
            if !has_private_socket(&d.args) || !has_private_socket(&s.args) {
                return Err(format!(
                    "{k}: 驱动和 daemon 的参数都要带 --socket {{socket}}"
                ));
            }
            if s.args.iter().any(|a| a == "--direct") {
                return Err(format!("{k}: 有 daemon 时驱动不能用 --direct"));
            }
        }
    }
    Ok(map)
}

/// 当前系统的驱动（没有登记时返回 None）。
pub fn spec_for_current() -> Option<DriverSpec> {
    parse_drivers(DRIVERS_TOML).ok()?.remove(current_platform())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DriverError {
    NoDesktopSession,
    Unavailable(String),
    QueueTimeout,
    Timeout,
}

impl DriverError {
    pub fn code(&self) -> &'static str {
        match self {
            DriverError::NoDesktopSession => "no_desktop_session",
            DriverError::Unavailable(_) => "driver_unavailable",
            DriverError::QueueTimeout => "queue_timeout",
            DriverError::Timeout => "driver_timeout",
        }
    }
    pub fn http_status(&self) -> u16 {
        match self {
            DriverError::Timeout => 504,
            _ => 503,
        }
    }
    pub fn message(&self) -> String {
        match self {
            DriverError::NoDesktopSession => "没有桌面会话，驱动未启动".into(),
            DriverError::Unavailable(r) => format!("驱动不可用：{r}"),
            DriverError::QueueTimeout => "排队等待超时（桌面一次只执行一个操作）".into(),
            DriverError::Timeout => "驱动执行超时，已结束驱动进程".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    Idle,
    Downloading,
    Starting,
    Ready,
    NoDesktop,
    NotSupported,
    DownloadFailed(String),
    Unavailable(String),
    Stopped,
}

/// 设置页、/healthz 用的驱动状态。
#[derive(Debug, Clone, Serialize)]
pub struct DriverStatus {
    pub name: String,
    pub version: String,
    /// `ready` / `downloading` / `error`
    pub state: &'static str,
    /// 错误码：`no_desktop_session`、`driver_unavailable`、`not_supported`、`download_failed`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<&'static str>,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub downloaded: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    pub restarts: u32,
    pub stderr_tail: Vec<String>,
    pub can_retry: bool,
}

pub struct DriverOptions {
    pub queue_timeout: Duration,
    pub call_timeout: Duration,
    pub init_timeout: Duration,
    pub has_desktop: bool,
    /// 开发、测试用：不下载，直接用这个程序和参数。
    pub override_cmd: Option<(PathBuf, Vec<String>)>,
}

impl Default for DriverOptions {
    fn default() -> Self {
        Self {
            queue_timeout: Duration::from_secs(120),
            call_timeout: Duration::from_secs(300),
            init_timeout: Duration::from_secs(30),
            has_desktop: crate::desktop::has_desktop_session(),
            override_cmd: None,
        }
    }
}

struct Conn {
    stdin: tokio::sync::Mutex<ChildStdin>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    next_id: AtomicU64,
}

impl Conn {
    async fn send_line(&self, msg: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(msg)?;
        line.push(b'\n');
        let mut w = self.stdin.lock().await;
        w.write_all(&line).await?;
        w.flush().await
    }

    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, DriverError> {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(id, tx);
        let mut msg = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(p) = params {
            msg["params"] = p;
        }
        if self.send_line(&msg).await.is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(DriverError::Unavailable("驱动进程已退出".into()));
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(_)) => Err(DriverError::Unavailable("驱动进程已退出".into())),
            Err(_) => {
                self.pending.lock().unwrap().remove(&id);
                Err(DriverError::Timeout)
            }
        }
    }

    fn fail_all(&self) {
        self.pending.lock().unwrap().clear();
    }
}

struct Inner {
    phase: Phase,
    conn: Option<Arc<Conn>>,
    kill: Option<oneshot::Sender<()>>,
    restarts: u32,
    progress: Option<(u64, Option<u64>)>,
    /// 准备驱动时的当前步骤（设置页显示）
    stage: Option<String>,
    instructions: Option<String>,
}

pub struct DriverManager {
    spec: Option<DriverSpec>,
    dir: PathBuf,
    opts: DriverOptions,
    inner: Mutex<Inner>,
    desktop: tokio::sync::Mutex<()>,
    tail: Mutex<VecDeque<String>>,
    shutting_down: AtomicBool,
    proxy: Mutex<ProxyConfig>,
    /// 插件私有的 daemon（macOS Cua Driver）；驱动启动前确保它在，停止、重启时结束它
    daemon: Mutex<Option<Arc<crate::drivers::macos::Daemon>>>,
    /// 测试用：看护任务走到某个检查点时停住，等测试放行（见 [`DriverManager::checkpoint`]）
    #[cfg(test)]
    holds: Mutex<HashMap<&'static str, Arc<tests::Hold>>>,
}

const TAIL_LINES: usize = 20;

impl DriverManager {
    pub fn new(
        spec: Option<DriverSpec>,
        drivers_dir: impl Into<PathBuf>,
        opts: DriverOptions,
        proxy: ProxyConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            spec,
            dir: drivers_dir.into(),
            opts,
            inner: Mutex::new(Inner {
                phase: Phase::Idle,
                conn: None,
                kill: None,
                restarts: 0,
                progress: None,
                stage: None,
                instructions: None,
            }),
            desktop: tokio::sync::Mutex::new(()),
            tail: Mutex::new(VecDeque::new()),
            shutting_down: AtomicBool::new(false),
            proxy: Mutex::new(proxy),
            daemon: Mutex::new(None),
            #[cfg(test)]
            holds: Mutex::new(HashMap::new()),
        })
    }

    pub fn name(&self) -> String {
        if let Some((bin, _)) = &self.opts.override_cmd {
            return bin
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
        }
        self.spec
            .as_ref()
            .map(|s| s.driver.clone())
            .unwrap_or_else(|| "none".into())
    }

    pub fn version(&self) -> String {
        self.spec
            .as_ref()
            .map(|s| s.version.clone())
            .unwrap_or_default()
    }

    pub fn set_proxy(&self, p: ProxyConfig) {
        *self.proxy.lock().unwrap() = p;
    }

    pub fn instructions(&self) -> Option<String> {
        self.inner.lock().unwrap().instructions.clone()
    }

    fn set_phase(&self, p: Phase) {
        self.inner.lock().unwrap().phase = p;
    }

    fn phase(&self) -> Phase {
        self.inner.lock().unwrap().phase.clone()
    }

    pub fn status(&self) -> DriverStatus {
        let g = self.inner.lock().unwrap();
        let (state, reason_code, detail, can_retry) = match &g.phase {
            Phase::Idle | Phase::Downloading => (
                "downloading",
                None,
                g.stage.clone().unwrap_or_else(|| "正在准备驱动".to_string()),
                false,
            ),
            Phase::Starting => ("downloading", None, "正在启动驱动".to_string(), false),
            Phase::Ready => ("ready", None, "运行中".to_string(), false),
            Phase::NoDesktop => (
                "error",
                Some("no_desktop_session"),
                "没有桌面会话（Linux 没有 DISPLAY 和 WAYLAND_DISPLAY，或 Windows 在 session 0），驱动未启动".to_string(),
                false,
            ),
            Phase::NotSupported => (
                "error",
                Some("not_supported"),
                format!("本版本尚未接入 {} 的驱动", current_platform()),
                false,
            ),
            Phase::DownloadFailed(m) => ("error", Some("download_failed"), m.clone(), true),
            Phase::Unavailable(m) => ("error", Some("driver_unavailable"), m.clone(), true),
            Phase::Stopped => ("error", Some("driver_unavailable"), "驱动已停止".to_string(), false),
        };
        let (downloaded, total) = match (&g.phase, g.progress) {
            (Phase::Downloading, Some((a, b))) => (Some(a), b),
            _ => (None, None),
        };
        DriverStatus {
            name: self.name(),
            version: self.version(),
            state,
            reason_code,
            detail,
            downloaded,
            total,
            restarts: g.restarts,
            stderr_tail: self.tail.lock().unwrap().iter().cloned().collect(),
            can_retry,
        }
    }

    /// 后台准备并启动驱动。
    pub fn launch(self: &Arc<Self>) {
        let me = self.clone();
        tokio::spawn(async move { me.run().await });
    }

    /// 下载失败或不可用后，由设置页手动重试。
    pub fn retry(self: &Arc<Self>) -> bool {
        {
            let mut g = self.inner.lock().unwrap();
            if !matches!(g.phase, Phase::DownloadFailed(_) | Phase::Unavailable(_)) {
                return false;
            }
            g.phase = Phase::Idle;
            g.restarts = 0;
            g.stage = None;
        }
        self.launch();
        true
    }

    async fn run(self: Arc<Self>) {
        if !self.opts.has_desktop {
            crate::log_warn!(
                "没有桌面会话（DISPLAY / WAYLAND_DISPLAY 都为空或 Windows session 0），不启动驱动"
            );
            self.set_phase(Phase::NoDesktop);
            return;
        }
        let (bin, args, env) = if let Some(o) = &self.opts.override_cmd {
            (o.0.clone(), o.1.clone(), DriverEnv::default())
        } else {
            let Some(spec) = self.spec.clone().filter(|s| s.downloadable()) else {
                crate::log_warn!("本版本尚未接入 {} 的驱动", current_platform());
                self.set_phase(Phase::NotSupported);
                return;
            };
            self.set_phase(Phase::Downloading);
            let me = self.clone();
            let res = tokio::task::spawn_blocking(move || me.ensure_installed(&spec)).await;
            match res {
                Ok(Ok(bin)) => {
                    let s = self.spec.clone().unwrap_or_default();
                    let env = driver_env(&s);
                    match &s.daemon {
                        Some(d) => {
                            let (daemon, args) = self.daemon_for(&s, d, &bin);
                            // 和 stop() 用同一把锁：stop 已经开始就不再登记 daemon（否则 stop 看不到它，R2-S1）
                            let mut g = self.daemon.lock().unwrap();
                            if self.shutting_down.load(Ordering::SeqCst) {
                                drop(g);
                                self.set_phase(Phase::Stopped);
                                return;
                            }
                            *g = Some(Arc::new(daemon));
                            (bin, args, env)
                        }
                        None => (bin, s.args, env),
                    }
                }
                Ok(Err(e)) => {
                    crate::log_error!("驱动下载失败：{e}");
                    self.set_phase(Phase::DownloadFailed(e));
                    return;
                }
                Err(e) => {
                    self.set_phase(Phase::DownloadFailed(e.to_string()));
                    return;
                }
            }
        };
        self.supervise(bin, args, env).await;
    }

    /// 检查 `drivers/<driver>/<version>/` 里是否已有核对过的版本，没有就下载。返回可执行文件路径。
    fn ensure_installed(self: &Arc<Self>, spec: &DriverSpec) -> Result<PathBuf, String> {
        if spec.is_uv_tool() {
            return self.ensure_uv_tool(spec);
        }
        let final_dir = self.dir.join(&spec.driver).join(&spec.version);
        let marker = final_dir.join(".sha256");
        let bin = final_dir.join(exe_name(&spec.bin));
        if bin.exists()
            && std::fs::read_to_string(&marker)
                .map(|s| s.trim().eq_ignore_ascii_case(&spec.sha256))
                .unwrap_or(false)
        {
            return Ok(bin);
        }
        let proxy_cfg = self.proxy.lock().unwrap().clone();
        let (eff, detected) = crate::proxy::effective(&proxy_cfg);
        let url = crate::download::apply_mirror(&spec.url, &proxy_cfg.github_mirror);
        crate::log_info!(
            "下载驱动 {} {}：{url}（代理：{} {}）",
            spec.driver,
            spec.version,
            detected.source,
            detected.url.unwrap_or_default()
        );
        let agent = crate::download::agent(&eff)?;
        let dl_dir = self.dir.join(".download");
        std::fs::create_dir_all(&dl_dir).map_err(|e| e.to_string())?;
        let archive = dl_dir.join(format!("{}-{}.tar.gz", spec.driver, spec.version));
        let me = self.clone();
        self.set_stage(format!("正在下载 {} {}", spec.driver, spec.version));
        crate::download::download_verified(
            &agent,
            &url,
            &spec.sha256,
            spec.max_download_bytes(),
            &archive,
            move |got, total| {
                me.inner.lock().unwrap().progress = Some((got, total));
            },
        )?;
        let tmp_dir = final_dir.with_extension("tmp");
        let _ = std::fs::remove_dir_all(&tmp_dir);
        crate::download::extract_tar_gz(&archive, &tmp_dir)?;
        let _ = std::fs::remove_file(&archive);
        if !tmp_dir.join(exe_name(&spec.bin)).exists() {
            return Err(format!("压缩包里没有 {}", spec.bin));
        }
        std::fs::write(tmp_dir.join(".sha256"), &spec.sha256).map_err(|e| e.to_string())?;
        let _ = std::fs::remove_dir_all(&final_dir);
        std::fs::rename(&tmp_dir, &final_dir).map_err(|e| e.to_string())?;
        crate::log_info!("驱动 {} {} 已下载并核对 SHA-256", spec.driver, spec.version);
        Ok(bin)
    }

    /// 包内 daemon 与替换好占位符的驱动参数。
    fn daemon_for(
        &self,
        spec: &DriverSpec,
        d: &DaemonSpec,
        bin: &Path,
    ) -> (crate::drivers::macos::Daemon, Vec<String>) {
        use crate::drivers::macos::{fill_placeholders, Daemon, DaemonPaths};
        let paths = DaemonPaths::new(&self.dir, &spec.driver);
        let root = self.dir.join(&spec.driver).join(&spec.version);
        let daemon = Daemon::new(
            bin.to_path_buf(),
            root.join(&d.app),
            fill_placeholders(&d.args, &paths),
            spec.env.clone(),
            paths.clone(),
        );
        (daemon, fill_placeholders(&spec.args, &paths))
    }

    fn current_daemon(&self) -> Option<Arc<crate::drivers::macos::Daemon>> {
        self.daemon.lock().unwrap().clone()
    }

    /// 驱动启动前：确保私有 socket 上是插件这份 daemon。
    async fn ensure_daemon(&self) -> Result<(), String> {
        let Some(d) = self.current_daemon() else {
            return Ok(());
        };
        tokio::task::spawn_blocking(move || {
            d.ensure(&|l| crate::log_info!("Cua Driver daemon：{l}"))
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// 结束插件私有的 daemon（停止、驱动重启、不可用时）。
    async fn stop_daemon(&self) {
        let Some(d) = self.current_daemon() else {
            return;
        };
        self.finish_daemon_stop(tokio::task::spawn_blocking(move || d.stop()).await);
    }

    fn finish_daemon_stop(&self, r: Result<Result<(), String>, tokio::task::JoinError>) {
        match r {
            Ok(Ok(())) => crate::log_info!("Cua Driver daemon 已结束"),
            Ok(Err(e)) => crate::log_warn!("{e}"),
            Err(e) => crate::log_warn!("结束 daemon 失败：{e}"),
        }
    }

    fn set_stage(&self, s: String) {
        let mut g = self.inner.lock().unwrap();
        g.stage = Some(s);
        g.progress = None;
    }

    fn push_tail(&self, line: &str) {
        let short: String = line.chars().take(500).collect();
        let mut t = self.tail.lock().unwrap();
        t.push_back(short);
        while t.len() > TAIL_LINES {
            t.pop_front();
        }
    }

    /// Windows-MCP：下载锁定版本的 uv，再用它把锁定版本的 windows-mcp 装到 `drivers/` 下。
    fn ensure_uv_tool(self: &Arc<Self>, spec: &DriverSpec) -> Result<PathBuf, String> {
        let proxy_cfg = self.proxy.lock().unwrap().clone();
        let (eff, detected) = crate::proxy::effective(&proxy_cfg);
        crate::log_info!(
            "准备驱动 {} {}（代理：{} {}；镜像前缀：{}）",
            spec.driver,
            spec.version,
            detected.source,
            detected.url.unwrap_or_default(),
            if proxy_cfg.github_mirror.trim().is_empty() {
                "无"
            } else {
                proxy_cfg.github_mirror.trim()
            }
        );
        let progress = |got: u64, total: Option<u64>| {
            self.inner.lock().unwrap().progress = Some((got, total));
        };
        let stage = |s: String| self.set_stage(s);
        let stopping = || self.shutting_down.load(Ordering::SeqCst);
        let line = |l: &str| {
            crate::log_info!("uv：{l}");
            self.push_tail(l);
        };
        let hooks = crate::drivers::windows::Hooks {
            progress: &progress,
            stage: &stage,
            stopping: &stopping,
            line: &line,
        };
        crate::drivers::windows::ensure_installed(
            &self.dir,
            spec,
            &eff,
            &proxy_cfg.github_mirror,
            &proxy_cfg.pypi_mirror,
            &hooks,
        )
    }

    /// 测试用检查点：测试登记了同名的停点时，在这里停住，等测试放行（一次性）。正式构建里什么也不做。
    #[cfg(test)]
    async fn checkpoint(&self, name: &'static str) {
        let h = self.holds.lock().unwrap().remove(name);
        if let Some(h) = h {
            h.reached.add_permits(1);
            if let Ok(p) = h.release.acquire().await {
                p.forget();
            }
        }
    }

    #[cfg(not(test))]
    async fn checkpoint(&self, _name: &'static str) {}

    /// 启动驱动并看护：退出后重启一次，再退出就不可用。
    async fn supervise(self: Arc<Self>, bin: PathBuf, args: Vec<String>, env: DriverEnv) {
        let mut starts = 0u32;
        loop {
            if self.shutting_down.load(Ordering::SeqCst) {
                self.set_phase(Phase::Stopped);
                return;
            }
            starts += 1;
            self.set_phase(Phase::Starting);
            let started = match self.ensure_daemon().await {
                Ok(()) => self.spawn(&bin, &args, &env).await,
                Err(e) => Err(format!("包内 daemon 没有就绪：{e}")),
            };
            if self.shutting_down.load(Ordering::SeqCst) {
                // 准备期间插件开始停止：刚起的驱动和 daemon 都结束掉
                if let Ok((mut child, _)) = started {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                self.stop_daemon().await;
                self.set_phase(Phase::Stopped);
                return;
            }
            let reason = match started {
                Ok((mut child, kill_rx)) => {
                    self.set_phase(Phase::Ready);
                    crate::log_info!(
                        "驱动已启动：{}（pid {}）",
                        bin.display(),
                        child.id().unwrap_or(0)
                    );
                    let killed;
                    let status = tokio::select! {
                        s = child.wait() => { killed = false; s }
                        _ = kill_rx => {
                            killed = true;
                            let _ = child.start_kill();
                            child.wait().await
                        }
                    };
                    let conn = {
                        let mut g = self.inner.lock().unwrap();
                        g.kill = None;
                        // 驱动进程一退出就离开 Ready（和取走连接在同一把锁里，#2039）：之后停 daemon、
                        // 记日志、restarts += 1 期间都报「正在启动驱动」，不会出现 restarts 已加 1 仍 ready
                        g.phase = Phase::Starting;
                        g.conn.take()
                    };
                    if let Some(c) = conn {
                        c.fail_all();
                    }
                    if self.shutting_down.load(Ordering::SeqCst) {
                        self.set_phase(Phase::Stopped);
                        return;
                    }
                    self.checkpoint("exited").await;
                    // 驱动重启时 daemon 也重新拉起
                    self.stop_daemon().await;
                    let st = status
                        .map(|s| s.to_string())
                        .unwrap_or_else(|e| e.to_string());
                    if killed {
                        format!("驱动执行超时被结束（{st}）")
                    } else {
                        format!("驱动进程退出（{st}）")
                    }
                }
                Err(e) => e,
            };
            crate::log_warn!("{reason}");
            if starts >= 2 {
                let tail = self
                    .tail
                    .lock()
                    .unwrap()
                    .iter()
                    .rev()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>();
                let mut msg = format!("驱动重启一次后仍退出：{reason}");
                if !tail.is_empty() {
                    msg.push_str(&format!(
                        "；最后输出：{}",
                        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
                    ));
                }
                crate::log_error!("{msg}");
                self.stop_daemon().await;
                self.set_phase(Phase::Unavailable(msg));
                return;
            }
            self.inner.lock().unwrap().restarts += 1;
            crate::log_warn!("自动重启驱动一次");
            self.checkpoint("restarted").await;
        }
    }

    async fn spawn(
        self: &Arc<Self>,
        bin: &Path,
        args: &[String],
        env: &DriverEnv,
    ) -> Result<(Child, oneshot::Receiver<()>), String> {
        let mut cmd = Command::new(bin);
        env.apply(cmd.as_std_mut());
        cmd.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(dir) = bin.parent() {
            if !dir.as_os_str().is_empty() {
                cmd.current_dir(dir);
            }
        }
        #[cfg(target_os = "linux")]
        unsafe {
            // 插件被强制结束时驱动也跟着退出
            cmd.pre_exec(|| {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        #[cfg(windows)]
        {
            cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("驱动启动失败：{}：{e}", bin.display()))?;
        let stdin = child.stdin.take().ok_or("驱动 stdin 不可用")?;
        let stdout = child.stdout.take().ok_or("驱动 stdout 不可用")?;
        let stderr = child.stderr.take().ok_or("驱动 stderr 不可用")?;
        let conn = Arc::new(Conn {
            stdin: tokio::sync::Mutex::new(stdin),
            pending: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
        });
        // stdout：按 id 把应答交给等待者；驱动发来的请求一律回“不支持”
        let c2 = conn.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let Ok(v) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                let is_response = v.get("result").is_some() || v.get("error").is_some();
                match (
                    v.get("id").and_then(Value::as_u64),
                    is_response,
                    v.get("method"),
                ) {
                    (Some(id), true, _) => {
                        if let Some(tx) = c2.pending.lock().unwrap().remove(&id) {
                            let _ = tx.send(v);
                        }
                    }
                    (_, false, Some(_)) if v.get("id").is_some() => {
                        let reply = json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -32601, "message": "not supported by loki-cua"}});
                        let _ = c2.send_line(&reply).await;
                    }
                    _ => {}
                }
            }
            c2.fail_all();
        });
        let me = self.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let short: String = line.chars().take(500).collect();
                crate::log_info!("驱动输出：{short}");
                let mut t = me.tail.lock().unwrap();
                t.push_back(short);
                while t.len() > TAIL_LINES {
                    t.pop_front();
                }
            }
        });
        // MCP 握手
        let init = conn
            .request(
                "initialize",
                Some(json!({
                    "protocolVersion": crate::mcp::PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "loki-cua", "version": crate::VERSION}
                })),
                self.opts.init_timeout,
            )
            .await;
        let init = match init {
            Ok(v) if v.get("result").is_some() => v,
            Ok(v) => {
                let _ = child.start_kill();
                return Err(format!(
                    "驱动握手失败：{}",
                    v.get("error").cloned().unwrap_or_default()
                ));
            }
            Err(e) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(format!("驱动握手失败：{}", e.message()));
            }
        };
        let _ = conn
            .send_line(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
        let (kill_tx, kill_rx) = oneshot::channel();
        {
            let mut g = self.inner.lock().unwrap();
            g.instructions = init["result"]["instructions"].as_str().map(str::to_string);
            g.conn = Some(conn);
            g.kill = Some(kill_tx);
        }
        Ok((child, kill_rx))
    }

    fn ready_conn(&self) -> Result<Arc<Conn>, DriverError> {
        let g = self.inner.lock().unwrap();
        match (&g.phase, &g.conn) {
            (Phase::Ready, Some(c)) => Ok(c.clone()),
            (Phase::NoDesktop, _) => Err(DriverError::NoDesktopSession),
            (Phase::Idle | Phase::Downloading, _) => {
                Err(DriverError::Unavailable("驱动正在下载".into()))
            }
            (Phase::Starting | Phase::Ready, _) => {
                Err(DriverError::Unavailable("驱动正在启动".into()))
            }
            (Phase::NotSupported, _) => Err(DriverError::Unavailable(format!(
                "本版本尚未接入 {} 的驱动",
                current_platform()
            ))),
            (Phase::DownloadFailed(m) | Phase::Unavailable(m), _) => {
                Err(DriverError::Unavailable(m.clone()))
            }
            (Phase::Stopped, _) => Err(DriverError::Unavailable("驱动已停止".into())),
        }
    }

    /// 把一个 MCP 请求转给驱动，返回驱动的 JSON-RPC 应答（id 为驱动侧 id，由调用方换回）。
    /// `exclusive` 为 true 时按到达顺序排队、一次只执行一个（桌面只有一套鼠标键盘）。
    pub async fn call(
        &self,
        method: &str,
        params: Option<Value>,
        exclusive: bool,
    ) -> Result<Value, DriverError> {
        // 没有桌面会话时不排队，直接返回
        if self.phase() == Phase::NoDesktop {
            return Err(DriverError::NoDesktopSession);
        }
        let _guard = if exclusive {
            match tokio::time::timeout(self.opts.queue_timeout, self.desktop.lock()).await {
                Ok(g) => Some(g),
                Err(_) => return Err(DriverError::QueueTimeout),
            }
        } else {
            None
        };
        let conn = self.ready_conn()?;
        let r = conn.request(method, params, self.opts.call_timeout).await;
        if r == Err(DriverError::Timeout) {
            crate::log_error!(
                "驱动执行 {method} 超过 {} 秒，结束驱动进程",
                self.opts.call_timeout.as_secs()
            );
            self.kill_current();
        }
        r
    }

    fn kill_current(&self) {
        let k = self.inner.lock().unwrap().kill.take();
        if let Some(k) = k {
            let _ = k.send(());
        }
    }

    /// 停止驱动（/shutdown、退出时）。等驱动进程结束最多 3 秒。
    pub async fn stop(&self) {
        // 和 run() 登记 daemon 用同一把锁：要么这里拿到 daemon，要么 run() 看到正在停止、不再登记
        let daemon = {
            let g = self.daemon.lock().unwrap();
            self.shutting_down.store(true, Ordering::SeqCst);
            g.clone()
        };
        let had = {
            let mut g = self.inner.lock().unwrap();
            let k = g.kill.take();
            if let Some(c) = g.conn.take() {
                c.fail_all();
            }
            k
        };
        if let Some(k) = had {
            let _ = k.send(());
            for _ in 0..30 {
                if matches!(self.phase(), Phase::Stopped) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        // 插件私有的 daemon 不是驱动进程的子进程，要单独结束。shutdown 会等进行中的 ensure：
        // 驱动还在 Starting（daemon 拉起了、没就绪）时，等它一出现就停掉（R2-S1）
        if let Some(d) = daemon {
            self.finish_daemon_stop(tokio::task::spawn_blocking(move || d.shutdown()).await);
        }
        self.set_phase(Phase::Stopped);
    }
}

/// 启动驱动进程时的环境变量：先删 `remove`，再设 `set`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriverEnv {
    pub remove: Vec<String>,
    pub set: BTreeMap<String, String>,
}

impl DriverEnv {
    pub fn apply(&self, cmd: &mut std::process::Command) {
        for k in &self.remove {
            cmd.env_remove(k);
        }
        cmd.envs(&self.set);
    }
}

/// Windows-MCP 运行时不继承的 Python 环境变量（GIS、科研软件常全局设置，会让 uv 管理的 Python 3.14
/// 起不来或加载用户目录里的模块，R2-S5）。
pub const PYTHON_ENV_REMOVE: [&str; 2] = ["PYTHONHOME", "PYTHONPATH"];

/// 驱动进程的环境变量：`drivers.toml` 的 `env`；`uv-tool`（Windows-MCP）另外删掉
/// [`PYTHON_ENV_REMOVE`]、设 `PYTHONNOUSERSITE=1`（不加载用户 site-packages）。
pub fn driver_env(spec: &DriverSpec) -> DriverEnv {
    let mut e = DriverEnv {
        remove: vec![],
        set: spec.env.clone(),
    };
    if spec.is_uv_tool() {
        e.remove = PYTHON_ENV_REMOVE.iter().map(|s| s.to_string()).collect();
        e.set.insert("PYTHONNOUSERSITE".into(), "1".into());
    }
    e
}

/// Windows 上补 `.exe`。
pub fn exe_name(bin: &str) -> String {
    if cfg!(windows) && !bin.ends_with(".exe") {
        format!("{bin}.exe")
    } else {
        bin.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_drivers_toml_is_valid() {
        let m = parse_drivers(DRIVERS_TOML).unwrap();
        let linux = &m["linux-x64"];
        assert_eq!(linux.driver, "agent-desktop");
        assert_eq!(linux.repo, "vercel-labs/agent-desktop");
        assert_eq!(linux.args, vec!["mcp"]);
        assert!(linux.downloadable());
        assert!(linux.url.contains(&linux.version));
        assert_eq!(linux.license, "Apache-2.0");
        // #1990：已接入的驱动都写了 size
        assert_eq!(linux.size, Some(4_732_321));
        assert_eq!(linux.max_download_bytes(), 4_732_321);
        // Windows：uv 锁定版本 + windows-mcp 锁定版本，Python 3.14，stdio
        let win = &m["windows-x64"];
        assert_eq!(win.driver, "windows-mcp");
        assert!(win.is_uv_tool() && win.downloadable());
        assert_eq!(win.package, "windows-mcp");
        assert_eq!(win.python, "3.14");
        assert!(exact_version(&win.version));
        assert_eq!(win.args, vec!["serve", "--transport", "stdio"]);
        let uv = win.uv.as_ref().unwrap();
        assert!(uv.url.ends_with("/uv-x86_64-pc-windows-msvc.zip"));
        assert!(uv.url.contains(&format!("/download/{}/", uv.version)));
        assert_eq!(uv.bin, "uv");
        assert_eq!(uv.max_download_bytes(), 15_809_813);
        assert_eq!(
            win.env.get("ANONYMIZED_TELEMETRY").map(String::as_str),
            Some("false")
        );
        // macOS：Cua Driver 核心（CuaDriver.app），不含 AGPL 扩展
        let mac = &m["macos-arm64"];
        assert_eq!(mac.driver, "cua-driver");
        assert!(mac.downloadable() && !mac.is_uv_tool());
        // M1：驱动只连插件私有的 daemon（--socket），不让上游去拉 /Applications/CuaDriver.app
        assert_eq!(mac.args, vec!["mcp", "--socket", "{socket}"]);
        let d = mac.daemon.as_ref().expect("macOS 要由插件拉起包内 daemon");
        assert!(mac.bin.starts_with(&format!("{}/Contents/MacOS/", d.app)));
        assert_eq!(
            d.args,
            vec!["serve", "--socket", "{socket}", "--pid-file", "{pid_file}"]
        );
        assert!(m["linux-x64"].daemon.is_none() && m["windows-x64"].daemon.is_none());
        assert!(mac
            .url
            .contains(&format!("cua-driver-rs-v{}/", mac.version)));
        assert!(mac.url.ends_with("-darwin-arm64-cli.tar.gz"));
        assert!(mac.bin.ends_with("CuaDriver.app/Contents/MacOS/cua-driver"));
        for s in [&mac.url, &mac.bin] {
            assert!(!s.contains("perception") && !s.contains("som"), "{s}");
        }
        assert_eq!(mac.license, "MIT");
        assert_eq!(mac.max_download_bytes(), 11_433_448);
    }

    #[test]
    fn uv_tool_entries_validated() {
        let good = format!(
            "[windows-x64]\ndriver='windows-mcp'\ninstaller='uv-tool'\nversion='0.9.1'\npackage='windows-mcp'\npython='3.14'\nexclude_newer='2026-12-30T00:00:00Z'\nbin='windows-mcp'\n[windows-x64.uv]\nversion='0.14.0'\nurl='https://github.com/astral-sh/uv/releases/download/0.14.0/uv.zip'\nsha256='{}'\narchive='zip'\nbin='uv'\n",
            "a".repeat(64)
        );
        assert!(parse_drivers(&good).is_ok());
        for (from, to) in [
            ("version='0.9.1'", "version='>=0.9'"),
            ("version='0.14.0'", "version='*'"),
            ("archive='zip'", "archive='tar.gz'"),
            ("python='3.14'", "python=''"),
            (
                "https://github.com/astral-sh",
                "https://example.com/astral-sh",
            ),
            ("bin='windows-mcp'", "bin='../windows-mcp'"),
            ("installer='uv-tool'", "installer='pip'"),
            // exclude_newer 不能空、不能不是 RFC 3339
            ("exclude_newer='2026-12-30T00:00:00Z'", "exclude_newer=''"),
            (
                "exclude_newer='2026-12-30T00:00:00Z'",
                "exclude_newer='2026-12-30'",
            ),
            (
                "exclude_newer='2026-12-30T00:00:00Z'",
                "exclude_newer='yesterday'",
            ),
            ("exclude_newer='2026-12-30T00:00:00Z'\n", ""),
        ] {
            let bad = good.replacen(from, to, 1);
            assert!(parse_drivers(&bad).is_err(), "{from} -> {to}");
        }
        let no_uv = good.split("[windows-x64.uv]").next().unwrap().to_string();
        // 没有 uv 段：视为未接入（不能下载），不报错
        assert!(!parse_drivers(&no_uv).unwrap()["windows-x64"].downloadable());
    }

    #[test]
    fn rel_paths_and_versions() {
        assert!(safe_rel_path("a/CuaDriver.app/Contents/MacOS/cua-driver"));
        for bad in [
            "",
            "/bin/sh",
            "a/../b",
            "..",
            "C:\\x",
            "\\\\host\\x",
            "a//b",
        ] {
            assert!(!safe_rel_path(bad), "{bad}");
        }
        assert!(exact_version("0.89.0") && exact_version("v1.4.1") && exact_version("1.0.0rc1"));
        for bad in ["", ">=1", "1.*", "~1.2", "1.2,<2", "^1"] {
            assert!(!exact_version(bad), "{bad}");
        }
    }

    #[test]
    fn drivers_toml_rejects_bad_entries() {
        let bad = "[linux-x64]\ndriver='x'\nversion='v1'\nurl='https://github.com/a/b'\nsha256='12'\narchive='tar.gz'\nbin='x'\n";
        assert!(parse_drivers(bad).is_err());
        let bad = format!("[linux-x64]\ndriver='x'\nversion='v1'\nurl='https://example.com/a'\nsha256='{}'\narchive='tar.gz'\nbin='x'\n", "a".repeat(64));
        assert!(parse_drivers(&bad).is_err());
        let zero = format!("[linux-x64]\ndriver='x'\nversion='v1'\nurl='https://github.com/a/b'\nsha256='{}'\nsize=0\narchive='tar.gz'\nbin='x'\n", "a".repeat(64));
        assert!(parse_drivers(&zero).is_err());
    }

    fn mac_entry() -> String {
        format!(
            "[macos-arm64]\ndriver='cua-driver'\nversion='0.89.0'\nurl='https://github.com/trycua/cua/releases/download/x.tar.gz'\nsha256='{}'\narchive='tar.gz'\nbin='p/CuaDriver.app/Contents/MacOS/cua-driver'\nargs=['mcp', '--socket', '{{socket}}']\n[macos-arm64.daemon]\napp='p/CuaDriver.app'\nargs=['serve', '--socket', '{{socket}}', '--pid-file', '{{pid_file}}']\n",
            "a".repeat(64)
        )
    }

    #[test]
    fn daemon_entries_validated() {
        let good = mac_entry();
        assert!(parse_drivers(&good).is_ok(), "{good}");
        for (from, to) in [
            // 驱动不带 --socket：上游会去拉 /Applications 的副本
            ("args=['mcp', '--socket', '{socket}']", "args=['mcp']"),
            (
                "args=['mcp', '--socket', '{socket}']",
                "args=['mcp', '--socket', '/tmp/x.sock']",
            ),
            (
                "args=['mcp', '--socket', '{socket}']",
                "args=['mcp', '--direct', '--socket', '{socket}']",
            ),
            ("args=['serve', '--socket', '{socket}',", "args=['serve',"),
            ("app='p/CuaDriver.app'", "app='/Applications/CuaDriver.app'"),
            ("app='p/CuaDriver.app'", "app='q/CuaDriver.app'"),
            ("app='p/CuaDriver.app'", "app='p/CuaDriver'"),
            ("app='p/CuaDriver.app'", "app='../p/CuaDriver.app'"),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from}");
            assert!(parse_drivers(&bad).is_err(), "{from} -> {to}");
        }
        assert!(has_private_socket(&[
            "mcp".into(),
            "--socket".into(),
            "{socket}".into()
        ]));
        assert!(!has_private_socket(&["mcp".into(), "{socket}".into()]));
    }

    /// 驱动管理器实际用的命令行：`cua-driver mcp --socket <drivers>/run/cua-driver.sock`，
    /// daemon 是 drivers 下核对过的包内 CuaDriver.app，同一个 socket。
    #[cfg(unix)] // 路径按 Unix 写（daemon 只用于 macOS）
    #[test]
    fn mac_driver_command_line_uses_private_socket() {
        let m = parse_drivers(DRIVERS_TOML).unwrap();
        let spec = m["macos-arm64"].clone();
        let dir = Path::new("/Users/u/Library/Application Support/loki-cua/drivers");
        let mgr = DriverManager::new(
            Some(spec.clone()),
            dir,
            DriverOptions {
                has_desktop: true,
                ..Default::default()
            },
            ProxyConfig::default(),
        );
        let bin = dir.join("cua-driver/0.89.0").join(&spec.bin);
        let (daemon, args) = mgr.daemon_for(&spec, spec.daemon.as_ref().unwrap(), &bin);
        let sock = dir.join("run/cua-driver.sock").display().to_string();
        assert_eq!(
            args,
            vec!["mcp".to_string(), "--socket".into(), sock.clone()]
        );
        assert_eq!(daemon.bin, bin);
        assert_eq!(
            daemon.app,
            dir.join("cua-driver/0.89.0/cua-driver-rs-0.89.0-darwin-arm64-cli/CuaDriver.app")
        );
        assert!(daemon
            .args
            .windows(2)
            .any(|w| w[0] == "--socket" && w[1] == sock));
        assert_eq!(
            daemon
                .env
                .get("CUA_DRIVER_RS_TELEMETRY_ENABLED")
                .map(String::as_str),
            Some("false")
        );
        let (prog, open) = daemon.launch_command();
        assert_eq!(prog, Path::new("/usr/bin/open"));
        assert!(open.contains(&daemon.app.display().to_string()));
        assert!(!open.iter().any(|a| a.starts_with("/Applications")));
        assert!(sock.len() <= crate::drivers::macos::MAX_SOCKET_PATH);
    }

    /// R2-S5：Windows-MCP（uv-tool）启动时删掉 PYTHONHOME / PYTHONPATH、设 PYTHONNOUSERSITE=1，
    /// 保留 drivers.toml 的 env；其他驱动不动。
    #[test]
    fn windows_driver_env_drops_user_python_vars() {
        let all = parse_drivers(DRIVERS_TOML).unwrap();
        let win = &all["windows-x64"];
        let e = driver_env(win);
        assert_eq!(e.remove, ["PYTHONHOME", "PYTHONPATH"]);
        assert_eq!(e.set["PYTHONNOUSERSITE"], "1");
        assert_eq!(e.set["ANONYMIZED_TELEMETRY"], "false");
        // 实际作用到命令上：先删后设，删的两项是「去掉」而不是设成空
        let mut cmd = std::process::Command::new("windows-mcp");
        cmd.env("PYTHONHOME", "C:\\OSGeo4W\\apps\\Python312")
            .env("PYTHONPATH", "C:\\Users\\u\\lib");
        e.apply(&mut cmd);
        let envs: BTreeMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().to_string(),
                    v.map(|v| v.to_string_lossy().to_string()),
                )
            })
            .collect();
        assert_eq!(envs["PYTHONHOME"], None);
        assert_eq!(envs["PYTHONPATH"], None);
        assert_eq!(envs["PYTHONNOUSERSITE"].as_deref(), Some("1"));
        assert_eq!(envs["ANONYMIZED_TELEMETRY"].as_deref(), Some("false"));
        // 其他驱动：只有 drivers.toml 的 env
        for k in ["linux-x64", "macos-arm64"] {
            let e = driver_env(&all[k]);
            assert!(e.remove.is_empty(), "{k}");
            assert!(!e.set.contains_key("PYTHONNOUSERSITE"), "{k}");
            assert_eq!(e.set, all[k].env, "{k}");
        }
    }

    /// R2-S5：驱动子进程里确实看不到用户的 PYTHONHOME / PYTHONPATH。
    #[cfg(unix)]
    #[test]
    fn driver_env_reaches_child() {
        let e = driver_env(&DriverSpec {
            installer: INSTALLER_UV_TOOL.into(),
            ..Default::default()
        });
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args([
            "-c",
            "echo \"H=${PYTHONHOME-unset} P=${PYTHONPATH-unset} N=$PYTHONNOUSERSITE\"",
        ])
        .env("PYTHONHOME", "/opt/gis/python")
        .env("PYTHONPATH", "/home/u/lib");
        e.apply(&mut cmd);
        let out = cmd.output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "H=unset P=unset N=1"
        );
    }

    #[test]
    fn error_codes() {
        assert_eq!(DriverError::NoDesktopSession.code(), "no_desktop_session");
        assert_eq!(
            DriverError::Unavailable("x".into()).code(),
            "driver_unavailable"
        );
        assert_eq!(DriverError::QueueTimeout.code(), "queue_timeout");
        assert_eq!(DriverError::QueueTimeout.http_status(), 503);
        assert_eq!(DriverError::NoDesktopSession.http_status(), 503);
    }

    /// 测试停点：看护任务走到同名检查点时停住，测试确认到达后放行。
    /// 目前只有 unix 上的用例用它（假驱动用 python3），Windows 上不算未使用。
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(super) struct Hold {
        pub(super) reached: tokio::sync::Semaphore,
        pub(super) release: tokio::sync::Semaphore,
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    impl DriverManager {
        fn hold(&self, name: &'static str) -> Arc<Hold> {
            let h = Arc::new(Hold {
                reached: tokio::sync::Semaphore::new(0),
                release: tokio::sync::Semaphore::new(0),
            });
            self.holds.lock().unwrap().insert(name, h.clone());
            h
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    impl Hold {
        async fn reached(&self, what: &str) {
            tokio::time::timeout(Duration::from_secs(20), self.reached.acquire())
                .await
                .unwrap_or_else(|_| panic!("看护任务没有走到「{what}」"))
                .unwrap()
                .forget();
        }
        fn release(&self) {
            self.release.add_permits(1);
        }
    }

    /// 假驱动（python3）：回 initialize 和其他请求；收到 crash 就退出。
    #[cfg(unix)]
    const FAKE_DRIVER: &str = r#"
import sys, json
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "crash":
        sys.exit(1)
    if "id" in m:
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {}}), flush=True)
"#;

    #[cfg(unix)]
    async fn wait_state(m: &DriverManager, state: &str) {
        let t0 = std::time::Instant::now();
        while m.status().state != state {
            assert!(
                t0.elapsed() < Duration::from_secs(20),
                "驱动没有进入 {state}：{:?}",
                m.status()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// #2039：驱动进程一退出，状态就离开 ready；停 daemon、记日志、restarts += 1 期间都不是 ready，
    /// 不会出现「restarts 已加 1 但仍 ready」（那时调用会 503）。
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn driver_exit_leaves_ready_before_restart() {
        let dir = tempfile::tempdir().unwrap();
        let m = DriverManager::new(
            None,
            dir.path(),
            DriverOptions {
                queue_timeout: Duration::from_secs(10),
                call_timeout: Duration::from_secs(10),
                init_timeout: Duration::from_secs(10),
                has_desktop: true,
                override_cmd: Some((
                    PathBuf::from("python3"),
                    vec!["-c".into(), FAKE_DRIVER.into()],
                )),
            },
            ProxyConfig::default(),
        );
        let exited = m.hold("exited");
        let restarted = m.hold("restarted");
        m.launch();
        wait_state(&m, "ready").await;
        assert_eq!(m.status().restarts, 0);
        assert!(m.call("ping", None, false).await.is_ok());

        // 驱动进程退出
        assert!(m.call("crash", None, false).await.is_err());

        // 退出后、停 daemon 之前
        exited.reached("驱动退出后").await;
        let st = m.status();
        assert_ne!(st.state, "ready", "驱动已退出仍报 ready：{st:?}");
        assert_eq!(st.restarts, 0);
        assert_eq!(
            m.ready_conn().err(),
            Some(DriverError::Unavailable("驱动正在启动".into()))
        );
        exited.release();

        // restarts += 1 之后、下一轮启动之前
        restarted.reached("restarts += 1 之后").await;
        let st = m.status();
        assert_eq!(st.restarts, 1);
        assert_ne!(st.state, "ready", "restarts 已加 1 仍报 ready：{st:?}");
        assert!(m.ready_conn().is_err());
        restarted.release();

        // 重启完成：ready 时调用成功
        wait_state(&m, "ready").await;
        assert_eq!(m.status().restarts, 1);
        assert!(m.call("ping", None, false).await.is_ok());
        m.stop().await;
        assert_eq!(m.status().state, "error");
    }
}
