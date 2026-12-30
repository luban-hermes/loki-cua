//! Windows 驱动：CursorTouch/Windows-MCP（R14-19）。
//!
//! 安装流程（首次 `serve`，或 `drivers.toml` / 锁定清单变了）：
//! 1. 下载锁定版本的 astral-sh/uv（GitHub Release 的 `uv-x86_64-pc-windows-msvc.zip`，可加镜像前缀、走插件代理），
//!    核对 SHA-256，不一致删掉报错；只解出 `uv.exe` 到 `drivers/uv/<版本>/`。
//! 2. `uv venv --python 3.14 drivers/windows-mcp/<版本>/venv`：Python 由 uv 下载管理。
//! 3. `uv pip install --require-hashes --only-binary :all: -r <锁定清单>`（#2011）：windows-mcp 及全部依赖的版本和
//!    SHA-256 来自编译进插件的 `locks/windows-x64.txt`，任何一个包的哈希对不上整个安装失败，删掉未装完的目录，
//!    驱动进入可重试的 `download_failed`，错误里写明是哪个包。
//!    `UV_PYTHON_INSTALL_DIR`、`UV_PYTHON_BIN_DIR`、`UV_CACHE_DIR` 全部指到插件 `drivers/` 下，不写注册表、
//!    不往用户 PATH 目录放文件、不读用户的 uv 配置，也不继承用户环境里的 `UV_*`、`NO_PROXY`；
//!    代理按插件设置传给 uv（`HTTPS_PROXY`、`HTTP_PROXY`、`ALL_PROXY`），镜像前缀用于 Python 下载（`UV_PYTHON_INSTALL_MIRROR`）。
//! 4. 装好后写 `.installed` 标记（含锁定清单的 SHA-256）；之后启动 `windows-mcp serve --transport stdio`。
//!
//! 为什么不用 `uv tool install --constraints <清单>`：uv 0.14.0 的 `uv tool install` 不核对 constraints（以及
//! `--with-requirements`）里的哈希，也没有 `--require-hashes`，实测把某个依赖的哈希改错照样装上；
//! `uv pip install --require-hashes` 才强制每个包都有哈希且对得上。
//!
//! 会话判断：插件进程的会话 id 为 0（服务、计划任务以 SYSTEM 运行）时没有桌面，`/mcp` 返回 `no_desktop_session`。

use crate::driver::{exe_name, DriverSpec};
use crate::proxy::Effective;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// uv 下载 Python 时用的 GitHub 地址前缀（python-build-standalone）；`UV_PYTHON_INSTALL_MIRROR` 替换的就是它。
pub const PYTHON_DOWNLOAD_BASE: &str =
    "https://github.com/astral-sh/python-build-standalone/releases/download";

/// 锁定清单的解析目标平台（`uv pip compile --python-platform`）。
pub const LOCK_PLATFORM: &str = "x86_64-pc-windows-msvc";

/// 编译进插件的 windows-mcp 及全部依赖的哈希锁定清单（#2011，`cargo run --example lock_windows` 生成）。
pub const WINDOWS_LOCK: &str = include_str!("../../locks/windows-x64.txt");

/// 安装时写到驱动目录里的清单文件名（交给 `uv pip install -r`）。
pub const LOCK_FILE: &str = "requirements.lock.txt";

/// 会话判断（R14-20，项目经理定：会话 id 为 0 时没有桌面）。取不到会话 id 时按有桌面处理，交给驱动自己报错。
pub fn session_has_desktop(session_id: Option<u32>) -> bool {
    session_id != Some(0)
}

/// 锁定清单开头的说明行：包名、版本、Python、平台、解析截止时间，和 `drivers.toml` 对得上才能用。
pub fn lock_header(spec: &DriverSpec) -> String {
    format!(
        "# {pkg} {ver} 及全部依赖的哈希锁定清单（Windows x64），由 `cargo run --example lock_windows` 按 drivers.toml 生成，勿手改。\n\
         # package: {pkg}=={ver}\n\
         # python: {py}\n\
         # platform: {LOCK_PLATFORM}\n\
         # exclude-newer: {en}\n",
        pkg = spec.package,
        ver = spec.version,
        py = spec.python,
        en = spec.exclude_newer,
    )
}

/// 锁定清单里的一个包。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedPkg {
    /// 规范化后的包名（小写，`-_.` 统一成 `-`）
    pub name: String,
    pub version: String,
    /// `sha256:<64 位十六进制>`
    pub hashes: Vec<String>,
}

/// PyPI 包名规范化（PEP 503）。
pub fn normalize_name(n: &str) -> String {
    let mut out = String::new();
    let mut sep = false;
    for c in n.chars() {
        if matches!(c, '-' | '_' | '.') {
            sep = true;
        } else {
            if sep && !out.is_empty() {
                out.push('-');
            }
            sep = false;
            out.push(c.to_ascii_lowercase());
        }
    }
    out
}

/// 解析锁定清单：每项必须是 `name==version` 加至少一个 `--hash=sha256:…`，不许范围、标记、选项行、重复项。
pub fn parse_lock(text: &str) -> Result<Vec<LockedPkg>, String> {
    let mut logical = Vec::new();
    let mut cur = String::new();
    for line in text.lines() {
        let t = line.trim();
        if cur.is_empty() && (t.is_empty() || t.starts_with('#')) {
            continue;
        }
        match t.strip_suffix('\\') {
            Some(head) => {
                cur.push_str(head);
                cur.push(' ');
            }
            None => {
                cur.push_str(t);
                logical.push(std::mem::take(&mut cur));
            }
        }
    }
    if !cur.trim().is_empty() {
        return Err("锁定清单最后一行以续行符结尾".into());
    }
    let mut pkgs: Vec<LockedPkg> = Vec::new();
    for l in logical {
        let mut it = l.split_whitespace();
        let first = it.next().unwrap_or("");
        if first.starts_with('-') || first.contains(';') {
            return Err(format!("锁定清单里不许有选项或环境标记：{first}"));
        }
        let (name, version) = first
            .split_once("==")
            .filter(|(n, v)| {
                !n.is_empty()
                    && n.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    && !v.is_empty()
                    && v.chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '!'))
            })
            .ok_or_else(|| format!("锁定清单里的 {first} 不是 name==version"))?;
        let mut hashes = Vec::new();
        for tok in it {
            let h = tok
                .strip_prefix("--hash=sha256:")
                .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
                .ok_or_else(|| {
                    format!("{first}：不认识的 {tok}（只许 --hash=sha256:<64 位十六进制>）")
                })?;
            hashes.push(format!("sha256:{}", h.to_ascii_lowercase()));
        }
        if hashes.is_empty() {
            return Err(format!("{first} 没有哈希"));
        }
        let name = normalize_name(name);
        if pkgs.iter().any(|p| p.name == name) {
            return Err(format!("锁定清单里 {name} 出现了两次"));
        }
        pkgs.push(LockedPkg {
            name,
            version: version.to_string(),
            hashes,
        });
    }
    Ok(pkgs)
}

/// 锁定清单与 `drivers.toml` 是否一致：开头的包名、版本、Python、平台、解析截止时间都要对上，
/// 清单里要有 `package==version` 本身，每个包都有哈希。`drivers.toml` 升级版本没重新生成清单时这里失败。
pub fn check_lock(spec: &DriverSpec, text: &str) -> Result<Vec<LockedPkg>, String> {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("# {k}: ")))
            .map(str::trim)
            .unwrap_or("")
    };
    let want = [
        ("package", format!("{}=={}", spec.package, spec.version)),
        ("python", spec.python.clone()),
        ("platform", LOCK_PLATFORM.to_string()),
        ("exclude-newer", spec.exclude_newer.clone()),
    ];
    for (k, v) in &want {
        let got = field(k);
        if got != v {
            return Err(format!(
                "锁定清单的 {k} 是「{got}」，drivers.toml 是「{v}」：按 README 用 `cargo run --example lock_windows` 重新生成"
            ));
        }
    }
    let pkgs = parse_lock(text)?;
    let me = normalize_name(&spec.package);
    match pkgs.iter().find(|p| p.name == me) {
        Some(p) if p.version == spec.version => Ok(pkgs),
        Some(p) => Err(format!(
            "锁定清单里 {me} 是 {}，drivers.toml 是 {}",
            p.version, spec.version
        )),
        None => Err(format!("锁定清单里没有 {me}")),
    }
}

/// 安装位置（全部在插件 `drivers/` 下）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UvLayout {
    /// `drivers/uv/<uv 版本>/`，里面是 `uv.exe` 和 `.sha256`
    pub uv_dir: PathBuf,
    /// `drivers/<driver>/<版本>/`，里面是 `venv/`、锁定清单、`.installed`
    pub root: PathBuf,
    /// `drivers/<driver>/<版本>/venv/`：windows-mcp 及依赖装在这里
    pub venv_dir: PathBuf,
    /// `drivers/python/`（各版本共用）
    pub python_dir: PathBuf,
    pub python_bin_dir: PathBuf,
    /// `drivers/uv-cache/`
    pub cache_dir: PathBuf,
}

impl UvLayout {
    pub fn new(drivers_dir: &Path, spec: &DriverSpec) -> Self {
        let uv_ver = spec.uv.as_ref().map(|u| u.version.as_str()).unwrap_or("");
        let root = drivers_dir.join(&spec.driver).join(&spec.version);
        Self {
            uv_dir: drivers_dir.join("uv").join(uv_ver),
            venv_dir: root.join("venv"),
            root,
            python_dir: drivers_dir.join("python"),
            python_bin_dir: drivers_dir.join("python").join("bin"),
            cache_dir: drivers_dir.join("uv-cache"),
        }
    }

    pub fn uv_bin(&self, spec: &DriverSpec) -> PathBuf {
        let bin = spec.uv.as_ref().map(|u| u.bin.as_str()).unwrap_or("uv");
        self.uv_dir.join(exe_name(bin))
    }

    /// venv 里放可执行文件的目录（Windows `Scripts`，其他 `bin`）
    pub fn venv_scripts(&self) -> PathBuf {
        self.venv_dir
            .join(if cfg!(windows) { "Scripts" } else { "bin" })
    }

    pub fn venv_python(&self) -> PathBuf {
        self.venv_scripts().join(exe_name("python"))
    }

    /// 装好后驱动可执行文件的位置（包的入口程序在 venv 的 `Scripts/`）。
    pub fn driver_bin(&self, spec: &DriverSpec) -> PathBuf {
        self.venv_scripts().join(exe_name(&spec.bin))
    }

    pub fn lock_file(&self) -> PathBuf {
        self.root.join(LOCK_FILE)
    }

    pub fn marker(&self) -> PathBuf {
        self.root.join(".installed")
    }
}

/// `.installed` 标记的内容：包名、版本、Python、uv 版本、解析截止时间、锁定清单都对上才算装好。
pub fn install_fingerprint(spec: &DriverSpec, lock: &str) -> String {
    use sha2::{Digest, Sha256};
    let uv_ver = spec.uv.as_ref().map(|u| u.version.as_str()).unwrap_or("");
    format!(
        "{}=={} python {} uv {} exclude-newer {} lock sha256:{}",
        spec.package,
        spec.version,
        spec.python,
        uv_ver,
        spec.exclude_newer,
        hex::encode(Sha256::digest(lock.as_bytes()))
    )
}

/// `uv venv` 的参数：Python 由 uv 下载管理（`UV_PYTHON_PREFERENCE=only-managed`）。
pub fn uv_venv_args(spec: &DriverSpec, layout: &UvLayout) -> Vec<String> {
    vec![
        "venv".into(),
        "--no-project".into(),
        "--python".into(),
        spec.python.clone(),
        layout.venv_dir.display().to_string(),
    ]
}

/// `uv pip install` 的参数：按锁定清单装，`--require-hashes` 要求每个包（含依赖）都在清单里且哈希对上，
/// `--only-binary :all:` 只装 wheel（不在用户电脑上跑任何包的构建脚本）。
/// 不传 `--exclude-newer`：清单已把每个包的版本和哈希锁死，它对结果没有作用，反而要求索引给出每个文件的
/// 上传时间（PEP 700），只提供 HTML（PEP 503）页面的镜像会被全部滤掉而装不上。`exclude_newer` 只用于生成清单，
/// 并由 [`check_lock`] 核对清单开头一致。
pub fn uv_install_args(layout: &UvLayout) -> Vec<String> {
    vec![
        "pip".into(),
        "install".into(),
        "--python".into(),
        layout.venv_python().display().to_string(),
        "--require-hashes".into(),
        "--only-binary".into(),
        ":all:".into(),
        "-r".into(),
        layout.lock_file().display().to_string(),
    ]
}

/// 代理相关的环境变量名（大小写两套都处理，避免用户环境里的旧值混进来）。
pub const PROXY_VARS: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// 继承来的环境变量里要删掉的：所有 `UV_*`（如 `UV_INDEX_URL`、`UV_DEFAULT_INDEX`、`UV_OFFLINE`、
/// `UV_INSECURE_HOST`，会改变装出来的包）和 `NO_PROXY`（会绕开插件代理）。名字不分大小写。
pub fn inherited_to_clear(inherited: &[String]) -> Vec<String> {
    inherited
        .iter()
        .filter(|k| {
            let u = k.to_ascii_uppercase();
            u.starts_with("UV_") || u == "NO_PROXY"
        })
        .cloned()
        .collect()
}

/// 给 uv 子进程的环境变量：`None` 表示删掉。**先删后设**（Windows 环境变量名不分大小写，
/// 先设 `HTTPS_PROXY` 再删 `https_proxy` 会把刚设的也删掉），调用方按顺序应用。
/// `inherited` 是插件进程当前环境变量的名字：其中的 `UV_*`、`NO_PROXY` 全部删掉，只留插件自己设的。
/// `pypi_mirror` 非空时以 `UV_DEFAULT_INDEX` 传给 uv（插件设置「PyPI 镜像」），空 = 官方 PyPI。
pub fn uv_env(
    layout: &UvLayout,
    proxy: &Effective,
    mirror: &str,
    pypi_mirror: &str,
    inherited: &[String],
) -> Vec<(String, Option<String>)> {
    let p = |x: &Path| Some(x.display().to_string());
    let mut v: Vec<(String, Option<String>)> =
        PROXY_VARS.iter().map(|k| (k.to_string(), None)).collect();
    v.extend(
        ["NO_PROXY", "no_proxy", "VIRTUAL_ENV", "CONDA_PREFIX"]
            .iter()
            .map(|k| (k.to_string(), None)),
    );
    v.extend(inherited_to_clear(inherited).into_iter().map(|k| (k, None)));
    v.extend([
        ("UV_PYTHON_INSTALL_DIR".to_string(), p(&layout.python_dir)),
        ("UV_PYTHON_BIN_DIR".to_string(), p(&layout.python_bin_dir)),
        ("UV_CACHE_DIR".to_string(), p(&layout.cache_dir)),
        // 只用 uv 自己下载管理的 Python，不碰系统里装的
        (
            "UV_PYTHON_PREFERENCE".to_string(),
            Some("only-managed".into()),
        ),
        ("UV_PYTHON_DOWNLOADS".to_string(), Some("automatic".into())),
        // 不往 UV_PYTHON_BIN_DIR 以外放 python.exe、不写 Windows 注册表（PEP 514）
        ("UV_PYTHON_INSTALL_BIN".to_string(), Some("0".into())),
        ("UV_PYTHON_INSTALL_REGISTRY".to_string(), Some("0".into())),
        // 不读用户或当前目录的 uv.toml / pyproject.toml
        ("UV_NO_CONFIG".to_string(), Some("1".into())),
        ("UV_NO_PROGRESS".to_string(), Some("1".into())),
    ]);
    if let Effective::Url(u) = proxy {
        for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            v.push((k.to_string(), Some(u.clone())));
        }
    }
    let m = mirror.trim();
    if !m.is_empty() {
        v.push((
            "UV_PYTHON_INSTALL_MIRROR".to_string(),
            Some(crate::download::apply_mirror(PYTHON_DOWNLOAD_BASE, m)),
        ));
    }
    let idx = pypi_mirror.trim();
    if !idx.is_empty() {
        v.push(("UV_DEFAULT_INDEX".to_string(), Some(idx.to_string())));
    }
    v
}

/// 安装过程中和驱动管理器打交道的回调。
pub struct Hooks<'a> {
    /// 下载 uv 的进度（已下载字节，总字节）
    pub progress: &'a (dyn Fn(u64, Option<u64>) + Sync),
    /// 设置页显示的当前步骤
    pub stage: &'a (dyn Fn(String) + Sync),
    /// 插件正在停止：中止安装
    pub stopping: &'a (dyn Fn() -> bool + Sync),
    /// uv 的输出行（写日志、设置页显示最后几行）
    pub line: &'a (dyn Fn(&str) + Sync),
}

/// 检查 `drivers/` 里是否已按内置锁定清单装好，没有就下载 uv 并用它安装。返回驱动可执行文件路径。
pub fn ensure_installed(
    drivers_dir: &Path,
    spec: &DriverSpec,
    proxy: &Effective,
    mirror: &str,
    pypi_mirror: &str,
    hooks: &Hooks,
) -> Result<PathBuf, String> {
    ensure_installed_with_lock(
        drivers_dir,
        spec,
        WINDOWS_LOCK,
        proxy,
        mirror,
        pypi_mirror,
        hooks,
    )
}

/// 同 [`ensure_installed`]，锁定清单由调用方给（测试用）。
pub(crate) fn ensure_installed_with_lock(
    drivers_dir: &Path,
    spec: &DriverSpec,
    lock: &str,
    proxy: &Effective,
    mirror: &str,
    pypi_mirror: &str,
    hooks: &Hooks,
) -> Result<PathBuf, String> {
    spec.uv.as_ref().ok_or("drivers.toml 缺少 uv")?;
    // 清单和 drivers.toml 对不上是打包错误：不下载、不安装
    check_lock(spec, lock).map_err(|e| format!("内置锁定清单不可用：{e}"))?;
    let layout = UvLayout::new(drivers_dir, spec);
    let bin = layout.driver_bin(spec);
    let fp = install_fingerprint(spec, lock);
    if bin.exists()
        && std::fs::read_to_string(layout.marker())
            .map(|s| s.trim() == fp)
            .unwrap_or(false)
    {
        return Ok(bin);
    }
    let uv_bin = ensure_uv(drivers_dir, spec, &layout, proxy, mirror, hooks)?;
    if (hooks.stopping)() {
        return Err("插件正在停止，已中止安装".into());
    }
    let inherited: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    if !pypi_mirror.trim().is_empty() {
        crate::log_info!("PyPI 镜像：{}", pypi_mirror.trim());
    }
    let env = uv_env(&layout, proxy, mirror, pypi_mirror, &inherited);
    install_locked(&uv_bin, &layout, spec, lock, &env, hooks)
}

/// 删掉整个驱动目录（不存在算成功）。Windows 上刚被 Job Object 结束的 uv / Python 可能还短暂占着文件，
/// 删除失败时隔 200 ms 再试，最多 5 次（约 1 秒）；其他系统只删一次。
fn remove_driver_dir(root: &Path) -> std::io::Result<()> {
    let tries = if cfg!(windows) { 5 } else { 1 };
    let mut n = 0;
    loop {
        match std::fs::remove_dir_all(root) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                n += 1;
                if n >= tries {
                    return Err(e);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

/// 用已核对的 uv 按锁定清单安装：先整个删掉驱动目录，`uv venv` + `uv pip install --require-hashes`，
/// 成功后写标记。任何一步失败（含哈希不符、插件停止）都删掉驱动目录，不留半装状态。
pub(crate) fn install_locked(
    uv_bin: &Path,
    layout: &UvLayout,
    spec: &DriverSpec,
    lock: &str,
    env: &[(String, Option<String>)],
    hooks: &Hooks,
) -> Result<PathBuf, String> {
    let uv_ver = spec.uv.as_ref().map(|u| u.version.as_str()).unwrap_or("");
    let pkgs = check_lock(spec, lock).map_err(|e| format!("内置锁定清单不可用：{e}"))?;
    // 上次没装完的整个删掉重来（venv 里有绝对路径，不能先装到临时目录再改名）
    remove_driver_dir(&layout.root)
        .map_err(|e| format!("删除上次未装完的 {} 失败：{e}", layout.root.display()))?;
    for d in [&layout.root, &layout.python_dir, &layout.cache_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("建目录失败：{}：{e}", d.display()))?;
    }
    (hooks.stage)(format!(
        "正在用 uv {uv_ver} 安装 {} {} 与 Python {}（按锁定清单核对 {} 个包的哈希；首次约百 MB，慢网要几分钟）",
        spec.package,
        spec.version,
        spec.python,
        pkgs.len()
    ));
    crate::log_info!(
        "uv 按锁定清单安装 {}=={}（{} 个包，Python {}，解析截止 {}）",
        spec.package,
        spec.version,
        pkgs.len(),
        spec.python,
        spec.exclude_newer
    );
    let bin = layout.driver_bin(spec);
    let res = (|| {
        std::fs::write(layout.lock_file(), lock).map_err(|e| format!("写锁定清单失败：{e}"))?;
        run_uv(
            uv_bin,
            &uv_venv_args(spec, layout),
            env,
            &layout.root,
            hooks,
        )?;
        if (hooks.stopping)() {
            return Err("插件正在停止，已中止安装".to_string());
        }
        run_uv(uv_bin, &uv_install_args(layout), env, &layout.root, hooks)?;
        if !bin.exists() {
            return Err(format!("uv 安装完成，但没找到 {}", bin.display()));
        }
        std::fs::write(layout.marker(), install_fingerprint(spec, lock))
            .map_err(|e| format!("写安装标记失败：{e}"))
    })();
    if let Err(e) = res {
        if let Err(re) = remove_driver_dir(&layout.root) {
            crate::log_warn!("删除未装完的 {} 失败：{re}", layout.root.display());
        }
        return Err(e);
    }
    crate::log_info!(
        "{} {} 已安装（锁定清单 {} 个包哈希全部核对）：{}",
        spec.package,
        spec.version,
        pkgs.len(),
        bin.display()
    );
    Ok(bin)
}

/// 下载并核对 uv（锁定版本），只解出 `uv.exe`。
fn ensure_uv(
    drivers_dir: &Path,
    spec: &DriverSpec,
    layout: &UvLayout,
    proxy: &Effective,
    mirror: &str,
    hooks: &Hooks,
) -> Result<PathBuf, String> {
    let uv = spec.uv.as_ref().ok_or("drivers.toml 缺少 uv")?;
    let uv_bin = layout.uv_bin(spec);
    let marker = layout.uv_dir.join(".sha256");
    if uv_bin.exists()
        && std::fs::read_to_string(&marker)
            .map(|s| s.trim().eq_ignore_ascii_case(&uv.sha256))
            .unwrap_or(false)
    {
        return Ok(uv_bin);
    }
    let url = crate::download::apply_mirror(&uv.url, mirror);
    (hooks.stage)(format!("正在下载 uv {}", uv.version));
    crate::log_info!("下载 uv {}：{url}", uv.version);
    let agent = crate::download::agent(proxy)?;
    let dl_dir = drivers_dir.join(".download");
    std::fs::create_dir_all(&dl_dir).map_err(|e| e.to_string())?;
    let archive = dl_dir.join(format!("uv-{}.zip", uv.version));
    crate::download::download_verified(
        &agent,
        &url,
        &uv.sha256,
        uv.max_download_bytes(),
        &archive,
        |got, total| (hooks.progress)(got, total),
    )?;
    let tmp = layout.uv_dir.with_extension("tmp");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let name = exe_name(&uv.bin);
    let r = extract_zip_entry(&archive, &name, &tmp.join(&name));
    let _ = std::fs::remove_file(&archive);
    if let Err(e) = r {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }
    std::fs::write(tmp.join(".sha256"), &uv.sha256).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&layout.uv_dir);
    std::fs::rename(&tmp, &layout.uv_dir).map_err(|e| e.to_string())?;
    crate::log_info!("uv {} 已下载并核对 SHA-256", uv.version);
    Ok(uv_bin)
}

/// uv 输出里「Hash mismatch for `<包>==<版本>`」的包名版本。
pub fn hash_mismatch_pkg(line: &str) -> Option<String> {
    let rest = line.split_once("Hash mismatch for `")?.1;
    let pkg = rest.split('`').next()?.trim();
    (!pkg.is_empty()).then(|| pkg.to_string())
}

/// uv 报的一处哈希不符：包名版本、清单里的哈希、实际算出的哈希（十六进制，不带 `sha256:`）。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HashMismatch {
    pub pkg: String,
    pub expected: Vec<String>,
    pub computed: Option<String>,
}

/// 逐行解析 uv 输出里的哈希不符段落（uv 0.14）：
///
/// ```text
///   cause: Hash mismatch for `pyflakes==3.2.0`
///
///          Expected:
///            sha256:1111…
///
///          Computed:
///            sha256:84b5…
/// ```
#[derive(Debug, Default)]
pub struct MismatchParser {
    pub found: Vec<HashMismatch>,
    cur: Option<usize>,
    /// 0 不在段落里，1 Expected，2 Computed
    section: u8,
}

impl MismatchParser {
    pub fn feed(&mut self, line: &str) {
        if let Some(p) = hash_mismatch_pkg(line) {
            let i = match self.found.iter().position(|m| m.pkg == p) {
                Some(i) => i,
                None => {
                    self.found.push(HashMismatch {
                        pkg: p,
                        ..Default::default()
                    });
                    self.found.len() - 1
                }
            };
            self.cur = Some(i);
            self.section = 0;
            return;
        }
        let Some(i) = self.cur else { return };
        let t = line.trim();
        match t {
            "" => {}
            "Expected:" => self.section = 1,
            "Computed:" => self.section = 2,
            _ => {
                let h = t
                    .strip_prefix("sha256:")
                    .filter(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()));
                match (h, self.section) {
                    (Some(h), 1) => {
                        let m = &mut self.found[i];
                        if !m.expected.iter().any(|x| x == h) {
                            m.expected.push(h.to_string());
                        }
                    }
                    (Some(h), 2) => self.found[i].computed = Some(h.to_string()),
                    _ => {
                        // 段落结束
                        self.cur = None;
                        self.section = 0;
                    }
                }
            }
        }
    }

    /// 「pkg（清单 sha256:前12位…，实际 sha256:前12位…）」，多处用顿号连接；清单里同一包有多个哈希时最多列 3 个。
    pub fn summary(&self) -> String {
        let p = |h: &str| format!("{}…", &h[..h.len().min(12)]);
        self.found
            .iter()
            .map(|m| {
                let mut parts = Vec::new();
                if !m.expected.is_empty() {
                    let mut e = m
                        .expected
                        .iter()
                        .take(3)
                        .map(|h| p(h))
                        .collect::<Vec<_>>()
                        .join("/");
                    if m.expected.len() > 3 {
                        e.push_str(&format!(" 等 {} 个", m.expected.len()));
                    }
                    parts.push(format!("清单 sha256:{e}"));
                }
                if let Some(c) = &m.computed {
                    parts.push(format!("实际 sha256:{}", p(c)));
                }
                if parts.is_empty() {
                    m.pkg.clone()
                } else {
                    format!("{}（{}）", m.pkg, parts.join("，"))
                }
            })
            .collect::<Vec<_>>()
            .join("、")
    }
}

/// 运行 uv（工作目录 `cwd`），输出逐行交给 `hooks.line`；插件停止时结束 uv 进程。
/// 失败时若输出里有哈希不符，错误写明是哪些包。
fn run_uv(
    uv_bin: &Path,
    args: &[String],
    env: &[(String, Option<String>)],
    cwd: &Path,
    hooks: &Hooks,
) -> Result<(), String> {
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(uv_bin);
    cmd.args(args)
        .current_dir(cwd)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in env {
        match v {
            Some(v) => cmd.env(k, v),
            None => cmd.env_remove(k),
        };
    }
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("uv 启动失败：{}：{e}", uv_bin.display()))?;
    // Windows：uv 放进 Job Object，停止时连同它拉起的 Python 等孙进程一起结束（S4）
    #[cfg(windows)]
    let job = match super::winjob::KillJob::new().and_then(|j| j.assign(&child).map(|_| j)) {
        Ok(j) => Some(j),
        Err(e) => {
            crate::log_warn!("uv 放进 Job Object 失败（{e}），停止时改用 taskkill /T");
            None
        }
    };
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let mut readers = Vec::new();
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        }));
    }
    if let Some(err) = child.stderr.take() {
        let tx = tx.clone();
        readers.push(std::thread::spawn(move || {
            for l in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        }));
    }
    drop(tx);
    let mut last: std::collections::VecDeque<String> = Default::default();
    let mut mismatch = MismatchParser::default();
    let mut take_lines = |last: &mut std::collections::VecDeque<String>| {
        while let Ok(l) = rx.try_recv() {
            mismatch.feed(&l);
            let short: String = l.chars().take(500).collect();
            (hooks.line)(&short);
            last.push_back(short);
            while last.len() > 3 {
                last.pop_front();
            }
        }
    };
    let status = loop {
        take_lines(&mut last);
        if (hooks.stopping)() {
            #[cfg(windows)]
            match &job {
                Some(j) => j.terminate(),
                None => {
                    let _ = std::process::Command::new("taskkill")
                        .args(["/T", "/F", "/PID", &child.id().to_string()])
                        .creation_flags(0x0800_0000)
                        .status();
                }
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err("插件正在停止，已中止安装".into());
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => std::thread::sleep(Duration::from_millis(200)),
            Err(e) => return Err(format!("等待 uv 失败：{e}")),
        }
    };
    for r in readers {
        let _ = r.join();
    }
    take_lines(&mut last);
    if status.success() {
        Ok(())
    } else if !mismatch.found.is_empty() {
        Err(format!(
            "uv 安装失败（{status}）：哈希与插件内置锁定清单不符的包：{}。PyPI 镜像或代理返回的文件和锁定的不一致，已删除未装完的文件；可换镜像或代理后在设置页重试",
            mismatch.summary()
        ))
    } else {
        Err(format!(
            "uv 安装失败（{status}）：{}",
            last.into_iter().collect::<Vec<_>>().join(" | ")
        ))
    }
}

/// 从 zip 里只解出一个文件（`name` 精确匹配、在根目录），写到 `dest`。
/// 只支持 stored / deflate、不支持 ZIP64（uv 的包不需要）；核对 CRC-32 和解压后大小。
/// 调用前压缩包已核对过 SHA-256，这里的检查是防损坏，不是防篡改。
pub fn extract_zip_entry(archive: &Path, name: &str, dest: &Path) -> Result<(), String> {
    let err = |m: &str| format!("解压失败：{m}");
    let mut f = std::fs::File::open(archive).map_err(|e| err(&e.to_string()))?;
    let len = f.seek(SeekFrom::End(0)).map_err(|e| err(&e.to_string()))?;
    // 末尾目录记录（EOCD）：22 字节 + 最多 65535 字节注释
    let tail_len = len.min(22 + 65535);
    f.seek(SeekFrom::Start(len - tail_len))
        .map_err(|e| err(&e.to_string()))?;
    let mut tail = vec![0u8; tail_len as usize];
    f.read_exact(&mut tail).map_err(|e| err(&e.to_string()))?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| err("不是 zip 文件"))?;
    let e = &tail[eocd..];
    let count = u16le(e, 10) as usize;
    let cd_size = u32le(e, 12);
    let cd_off = u32le(e, 16);
    if count == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff {
        return Err(err("不支持 ZIP64"));
    }
    if u64::from(cd_off) + u64::from(cd_size) > len {
        return Err(err("目录越界"));
    }
    f.seek(SeekFrom::Start(u64::from(cd_off)))
        .map_err(|e| err(&e.to_string()))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(|e| err(&e.to_string()))?;
    let mut p = 0usize;
    for _ in 0..count {
        if p + 46 > cd.len() || cd[p..p + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return Err(err("目录损坏"));
        }
        let method = u16le(&cd, p + 10);
        let crc = u32le(&cd, p + 16);
        let csize = u32le(&cd, p + 20);
        let usize_ = u32le(&cd, p + 24);
        let nlen = u16le(&cd, p + 28) as usize;
        let xlen = u16le(&cd, p + 30) as usize;
        let clen = u16le(&cd, p + 32) as usize;
        let local = u32le(&cd, p + 42);
        if p + 46 + nlen > cd.len() {
            return Err(err("目录损坏"));
        }
        let ename = &cd[p + 46..p + 46 + nlen];
        p += 46 + nlen + xlen + clen;
        if ename != name.as_bytes() {
            continue;
        }
        if csize == 0xffff_ffff || usize_ == 0xffff_ffff || local == 0xffff_ffff {
            return Err(err("不支持 ZIP64"));
        }
        // 本地文件头
        f.seek(SeekFrom::Start(u64::from(local)))
            .map_err(|e| err(&e.to_string()))?;
        let mut lh = [0u8; 30];
        f.read_exact(&mut lh).map_err(|e| err(&e.to_string()))?;
        if lh[..4] != [0x50, 0x4b, 0x03, 0x04] {
            return Err(err("文件头损坏"));
        }
        let skip = u16le(&lh, 26) as i64 + u16le(&lh, 28) as i64;
        f.seek(SeekFrom::Current(skip))
            .map_err(|e| err(&e.to_string()))?;
        let raw = (&mut f).take(u64::from(csize));
        let mut reader: Box<dyn Read> = match method {
            0 => Box::new(raw),
            8 => Box::new(flate2::read::DeflateDecoder::new(raw)),
            m => return Err(err(&format!("不支持的压缩方式 {m}"))),
        };
        let part = dest.with_extension("part");
        let mut out = std::fs::File::create(&part).map_err(|e| err(&e.to_string()))?;
        let mut hasher = flate2::Crc::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut got = 0u64;
        let res: Result<(), String> = loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break Ok(()),
                Ok(n) => n,
                Err(e) => break Err(err(&e.to_string())),
            };
            got += n as u64;
            if got > u64::from(usize_) {
                break Err(err("解压后大小不对"));
            }
            hasher.update(&buf[..n]);
            if let Err(e) = out.write_all(&buf[..n]) {
                break Err(err(&e.to_string()));
            }
        };
        drop(out);
        let res = res.and_then(|_| {
            if got != u64::from(usize_) {
                Err(err("解压后大小不对"))
            } else if hasher.sum() != crc {
                Err(err("CRC 校验不对"))
            } else {
                Ok(())
            }
        });
        if let Err(e) = res {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&part, std::fs::Permissions::from_mode(0o755));
        }
        return std::fs::rename(&part, dest).map_err(|e| err(&e.to_string()));
    }
    Err(err(&format!("压缩包里没有 {name}")))
}

fn u16le(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn u32le(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::driver::UvSpec;
    use std::collections::HashMap;

    /// 测试用：写一个 zip（每项 (名称, 内容, 是否 deflate)）。
    pub(crate) fn make_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, deflate) in entries {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let comp = if *deflate {
                let mut e =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if *deflate { 8 } else { 0 };
            let off = out.len() as u32;
            let mut lh = Vec::new();
            lh.extend([0x50, 0x4b, 0x03, 0x04]);
            lh.extend(20u16.to_le_bytes());
            lh.extend(0u16.to_le_bytes());
            lh.extend(method.to_le_bytes());
            lh.extend([0u8; 4]); // 时间日期
            lh.extend(crc.sum().to_le_bytes());
            lh.extend((comp.len() as u32).to_le_bytes());
            lh.extend((data.len() as u32).to_le_bytes());
            lh.extend((name.len() as u16).to_le_bytes());
            lh.extend(0u16.to_le_bytes());
            lh.extend(name.as_bytes());
            out.extend(&lh);
            out.extend(&comp);
            cd.extend([0x50, 0x4b, 0x01, 0x02]);
            cd.extend(20u16.to_le_bytes());
            cd.extend(20u16.to_le_bytes());
            cd.extend(0u16.to_le_bytes());
            cd.extend(method.to_le_bytes());
            cd.extend([0u8; 4]);
            cd.extend(crc.sum().to_le_bytes());
            cd.extend((comp.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend(0u16.to_le_bytes()); // extra
            cd.extend(0u16.to_le_bytes()); // comment
            cd.extend(0u16.to_le_bytes()); // disk
            cd.extend(0u16.to_le_bytes()); // internal attr
            cd.extend(0u32.to_le_bytes()); // external attr
            cd.extend(off.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend(&cd);
        out.extend([0x50, 0x4b, 0x05, 0x06]);
        out.extend(0u16.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_off.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    fn spec() -> DriverSpec {
        DriverSpec {
            driver: "windows-mcp".into(),
            installer: "uv-tool".into(),
            version: "0.9.1".into(),
            package: "windows-mcp".into(),
            python: "3.14".into(),
            exclude_newer: "2026-12-30T00:00:00Z".into(),
            bin: "windows-mcp".into(),
            args: vec!["serve".into(), "--transport".into(), "stdio".into()],
            uv: Some(UvSpec {
                version: "0.14.0".into(),
                url: "https://github.com/astral-sh/uv/releases/download/0.14.0/uv-x86_64-pc-windows-msvc.zip".into(),
                sha256: "0".repeat(64),
                archive: "zip".into(),
                bin: "uv".into(),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn session_zero_has_no_desktop() {
        assert!(!session_has_desktop(Some(0)));
        assert!(session_has_desktop(Some(1)));
        assert!(session_has_desktop(Some(2)));
        assert!(session_has_desktop(None));
    }

    #[test]
    fn layout_under_drivers_dir() {
        let d = Path::new("/data/loki-cua/drivers");
        let l = UvLayout::new(d, &spec());
        for p in [
            &l.uv_dir,
            &l.root,
            &l.venv_dir,
            &l.python_dir,
            &l.python_bin_dir,
            &l.cache_dir,
        ] {
            assert!(p.starts_with(d), "{}", p.display());
        }
        assert_eq!(l.uv_dir, d.join("uv").join("0.14.0"));
        assert_eq!(l.root, d.join("windows-mcp").join("0.9.1"));
        assert_eq!(l.venv_dir, l.root.join("venv"));
        assert_eq!(l.lock_file(), l.root.join(LOCK_FILE));
        let scripts = if cfg!(windows) { "Scripts" } else { "bin" };
        assert_eq!(
            l.driver_bin(&spec()),
            l.venv_dir.join(scripts).join(exe_name("windows-mcp"))
        );
    }

    #[test]
    fn install_args_require_hashes_from_lock() {
        let l = UvLayout::new(Path::new("/d"), &spec());
        assert_eq!(
            uv_venv_args(&spec(), &l),
            vec![
                "venv".to_string(),
                "--no-project".into(),
                "--python".into(),
                "3.14".into(),
                l.venv_dir.display().to_string()
            ]
        );
        let a = uv_install_args(&l);
        assert_eq!(
            a,
            vec![
                "pip".to_string(),
                "install".into(),
                "--python".into(),
                l.venv_python().display().to_string(),
                "--require-hashes".into(),
                "--only-binary".into(),
                ":all:".into(),
                "-r".into(),
                l.lock_file().display().to_string(),
            ]
        );
        // 安装时不按上传时间过滤（HTML 镜像没有上传时间，M1）
        assert!(!a.iter().any(|x| x.contains("exclude-newer")), "{a:?}");
        let fp = install_fingerprint(&spec(), WINDOWS_LOCK);
        assert!(
            fp.contains("windows-mcp==0.9.1 python 3.14 uv 0.14.0"),
            "{fp}"
        );
        // 清单变了标记就对不上（触发重装）
        assert_ne!(
            fp,
            install_fingerprint(&spec(), &format!("{WINDOWS_LOCK}\n"))
        );
    }

    /// 内置锁定清单与 drivers.toml 一致（#2011）：升级 windows-mcp 版本或改 exclude_newer / python
    /// 而没重新生成 locks/windows-x64.txt 时这里失败。
    #[test]
    fn embedded_lock_matches_drivers_toml() {
        let specs = crate::driver::parse_drivers(crate::driver::DRIVERS_TOML).unwrap();
        let win = &specs["windows-x64"];
        let pkgs = check_lock(win, WINDOWS_LOCK).unwrap();
        assert!(WINDOWS_LOCK.starts_with(&lock_header(win)));
        assert!(pkgs.len() > 10, "{}", pkgs.len());
        assert!(pkgs.iter().all(|p| !p.hashes.is_empty()));
        // 测试里用的 spec() 与 drivers.toml 相同
        assert_eq!(win.package, spec().package);
        assert_eq!(win.version, spec().version);
        assert_eq!(win.exclude_newer, spec().exclude_newer);
    }

    fn test_lock(s: &DriverSpec, body: &str) -> String {
        format!("{}{body}", lock_header(s))
    }

    const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const H2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    #[test]
    fn check_lock_rejects_inconsistency() {
        let s = spec();
        let good = format!(
            "pywin32==312 \\\n    --hash=sha256:{H1}\n    # via windows-mcp\nWindows_MCP==0.9.1 \\\n    --hash=sha256:{H1} \\\n    --hash=sha256:{H2}\n"
        );
        let pkgs = check_lock(&s, &test_lock(&s, &good)).unwrap();
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[1].name, "windows-mcp");
        assert_eq!(pkgs[1].hashes.len(), 2);
        // drivers.toml 升级了版本 / 改了截止时间 / Python，清单没重新生成
        let fs: [fn(&mut DriverSpec); 3] = [
            |x: &mut DriverSpec| x.version = "0.9.2".into(),
            |x: &mut DriverSpec| x.exclude_newer = "2027-01-01T00:00:00Z".into(),
            |x: &mut DriverSpec| x.python = "3.13".into(),
        ];
        for f in fs {
            let mut s2 = s.clone();
            f(&mut s2);
            let e = check_lock(&s2, &test_lock(&s, &good)).unwrap_err();
            assert!(e.contains("重新生成"), "{e}");
        }
        // 开头对上了，正文里的版本没对上 / 没有本包
        let e = check_lock(
            &s,
            &test_lock(&s, &good.replace("MCP==0.9.1", "MCP==0.9.0")),
        )
        .unwrap_err();
        assert!(e.contains("0.9.0"), "{e}");
        let e = check_lock(
            &s,
            &test_lock(&s, &format!("pywin32==312 --hash=sha256:{H1}\n")),
        )
        .unwrap_err();
        assert!(e.contains("没有 windows-mcp"), "{e}");
        // 缺哈希、范围写法、环境标记、选项行、坏哈希、重复项
        for (body, want) in [
            ("windows-mcp==0.9.1\n".to_string(), "没有哈希"),
            (format!("windows-mcp>=0.9.1 --hash=sha256:{H1}\n"), "name==version"),
            (
                format!("windows-mcp==0.9.1 ; sys_platform == 'win32' --hash=sha256:{H1}\n"),
                "不认识",
            ),
            (
                format!("--index-url https://192.0.2.1/simple\nwindows-mcp==0.9.1 --hash=sha256:{H1}\n"),
                "选项",
            ),
            ("windows-mcp==0.9.1 --hash=sha256:abc\n".to_string(), "不认识"),
            ("windows-mcp==0.9.1 --hash=md5:abc\n".to_string(), "不认识"),
            (
                format!("windows-mcp==0.9.1 --hash=sha256:{H1}\nwindows_mcp==0.9.1 --hash=sha256:{H2}\n"),
                "两次",
            ),
        ] {
            let e = check_lock(&s, &test_lock(&s, &body)).unwrap_err();
            assert!(e.contains(want), "{body}: {e}");
        }
        assert_eq!(normalize_name("Py_Key.Value--aio"), "py-key-value-aio");
    }

    #[test]
    fn hash_mismatch_line_parsed() {
        assert_eq!(
            hash_mismatch_pkg("  cause: Hash mismatch for `pydantic-core==2.50.5`").as_deref(),
            Some("pydantic-core==2.50.5")
        );
        assert_eq!(hash_mismatch_pkg("Resolved 83 packages"), None);
    }

    /// uv 0.14 的哈希不符输出：错误里带清单和实际哈希的前几位（S2）
    #[test]
    fn hash_mismatch_expected_computed_parsed() {
        let out = format!(
            "Resolved 1 package in 137ms\nerror: Failed to download `pyflakes==3.2.0`\n  cause: Hash mismatch for `pyflakes==3.2.0`\n\n         Expected:\n           sha256:{H1}\n           sha256:{H2}\n\n         Computed:\n           sha256:84b5be138a2dfbb40689ca07e2152deb896a65c3a3e24c251c5c62489568074a\nhint: something else\n"
        );
        let mut p = MismatchParser::default();
        for l in out.lines() {
            p.feed(l);
        }
        assert_eq!(
            p.found,
            vec![HashMismatch {
                pkg: "pyflakes==3.2.0".into(),
                expected: vec![H1.into(), H2.into()],
                computed: Some(
                    "84b5be138a2dfbb40689ca07e2152deb896a65c3a3e24c251c5c62489568074a".into()
                ),
            }]
        );
        assert_eq!(
            p.summary(),
            "pyflakes==3.2.0（清单 sha256:111111111111…/222222222222…，实际 sha256:84b5be138a2d…）"
        );
        // 只有 cause 行（老版本 uv 或输出被截断）时只写包名；hint 之后的 sha256 行不再算进去
        let mut p = MismatchParser::default();
        for l in [
            "  cause: Hash mismatch for `a==1`",
            "hint: x",
            "  sha256:abcd",
        ] {
            p.feed(l);
        }
        assert_eq!(p.summary(), "a==1");
    }

    /// 模拟用户环境：旧代理、uv 的索引 / 离线 / 不校验主机、NO_PROXY（大小写混着）。
    const INHERITED: [(&str, &str); 9] = [
        ("https_proxy", "http://192.0.2.99:1"),
        ("ALL_PROXY", "socks5://192.0.2.99:2"),
        ("PATH", "/usr/bin"),
        ("UV_DEFAULT_INDEX", "https://192.0.2.98/simple"),
        ("uv_index_url", "https://192.0.2.97/simple"),
        ("UV_OFFLINE", "1"),
        ("UV_INSECURE_HOST", "192.0.2.98"),
        ("NO_PROXY", "*"),
        ("no_proxy", "pypi.org"),
    ];

    fn inherited_keys() -> Vec<String> {
        INHERITED.iter().map(|(k, _)| k.to_string()).collect()
    }

    /// 按顺序应用（先删后设），得到最终环境。
    fn apply(env: &[(String, Option<String>)]) -> HashMap<String, String> {
        let mut m: HashMap<String, String> = INHERITED
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        for (k, v) in env {
            match v {
                // Windows 不分大小写：删时把同名不同大小写的都删掉
                None => m.retain(|x, _| !x.eq_ignore_ascii_case(k)),
                Some(v) => {
                    m.insert(k.clone(), v.clone());
                }
            }
        }
        m
    }

    #[test]
    fn uv_env_proxy_and_dirs() {
        let d = Path::new("/data/drivers");
        let l = UvLayout::new(d, &spec());
        let u = "http://user:pw@192.0.2.10:3128".to_string();
        let env = uv_env(&l, &Effective::Url(u.clone()), "", "", &inherited_keys());
        // 删除都在设置之前
        let first_set = env.iter().position(|(_, v)| v.is_some()).unwrap();
        assert!(env[first_set..].iter().all(|(_, v)| v.is_some()));
        let m = apply(&env);
        for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            assert_eq!(m.get(k), Some(&u), "{k}");
        }
        assert!(!m.contains_key("https_proxy"));
        assert_eq!(
            m["UV_PYTHON_INSTALL_DIR"],
            l.python_dir.display().to_string()
        );
        assert_eq!(
            m["UV_PYTHON_BIN_DIR"],
            l.python_bin_dir.display().to_string()
        );
        assert_eq!(m["UV_CACHE_DIR"], l.cache_dir.display().to_string());
        assert_eq!(m["UV_PYTHON_PREFERENCE"], "only-managed");
        assert_eq!(m["UV_PYTHON_INSTALL_REGISTRY"], "0");
        assert_eq!(m["UV_PYTHON_INSTALL_BIN"], "0");
        assert_eq!(m["UV_NO_CONFIG"], "1");
        assert!(!m.contains_key("UV_PYTHON_INSTALL_MIRROR"));
        assert_eq!(m["PATH"], "/usr/bin");
        // S2：继承来的 UV_*、NO_PROXY 全部删掉，只剩插件自己设的 UV_*
        for k in [
            "UV_DEFAULT_INDEX",
            "UV_INDEX_URL",
            "UV_OFFLINE",
            "UV_INSECURE_HOST",
            "NO_PROXY",
        ] {
            assert!(!m.keys().any(|x| x.eq_ignore_ascii_case(k)), "{k} 应删掉");
        }
        let ours: Vec<&str> = env
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(k, _)| k.as_str())
            .collect();
        for k in m
            .keys()
            .filter(|k| k.to_ascii_uppercase().starts_with("UV_"))
        {
            assert!(ours.contains(&k.as_str()), "{k} 不是插件设的");
        }
        // SOCKS5 原样传
        let s = "socks5h://192.0.2.11:1080".to_string();
        let m = apply(&uv_env(
            &l,
            &Effective::Url(s.clone()),
            "",
            "",
            &inherited_keys(),
        ));
        assert_eq!(m["ALL_PROXY"], s);
        assert_eq!(m["HTTPS_PROXY"], s);
    }

    #[test]
    fn uv_env_direct_clears_inherited_proxy_and_sets_mirror() {
        let l = UvLayout::new(Path::new("/d"), &spec());
        let m = apply(&uv_env(
            &l,
            &Effective::Direct,
            "https://ghfast.top/",
            "",
            &inherited_keys(),
        ));
        for k in PROXY_VARS {
            assert!(!m.keys().any(|x| x.eq_ignore_ascii_case(k)), "{k} 应删掉");
        }
        assert_eq!(
            m["UV_PYTHON_INSTALL_MIRROR"],
            "https://ghfast.top/https://github.com/astral-sh/python-build-standalone/releases/download"
        );
        let m = apply(&uv_env(&l, &Effective::Direct, "  ", "", &inherited_keys()));
        assert!(!m.contains_key("UV_PYTHON_INSTALL_MIRROR"));
        assert!(!m.keys().any(|x| x.eq_ignore_ascii_case("NO_PROXY")));
        // PyPI 镜像：空 = 官方（继承的 UV_DEFAULT_INDEX 也删掉）；填了就是插件设置的那个
        assert!(!m.contains_key("UV_DEFAULT_INDEX"));
        let m = apply(&uv_env(
            &l,
            &Effective::Direct,
            "",
            " https://pypi.tuna.tsinghua.edu.cn/simple ",
            &inherited_keys(),
        ));
        assert_eq!(
            m["UV_DEFAULT_INDEX"],
            "https://pypi.tuna.tsinghua.edu.cn/simple"
        );
        // 用户环境里自己设的 UV_PYTHON_INSTALL_MIRROR 也不继承
        let m = apply(&uv_env(
            &l,
            &Effective::Direct,
            "",
            "",
            &["UV_PYTHON_INSTALL_MIRROR".to_string()],
        ));
        assert!(!m.contains_key("UV_PYTHON_INSTALL_MIRROR"));
    }

    #[test]
    fn inherited_uv_and_no_proxy_cleared() {
        let keys: Vec<String> = [
            "UV_INDEX_URL",
            "uv_offline",
            "No_Proxy",
            "PATH",
            "UVX",
            "PYTHONPATH",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            inherited_to_clear(&keys),
            vec!["UV_INDEX_URL", "uv_offline", "No_Proxy"]
        );
    }

    #[test]
    fn zip_extract_one_entry() {
        let dir = tempfile::tempdir().unwrap();
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let z = make_zip(&[
            ("uvx.exe", b"other", true),
            ("uv.exe", &big, true),
            ("README", b"stored data", false),
        ]);
        let zp = dir.path().join("uv.zip");
        std::fs::write(&zp, &z).unwrap();
        let out = dir.path().join("uv.exe");
        extract_zip_entry(&zp, "uv.exe", &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), big);
        let out2 = dir.path().join("README.txt");
        extract_zip_entry(&zp, "README", &out2).unwrap();
        assert_eq!(std::fs::read(&out2).unwrap(), b"stored data");
        // 没有这一项
        let e = extract_zip_entry(&zp, "uvw.exe", &dir.path().join("x")).unwrap_err();
        assert!(e.contains("压缩包里没有 uvw.exe"), "{e}");
        assert!(!dir.path().join("x").exists());
        // 不是 zip
        std::fs::write(dir.path().join("bad.zip"), b"hello").unwrap();
        assert!(extract_zip_entry(&dir.path().join("bad.zip"), "uv.exe", &out).is_err());
    }

    #[test]
    fn zip_corruption_detected_and_nothing_left() {
        let dir = tempfile::tempdir().unwrap();
        let data = vec![b'q'; 5000];
        let mut z = make_zip(&[("uv.exe", &data, false)]);
        // 改一个数据字节：CRC 对不上
        z[40] ^= 0xff;
        let zp = dir.path().join("uv.zip");
        std::fs::write(&zp, &z).unwrap();
        let out = dir.path().join("uv.exe");
        let e = extract_zip_entry(&zp, "uv.exe", &out).unwrap_err();
        assert!(e.contains("CRC"), "{e}");
        assert!(!out.exists());
        assert!(!out.with_extension("part").exists());
        // ZIP64 标记拒绝
        let mut z = make_zip(&[("uv.exe", b"x", false)]);
        let n = z.len();
        z[n - 6..n - 2].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        std::fs::write(&zp, &z).unwrap();
        let e = extract_zip_entry(&zp, "uv.exe", &out).unwrap_err();
        assert!(e.contains("ZIP64"), "{e}");
    }

    /// 本地 HTTP 服务：固定内容。
    fn serve_bytes(body: Vec<u8>) -> String {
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
        format!("http://{addr}/uv.zip")
    }

    /// 在单独的子进程里跑一条用例（只跑这一条、单线程），用于「解出假 uv 后立即执行」的用例（#2016）。
    ///
    /// cargo test 多线程并行时，别的用例线程 fork 出的子进程会继承本进程正在写 uv 的写句柄
    /// （O_CLOEXEC 要到子进程 exec 时才关），这时执行刚解出的 uv 会得到 ETXTBSY（Text file busy）。
    /// 解出 uv 的是被测的生产代码（[`extract_zip_entry`]），不能改由子进程写出；
    /// 子进程里只有这一条用例、没有别的线程 fork，uv 写完关闭后就没有任何写句柄，再执行。
    #[cfg(unix)]
    fn in_own_process(name: &str, body: impl FnOnce()) {
        const KEY: &str = "LOKI_CUA_TEST_OWN_PROCESS";
        if std::env::var(KEY).as_deref() == Ok(name) {
            body();
            return;
        }
        let full = format!("drivers::windows::tests::{name}");
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([full.as_str(), "--exact", "--test-threads=1", "--nocapture"])
            .env(KEY, name)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "子进程里的 {full} 没有通过（{}）：\n{stdout}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// 测试用回调：记下步骤和输出行，不中止。
    fn with_hooks<R>(lines: &std::sync::Mutex<Vec<String>>, f: impl FnOnce(&Hooks) -> R) -> R {
        let progress = |_: u64, _: Option<u64>| {};
        let stage = |s: String| lines.lock().unwrap().push(format!("stage:{s}"));
        let stopping = || false;
        let line = |l: &str| lines.lock().unwrap().push(l.to_string());
        f(&Hooks {
            progress: &progress,
            stage: &stage,
            stopping: &stopping,
            line: &line,
        })
    }

    /// uv 下载后 SHA-256 对不上：删掉报错，不留 uv 目录、不进入安装。
    #[test]
    fn uv_sha_mismatch_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let z = make_zip(&[("uv", b"#!/bin/sh\nexit 0\n", true)]);
        let mut s = spec();
        s.uv.as_mut().unwrap().url = serve_bytes(z);
        s.uv.as_mut().unwrap().sha256 = "4599e5fc".to_string() + &"0".repeat(56);
        let lines = std::sync::Mutex::new(vec![]);
        let e = with_hooks(&lines, |h| {
            ensure_installed(dir.path(), &s, &Effective::Direct, "", "", h)
        })
        .unwrap_err();
        assert!(e.contains("SHA-256 不一致"), "{e}");
        let l = UvLayout::new(dir.path(), &s);
        assert!(!l.uv_dir.exists());
        assert!(!l.root.exists());
        let left: Vec<_> = std::fs::read_dir(dir.path().join(".download"))
            .unwrap()
            .flatten()
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    /// 假 uv（shell 脚本）：`venv` 建目录，`pip install` 在 venv 里放驱动入口；参数、环境、清单内容记到缓存目录。
    /// `FAKE_UV_MISMATCH` 非空时 `pip install` 像真 uv 一样报那个包哈希不符并退出 1（之前先往 venv 写点东西，模拟半装）。
    #[cfg(unix)]
    const FAKE_UV: &[u8] = br#"#!/bin/sh
env > "$UV_CACHE_DIR/env.txt"
echo "$@" >> "$UV_CACHE_DIR/args.txt"
case "$1" in
venv)
  for a; do d=$a; done
  mkdir -p "$d/bin"
  printf '#!/bin/sh\n' > "$d/bin/python"
  ;;
pip)
  prev=; for a; do [ "$prev" = --python ] && py=$a; [ "$prev" = -r ] && req=$a; prev=$a; done
  cp "$req" "$UV_CACHE_DIR/lock-seen.txt"
  echo "Resolved 2 packages" >&2
  b=$(dirname "$py")
  if [ -n "$(cat "$UV_CACHE_DIR/mismatch" 2>/dev/null)" ]; then
    : > "$b/half-installed"
    echo "error: Failed to download \`$(cat "$UV_CACHE_DIR/mismatch")\`" >&2
    echo "  cause: Hash mismatch for \`$(cat "$UV_CACHE_DIR/mismatch")\`" >&2
    echo "" >&2
    echo "         Expected:" >&2
    echo "           sha256:1111" >&2
    exit 1
  fi
  printf '#!/bin/sh\n' > "$b/windows-mcp"
  chmod +x "$b/windows-mcp"
  ;;
esac
"#;

    #[cfg(unix)]
    fn fake_uv_spec() -> DriverSpec {
        use sha2::{Digest, Sha256};
        let z = make_zip(&[("uvx", b"no", true), ("uv", FAKE_UV, true)]);
        let mut s = spec();
        s.uv.as_mut().unwrap().sha256 = hex::encode(Sha256::digest(&z));
        s.uv.as_mut().unwrap().url = serve_bytes(z);
        s
    }

    #[cfg(unix)]
    fn fake_lock(s: &DriverSpec) -> String {
        test_lock(
            s,
            &format!("pywin32==312 \\\n    --hash=sha256:{H1}\nwindows-mcp==0.9.1 \\\n    --hash=sha256:{H2}\n"),
        )
    }

    /// 真实走一遍：下载假 uv → 核对 → 解出 → `uv venv` + `uv pip install --require-hashes -r 清单` → 写标记；
    /// 第二次直接用已装的；清单变了重新安装。
    #[cfg(unix)]
    #[test]
    fn uv_install_flow_with_fake_uv() {
        in_own_process("uv_install_flow_with_fake_uv", || {
            let dir = tempfile::tempdir().unwrap();
            let mut s = fake_uv_spec();
            let lock = fake_lock(&s);
            let lines = std::sync::Mutex::new(vec![]);
            let bin = with_hooks(&lines, |h| {
                ensure_installed_with_lock(
                    dir.path(),
                    &s,
                    &lock,
                    &Effective::Direct,
                    "https://ghfast.top/",
                    "https://pypi.tuna.tsinghua.edu.cn/simple",
                    h,
                )
            })
            .unwrap();
            let l = UvLayout::new(dir.path(), &s);
            assert_eq!(bin, l.driver_bin(&s));
            assert!(bin.exists());
            assert_eq!(
                std::fs::read_to_string(l.marker()).unwrap(),
                install_fingerprint(&s, &lock)
            );
            assert_eq!(
                std::fs::read_to_string(l.uv_dir.join(".sha256")).unwrap(),
                s.uv.as_ref().unwrap().sha256
            );
            // 交给 uv 的清单就是内置的那份
            assert_eq!(
                std::fs::read_to_string(l.cache_dir.join("lock-seen.txt")).unwrap(),
                lock
            );
            let args = std::fs::read_to_string(l.cache_dir.join("args.txt")).unwrap();
            let want = [
                uv_venv_args(&s, &l).join(" "),
                uv_install_args(&l).join(" "),
            ];
            assert_eq!(args.lines().collect::<Vec<_>>(), want, "{args}");
            assert!(args.contains("--require-hashes"));
            let env = std::fs::read_to_string(l.cache_dir.join("env.txt")).unwrap();
            assert!(
                env.contains(&format!("UV_CACHE_DIR={}", l.cache_dir.display())),
                "{env}"
            );
            assert!(env.contains("UV_PYTHON_INSTALL_MIRROR=https://ghfast.top/https://github.com/astral-sh/python-build-standalone/releases/download"));
            // 插件设置「PyPI 镜像」以 UV_DEFAULT_INDEX 传给 uv
            assert!(env
                .lines()
                .any(|x| x == "UV_DEFAULT_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple"));
            let got = lines.lock().unwrap().clone();
            assert!(got.iter().any(|x| x == "Resolved 2 packages"), "{got:?}");
            assert!(got
                .iter()
                .any(|x| x.starts_with("stage:正在下载 uv 0.14.0")));
            assert!(got
                .iter()
                .any(|x| x.starts_with("stage:正在用 uv 0.14.0") && x.contains("2 个包")));
            // 第二次：已装好，不再下载（地址改成连不上的也没关系）
            s.uv.as_mut().unwrap().url = "http://192.0.2.1:9/uv.zip".into();
            assert_eq!(
                with_hooks(&lines, |h| ensure_installed_with_lock(
                    dir.path(),
                    &s,
                    &lock,
                    &Effective::Direct,
                    "",
                    "",
                    h
                ))
                .unwrap(),
                bin
            );
            // 清单变了（标记对不上）：重新安装；uv 已在，不下载；代理传给 uv
            let lock2 = lock.replace(H1, H2);
            let proxy = "http://192.0.2.10:3128".to_string();
            with_hooks(&lines, |h| {
                ensure_installed_with_lock(
                    dir.path(),
                    &s,
                    &lock2,
                    &Effective::Url(proxy.clone()),
                    "",
                    "",
                    h,
                )
            })
            .unwrap();
            assert_eq!(
                std::fs::read_to_string(l.cache_dir.join("lock-seen.txt")).unwrap(),
                lock2
            );
            let env = std::fs::read_to_string(l.cache_dir.join("env.txt")).unwrap();
            for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
                assert!(
                    env.lines().any(|x| x == format!("{k}={proxy}")),
                    "{k}: {env}"
                );
            }
            assert!(!env.contains("UV_PYTHON_INSTALL_MIRROR"));
        });
    }

    /// uv 报某个包哈希不符：错误写明是哪个包，驱动目录整个删掉（不留半装的 venv、不写标记）；
    /// 之后哈希对上了能装上。
    #[cfg(unix)]
    #[test]
    fn uv_hash_mismatch_names_package_and_leaves_nothing() {
        in_own_process("uv_hash_mismatch_names_package_and_leaves_nothing", || {
            let dir = tempfile::tempdir().unwrap();
            let s = fake_uv_spec();
            let lock = fake_lock(&s);
            let l = UvLayout::new(dir.path(), &s);
            std::fs::create_dir_all(&l.cache_dir).unwrap();
            std::fs::write(l.cache_dir.join("mismatch"), "pywin32==312").unwrap();
            let lines = std::sync::Mutex::new(vec![]);
            let e = with_hooks(&lines, |h| {
                ensure_installed_with_lock(dir.path(), &s, &lock, &Effective::Direct, "", "", h)
            })
            .unwrap_err();
            assert!(e.contains("哈希") && e.contains("pywin32==312"), "{e}");
            assert!(!l.root.exists(), "未装完的驱动目录应删掉");
            assert!(!l.marker().exists());
            // uv 本身已核对过，保留，重试时不用再下
            assert!(l.uv_bin(&s).exists());
            std::fs::write(l.cache_dir.join("mismatch"), "").unwrap();
            let bin = with_hooks(&lines, |h| {
                ensure_installed_with_lock(dir.path(), &s, &lock, &Effective::Direct, "", "", h)
            })
            .unwrap();
            assert!(bin.exists());
            assert!(!l.venv_scripts().join("half-installed").exists());
            assert_eq!(
                std::fs::read_to_string(l.marker()).unwrap(),
                install_fingerprint(&s, &lock)
            );
        });
    }

    /// 内置清单与 drivers.toml 对不上：不下载 uv、不安装，直接报错。
    #[test]
    fn inconsistent_lock_refused_before_download() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = spec();
        s.uv.as_mut().unwrap().url = "http://192.0.2.1:9/uv.zip".into();
        let mut old = s.clone();
        old.version = "0.9.0".into();
        let lock = test_lock(&old, &format!("windows-mcp==0.9.0 --hash=sha256:{H1}\n"));
        let lines = std::sync::Mutex::new(vec![]);
        let e = with_hooks(&lines, |h| {
            ensure_installed_with_lock(dir.path(), &s, &lock, &Effective::Direct, "", "", h)
        })
        .unwrap_err();
        assert!(e.contains("内置锁定清单不可用"), "{e}");
        assert!(!dir.path().join(".download").exists());
    }

    /// uv 退出码非 0：报错带最后几行输出，不写标记，不留驱动目录。
    #[cfg(unix)]
    #[test]
    fn uv_failure_reported() {
        in_own_process("uv_failure_reported", || {
            use sha2::{Digest, Sha256};
            let dir = tempfile::tempdir().unwrap();
            let script = b"#!/bin/sh\necho 'error: Failed to fetch: https://pypi.org/simple/windows-mcp/' >&2\nexit 2\n";
            let z = make_zip(&[("uv", script, true)]);
            let mut s = spec();
            s.uv.as_mut().unwrap().sha256 = hex::encode(Sha256::digest(&z));
            s.uv.as_mut().unwrap().url = serve_bytes(z);
            let lines = std::sync::Mutex::new(vec![]);
            let e = with_hooks(&lines, |h| {
                ensure_installed(dir.path(), &s, &Effective::Direct, "", "", h)
            })
            .unwrap_err();
            assert!(
                e.contains("uv 安装失败") && e.contains("Failed to fetch"),
                "{e}"
            );
            let l = UvLayout::new(dir.path(), &s);
            assert!(!l.marker().exists());
            assert!(!l.root.exists());
        });
    }

    // ---- 真 uv：本机 PyPI 索引 + 两个测试 wheel（#2011 验收：哈希改错失败且无残留，改回能装上）----

    /// 测试 wheel（纯 Python，py3-none-any）。`script` 为真时带控制台入口 `<name>`。
    fn make_wheel(name: &str, deps: &[&str], script: bool) -> (String, Vec<u8>) {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let di = format!("{name}-1.0.0.dist-info");
        let mut files: Vec<(String, Vec<u8>)> = vec![
            (
                format!("{name}/__init__.py"),
                b"def main():\n    print('lock-ok')\n".to_vec(),
            ),
            (
                format!("{di}/METADATA"),
                format!(
                    "Metadata-Version: 2.1\nName: {name}\nVersion: 1.0.0\n{}",
                    deps.iter()
                        .map(|d| format!("Requires-Dist: {d}\n"))
                        .collect::<String>()
                )
                .into_bytes(),
            ),
            (
                format!("{di}/WHEEL"),
                b"Wheel-Version: 1.0\nGenerator: loki-cua-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
                    .to_vec(),
            ),
        ];
        if script {
            files.push((
                format!("{di}/entry_points.txt"),
                format!("[console_scripts]\n{name} = {name}:main\n").into_bytes(),
            ));
        }
        let mut record = String::new();
        for (n, d) in &files {
            let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(d));
            record.push_str(&format!("{n},sha256={h},{}\n", d.len()));
        }
        record.push_str(&format!("{di}/RECORD,,\n"));
        files.push((format!("{di}/RECORD"), record.into_bytes()));
        let refs: Vec<(&str, &[u8], bool)> = files
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice(), true))
            .collect();
        (format!("{name}-1.0.0-py3-none-any.whl"), make_zip(&refs))
    }

    /// 本机 PyPI 简单索引：`/simple/<包>/` 和 `/files/<文件>`，支持 GET / HEAD。返回索引地址。
    /// `html` 为假时给 PEP 691 JSON（带 `upload-time`，如 PyPI、清华镜像）；
    /// 为真时给 PEP 503 HTML（只有链接和 `#sha256=`，没有上传时间，如阿里云、腾讯云镜像）。
    fn serve_index(wheels: Vec<(String, Vec<u8>)>, html: bool) -> String {
        use sha2::{Digest, Sha256};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut req = String::new();
                let _ = r.read_line(&mut req);
                let mut line = String::new();
                while r.read_line(&mut line).map(|n| n > 0).unwrap_or(false) {
                    if line == "\r\n" {
                        break;
                    }
                    line.clear();
                }
                let mut parts = req.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let (status, ctype, body) = if let Some(rest) = path.strip_prefix("/simple/") {
                    let pkg = rest.trim_end_matches('/');
                    match wheels
                        .iter()
                        .find(|(f, _)| f.starts_with(&format!("{pkg}-")))
                    {
                        Some((f, d)) if html => (
                            "200 OK",
                            "text/html",
                            format!(
                                "<!DOCTYPE html>\n<html><body>\n<a href=\"/files/{f}#sha256={}\">{f}</a><br/>\n</body></html>\n",
                                hex::encode(Sha256::digest(d))
                            )
                            .into_bytes(),
                        ),
                        Some((f, d)) => (
                            "200 OK",
                            "application/vnd.pypi.simple.v1+json",
                            serde_json::json!({
                                "meta": {"api-version": "1.1"},
                                "name": pkg,
                                "files": [{
                                    "filename": f,
                                    "url": format!("/files/{f}"),
                                    "hashes": {"sha256": hex::encode(Sha256::digest(d))},
                                    "upload-time": "2026-01-01T00:00:00Z"
                                }]
                            })
                            .to_string()
                            .into_bytes(),
                        ),
                        None => ("404 Not Found", "text/plain", b"no".to_vec()),
                    }
                } else if let Some(f) = path.strip_prefix("/files/") {
                    match wheels.iter().find(|(n, _)| n == f) {
                        Some((_, d)) => ("200 OK", "application/octet-stream", d.clone()),
                        None => ("404 Not Found", "text/plain", b"no".to_vec()),
                    }
                } else {
                    ("404 Not Found", "text/plain", b"no".to_vec())
                };
                let mut s = s;
                let _ = write!(
                    s,
                    "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                if method != "HEAD" {
                    let _ = s.write_all(&body);
                }
            }
        });
        format!("http://{addr}/simple")
    }

    /// 用真 uv 按锁定清单装：清单里依赖的哈希改错 → 失败、错误写明那个包和哈希前几位、驱动目录不残留；
    /// 改回正确的清单 → 装上，入口程序能跑。JSON 索引（带上传时间）和 HTML 索引（没有上传时间，M1）各跑一遍。
    /// uv 由 `LOKI_CUA_TEST_UV` 给，Python 由 `LOKI_CUA_TEST_PYTHON` 给（CI 三端都设，没设时 CI 下直接失败）。
    #[test]
    fn real_uv_lock_hash_mismatch_then_ok() {
        let (Ok(uv), Ok(py)) = (
            std::env::var("LOKI_CUA_TEST_UV"),
            std::env::var("LOKI_CUA_TEST_PYTHON"),
        ) else {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI 里必须设 LOKI_CUA_TEST_UV / LOKI_CUA_TEST_PYTHON"
            );
            eprintln!("本机没设 LOKI_CUA_TEST_UV / LOKI_CUA_TEST_PYTHON，不跑真 uv 测试");
            return;
        };
        real_uv_round(&uv, &py, false);
        real_uv_round(&uv, &py, true);
    }

    fn real_uv_round(uv: &str, py: &str, html: bool) {
        use sha2::{Digest, Sha256};
        let app = make_wheel("lokilockapp", &["lokilockdep==1.0.0"], true);
        let dep = make_wheel("lokilockdep", &[], false);
        let h = |d: &[u8]| hex::encode(Sha256::digest(d));
        let index = serve_index(vec![app.clone(), dep.clone()], html);
        let dir = tempfile::tempdir().unwrap();
        let mut s = spec();
        s.driver = "lokilockapp".into();
        s.package = "lokilockapp".into();
        s.version = "1.0.0".into();
        s.bin = "lokilockapp".into();
        s.python = py.to_string();
        let good = test_lock(
            &s,
            &format!(
                "lokilockapp==1.0.0 \\\n    --hash=sha256:{}\nlokilockdep==1.0.0 \\\n    --hash=sha256:{}\n",
                h(&app.1),
                h(&dep.1)
            ),
        );
        let bad = good.replace(&h(&dep.1), H1);
        let layout = UvLayout::new(dir.path(), &s);
        let env = uv_env(
            &layout,
            &Effective::Direct,
            "",
            &index,
            &std::env::vars_os()
                .filter_map(|(k, _)| k.into_string().ok())
                .collect::<Vec<_>>(),
        );
        let lines = std::sync::Mutex::new(vec![]);
        let e = with_hooks(&lines, |hk| {
            install_locked(Path::new(uv), &layout, &s, &bad, &env, hk)
        })
        .unwrap_err();
        // 错误里有包名，以及清单里的和实际下载到的哈希前几位（S2）
        let want = format!(
            "lokilockdep==1.0.0（清单 sha256:{}…，实际 sha256:{}…）",
            &H1[..12],
            &h(&dep.1)[..12]
        );
        assert!(
            e.contains("哈希") && e.contains(&want),
            "html={html}: {e}\n{:?}",
            lines.lock().unwrap()
        );
        assert!(!layout.root.exists(), "哈希不符后不应留下驱动目录");
        assert!(!layout.marker().exists());
        let bin = with_hooks(&lines, |hk| {
            install_locked(Path::new(uv), &layout, &s, &good, &env, hk)
        })
        .unwrap_or_else(|e| panic!("html={html}: {e}\n{:?}", lines.lock().unwrap()));
        assert_eq!(bin, layout.driver_bin(&s));
        assert_eq!(
            std::fs::read_to_string(layout.marker()).unwrap(),
            install_fingerprint(&s, &good)
        );
        let out = std::process::Command::new(&bin).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "lock-ok");
    }
}
