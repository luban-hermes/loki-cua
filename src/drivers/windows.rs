//! Windows 驱动：CursorTouch/Windows-MCP（R14-19）。
//!
//! 安装流程（首次 `serve`，或 `drivers.toml` 里的版本变了）：
//! 1. 下载锁定版本的 astral-sh/uv（GitHub Release 的 `uv-x86_64-pc-windows-msvc.zip`，可加镜像前缀、走插件代理），
//!    核对 SHA-256，不一致删掉报错；只解出 `uv.exe` 到 `drivers/uv/<版本>/`。
//! 2. `uv tool install windows-mcp==<锁定版本> --python 3.14`：Python 由 uv 下载管理，
//!    `UV_TOOL_DIR`、`UV_TOOL_BIN_DIR`、`UV_PYTHON_INSTALL_DIR`、`UV_PYTHON_BIN_DIR`、`UV_CACHE_DIR`
//!    全部指到插件 `drivers/` 下，不写注册表、不往用户 PATH 目录放文件、不读用户的 uv 配置，
//!    也不继承用户环境里的 `UV_*`、`NO_PROXY`；
//!    代理按插件设置传给 uv（`HTTPS_PROXY`、`HTTP_PROXY`、`ALL_PROXY`），镜像前缀用于 Python 下载（`UV_PYTHON_INSTALL_MIRROR`）。
//! 3. 装好后写 `.installed` 标记；之后启动 `windows-mcp serve --transport stdio`。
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

/// 会话判断（R14-20，项目经理定：会话 id 为 0 时没有桌面）。取不到会话 id 时按有桌面处理，交给驱动自己报错。
pub fn session_has_desktop(session_id: Option<u32>) -> bool {
    session_id != Some(0)
}

/// 安装位置（全部在插件 `drivers/` 下）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UvLayout {
    /// `drivers/uv/<uv 版本>/`，里面是 `uv.exe` 和 `.sha256`
    pub uv_dir: PathBuf,
    /// `drivers/<driver>/<版本>/`，里面是 `tools/`、`bin/`、`.installed`
    pub root: PathBuf,
    pub tool_dir: PathBuf,
    pub tool_bin_dir: PathBuf,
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
            tool_dir: root.join("tools"),
            tool_bin_dir: root.join("bin"),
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

    /// 装好后驱动可执行文件的位置（uv 把工具的入口放在 `UV_TOOL_BIN_DIR`）。
    pub fn driver_bin(&self, spec: &DriverSpec) -> PathBuf {
        self.tool_bin_dir.join(exe_name(&spec.bin))
    }

    pub fn marker(&self) -> PathBuf {
        self.root.join(".installed")
    }
}

/// `.installed` 标记的内容：包名、版本、Python、uv 版本、解析截止时间都对上才算装好。
pub fn install_fingerprint(spec: &DriverSpec) -> String {
    let uv_ver = spec.uv.as_ref().map(|u| u.version.as_str()).unwrap_or("");
    format!(
        "{}=={} python {} uv {} exclude-newer {}",
        spec.package, spec.version, spec.python, uv_ver, spec.exclude_newer
    )
}

/// `uv tool install` 的参数。版本锁死（`==`），依赖按 `exclude_newer` 的时间点解析，保证每次装出来一样。
pub fn uv_install_args(spec: &DriverSpec) -> Vec<String> {
    let mut a = vec![
        "tool".to_string(),
        "install".to_string(),
        "--python".to_string(),
        spec.python.clone(),
    ];
    // exclude_newer 必填（parse_drivers 已校验为 RFC 3339）
    a.push("--exclude-newer".into());
    a.push(spec.exclude_newer.clone());
    a.push(format!("{}=={}", spec.package, spec.version));
    a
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
        ["NO_PROXY", "no_proxy"]
            .iter()
            .map(|k| (k.to_string(), None)),
    );
    v.extend(inherited_to_clear(inherited).into_iter().map(|k| (k, None)));
    v.extend([
        ("UV_TOOL_DIR".to_string(), p(&layout.tool_dir)),
        ("UV_TOOL_BIN_DIR".to_string(), p(&layout.tool_bin_dir)),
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

/// 检查 `drivers/` 里是否已装好锁定版本，没有就下载 uv 并用它安装。返回驱动可执行文件路径。
pub fn ensure_installed(
    drivers_dir: &Path,
    spec: &DriverSpec,
    proxy: &Effective,
    mirror: &str,
    pypi_mirror: &str,
    hooks: &Hooks,
) -> Result<PathBuf, String> {
    let uv = spec.uv.as_ref().ok_or("drivers.toml 缺少 uv")?;
    let layout = UvLayout::new(drivers_dir, spec);
    let bin = layout.driver_bin(spec);
    let fp = install_fingerprint(spec);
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
    // 上次没装完的整个删掉重来（uv 的工具环境里有绝对路径，不能先装到临时目录再改名）
    let _ = std::fs::remove_dir_all(&layout.root);
    for d in [&layout.root, &layout.python_dir, &layout.cache_dir] {
        std::fs::create_dir_all(d).map_err(|e| format!("建目录失败：{}：{e}", d.display()))?;
    }
    (hooks.stage)(format!(
        "正在用 uv {} 安装 {} {} 与 Python {}（首次约百 MB，慢网要几分钟）",
        uv.version, spec.package, spec.version, spec.python
    ));
    crate::log_info!(
        "uv 安装 {}=={}（Python {}，解析截止 {}）",
        spec.package,
        spec.version,
        spec.python,
        spec.exclude_newer
    );
    let inherited: Vec<String> = std::env::vars_os()
        .filter_map(|(k, _)| k.into_string().ok())
        .collect();
    if !pypi_mirror.trim().is_empty() {
        crate::log_info!("PyPI 镜像：{}", pypi_mirror.trim());
    }
    let env = uv_env(&layout, proxy, mirror, pypi_mirror, &inherited);
    run_uv(&uv_bin, &uv_install_args(spec), &env, hooks)?;
    if !bin.exists() {
        return Err(format!(
            "uv 安装完成，但没找到 {}",
            layout.driver_bin(spec).display()
        ));
    }
    std::fs::write(layout.marker(), &fp).map_err(|e| format!("写安装标记失败：{e}"))?;
    crate::log_info!(
        "{} {} 已安装：{}",
        spec.package,
        spec.version,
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

/// 运行 uv，输出逐行交给 `hooks.line`；插件停止时结束 uv 进程。
fn run_uv(
    uv_bin: &Path,
    args: &[String],
    env: &[(String, Option<String>)],
    hooks: &Hooks,
) -> Result<(), String> {
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;
    let mut cmd = std::process::Command::new(uv_bin);
    cmd.args(args)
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
    let take_lines = |last: &mut std::collections::VecDeque<String>| {
        while let Ok(l) = rx.try_recv() {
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
            &l.tool_dir,
            &l.tool_bin_dir,
            &l.python_dir,
            &l.python_bin_dir,
            &l.cache_dir,
        ] {
            assert!(p.starts_with(d), "{}", p.display());
        }
        assert_eq!(l.uv_dir, d.join("uv").join("0.14.0"));
        assert_eq!(l.root, d.join("windows-mcp").join("0.9.1"));
        assert_eq!(
            l.driver_bin(&spec()),
            l.tool_bin_dir.join(exe_name("windows-mcp"))
        );
    }

    #[test]
    fn install_args_pin_exact_version() {
        let a = uv_install_args(&spec());
        assert_eq!(
            a,
            vec![
                "tool",
                "install",
                "--python",
                "3.14",
                "--exclude-newer",
                "2026-12-30T00:00:00Z",
                "windows-mcp==0.9.1"
            ]
        );
        assert!(install_fingerprint(&spec()).contains("windows-mcp==0.9.1 python 3.14 uv 0.14.0"));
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
        assert_eq!(m["UV_TOOL_DIR"], l.tool_dir.display().to_string());
        assert_eq!(m["UV_TOOL_BIN_DIR"], l.tool_bin_dir.display().to_string());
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

    /// 真实走一遍：下载假 uv（shell 脚本）→ 核对 → 解出 → 带环境变量运行 → 写标记；第二次直接用已装的。
    #[cfg(unix)]
    #[test]
    fn uv_tool_install_flow_with_fake_uv() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let script = br#"#!/bin/sh
env > "$UV_CACHE_DIR/env.txt"
echo "$@" > "$UV_CACHE_DIR/args.txt"
echo "Resolved 20 packages" >&2
mkdir -p "$UV_TOOL_BIN_DIR"
printf '#!/bin/sh\n' > "$UV_TOOL_BIN_DIR/windows-mcp"
chmod +x "$UV_TOOL_BIN_DIR/windows-mcp"
"#;
        let z = make_zip(&[("uvx", b"no", true), ("uv", script, true)]);
        let mut s = spec();
        s.uv.as_mut().unwrap().sha256 = hex::encode(Sha256::digest(&z));
        s.uv.as_mut().unwrap().url = serve_bytes(z);
        let lines = std::sync::Mutex::new(vec![]);
        let bin = with_hooks(&lines, |h| {
            ensure_installed(
                dir.path(),
                &s,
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
            install_fingerprint(&s)
        );
        assert_eq!(
            std::fs::read_to_string(l.uv_dir.join(".sha256")).unwrap(),
            s.uv.as_ref().unwrap().sha256
        );
        let args = std::fs::read_to_string(l.cache_dir.join("args.txt")).unwrap();
        assert_eq!(
            args.trim(),
            "tool install --python 3.14 --exclude-newer 2026-12-30T00:00:00Z windows-mcp==0.9.1"
        );
        let env = std::fs::read_to_string(l.cache_dir.join("env.txt")).unwrap();
        assert!(
            env.contains(&format!("UV_TOOL_DIR={}", l.tool_dir.display())),
            "{env}"
        );
        assert!(env.contains("UV_PYTHON_INSTALL_MIRROR=https://ghfast.top/https://github.com/astral-sh/python-build-standalone/releases/download"));
        // 插件设置「PyPI 镜像」以 UV_DEFAULT_INDEX 传给 uv
        assert!(env
            .lines()
            .any(|x| x == "UV_DEFAULT_INDEX=https://pypi.tuna.tsinghua.edu.cn/simple"));
        let got = lines.lock().unwrap().clone();
        assert!(got.iter().any(|x| x == "Resolved 20 packages"), "{got:?}");
        assert!(got
            .iter()
            .any(|x| x.starts_with("stage:正在下载 uv 0.14.0")));
        // 第二次：已装好，不再下载（地址改成连不上的也没关系）
        s.uv.as_mut().unwrap().url = "http://192.0.2.1:9/uv.zip".into();
        assert_eq!(
            with_hooks(&lines, |h| ensure_installed(
                dir.path(),
                &s,
                &Effective::Direct,
                "",
                "",
                h
            ))
            .unwrap(),
            bin
        );
        // 版本变了（标记对不上）：重新安装；uv 已在，不下载；代理传给 uv
        let mut s2 = s.clone();
        s2.exclude_newer = "2026-12-31T00:00:00Z".into();
        let proxy = "http://192.0.2.10:3128".to_string();
        with_hooks(&lines, |h| {
            ensure_installed(dir.path(), &s2, &Effective::Url(proxy.clone()), "", "", h)
        })
        .unwrap();
        let env = std::fs::read_to_string(l.cache_dir.join("env.txt")).unwrap();
        for k in ["HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"] {
            assert!(
                env.lines().any(|x| x == format!("{k}={proxy}")),
                "{k}: {env}"
            );
        }
        assert!(!env.contains("UV_PYTHON_INSTALL_MIRROR"));
    }

    /// uv 退出码非 0：报错带最后几行输出，不写标记。
    #[cfg(unix)]
    #[test]
    fn uv_failure_reported() {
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
        assert!(!UvLayout::new(dir.path(), &s).marker().exists());
    }
}
