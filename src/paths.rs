//! 数据目录（R14-14）。

use std::path::{Path, PathBuf};

/// 数据目录：Windows `%APPDATA%\loki-cua\`，macOS `~/Library/Application Support/loki-cua/`，
/// Linux `~/.config/loki-cua/`。环境变量 `LOKI_CUA_DATA_DIR` 可覆盖（测试、同机多实例用）。
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("LOKI_CUA_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    default_data_dir()
}

#[cfg(windows)]
fn default_data_dir() -> PathBuf {
    let base = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join("AppData").join("Roaming"));
    base.join("loki-cua")
}

#[cfg(target_os = "macos")]
fn default_data_dir() -> PathBuf {
    home()
        .join("Library")
        .join("Application Support")
        .join("loki-cua")
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn default_data_dir() -> PathBuf {
    home().join(".config").join("loki-cua")
}

fn home() -> PathBuf {
    #[cfg(windows)]
    let v = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let v = std::env::var_os("HOME");
    v.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))
}

/// 数据目录下各文件的位置。
#[derive(Clone, Debug)]
pub struct DataPaths {
    pub root: PathBuf,
}

impl DataPaths {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    pub fn config(&self) -> PathBuf {
        self.root.join("config.toml")
    }
    pub fn runtime(&self) -> PathBuf {
        self.root.join("runtime.json")
    }
    pub fn log(&self) -> PathBuf {
        self.root.join("loki-cua.log")
    }
    pub fn audit_dir(&self) -> PathBuf {
        self.root.join("audit")
    }
    pub fn drivers_dir(&self) -> PathBuf {
        self.root.join("drivers")
    }
    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(self.audit_dir())?;
        std::fs::create_dir_all(self.drivers_dir())?;
        Ok(())
    }
}

/// 原子写文件：先写临时文件再改名；Unix 上权限 0600（配置里有令牌摘要和代理密码）。
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}
