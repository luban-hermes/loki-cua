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
    /// 建目录。Unix 上数据目录与审计目录 0700，已有的审计和日志文件改成 0600
    /// （审计里可能有 Agent 替用户输入的文字，同机其他用户不能读）。
    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.root)?;
        std::fs::create_dir_all(self.audit_dir())?;
        std::fs::create_dir_all(self.drivers_dir())?;
        #[cfg(unix)]
        {
            set_mode(&self.root, 0o700)?;
            set_mode(&self.audit_dir(), 0o700)?;
            let mut files = vec![self.log(), self.log().with_extension("log.1")];
            if let Ok(rd) = std::fs::read_dir(self.audit_dir()) {
                files.extend(rd.flatten().map(|e| e.path()).filter(|p| p.is_file()));
            }
            for f in files {
                if f.is_file() {
                    let _ = set_mode(&f, 0o600);
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

/// 以追加方式打开文件；Unix 上新建时权限 0600（审计、日志用）。
pub fn open_private_append(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn data_dir_private() {
        let dir = tempfile::tempdir().unwrap();
        let p = DataPaths::new(dir.path().join("d"));
        std::fs::create_dir_all(p.audit_dir()).unwrap();
        // 旧版本留下的 0644 文件
        std::fs::write(p.log(), b"x").unwrap();
        std::fs::write(p.audit_dir().join("2026-12-30.jsonl"), b"{}\n").unwrap();
        set_mode(&p.log(), 0o644).unwrap();
        set_mode(&p.root, 0o755).unwrap();
        p.ensure().unwrap();
        assert_eq!(mode(&p.root), 0o700);
        assert_eq!(mode(&p.audit_dir()), 0o700);
        assert_eq!(mode(&p.log()), 0o600);
        assert_eq!(mode(&p.audit_dir().join("2026-12-30.jsonl")), 0o600);
        let f = p.root.join("new.log");
        drop(open_private_append(&f).unwrap());
        assert_eq!(mode(&f), 0o600);
    }
}
