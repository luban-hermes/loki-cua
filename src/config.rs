//! `config.toml`：监听、白名单、审计保留天数、下载代理、令牌（只存 SHA-256）。

use crate::auth::Allowlist;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::Path;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    /// 自动识别系统代理（默认）
    #[default]
    System,
    /// 手动：HTTP 或 SOCKS5 地址，可带用户名密码
    Manual,
    /// 不用代理
    None,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyConfig {
    #[serde(default)]
    pub mode: ProxyMode,
    /// 手动代理地址，如 `http://user:pass@192.0.2.1:8080`、`socks5://192.0.2.1:1080`
    #[serde(default)]
    pub manual_url: String,
    /// GitHub 下载镜像前缀，如 `https://ghfast.top/`，只加在 github.com 的下载地址前
    #[serde(default)]
    pub github_mirror: String,
    /// PyPI 镜像（Windows 装 windows-mcp 用），如 `https://pypi.tuna.tsinghua.edu.cn/simple`；
    /// 空 = 官方 PyPI。插件以 `UV_DEFAULT_INDEX` 传给 uv
    #[serde(default)]
    pub pypi_mirror: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenEntry {
    pub name: String,
    pub sha256: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen_addr: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub ip_allowlist: Vec<String>,
    #[serde(default = "default_retention")]
    pub audit_retention_days: u32,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub tokens: Vec<TokenEntry>,
}

fn default_listen() -> String {
    "0.0.0.0".into()
}
fn default_port() -> u16 {
    crate::DEFAULT_PORT
}
fn default_retention() -> u32 {
    30
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: default_listen(),
            port: default_port(),
            ip_allowlist: Vec::new(),
            audit_retention_days: default_retention(),
            proxy: ProxyConfig::default(),
            tokens: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum ConfigError {
    /// 配置文件存在但读不了或格式不对（退出码 3，不自动覆盖）
    Corrupt(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Corrupt(m) => write!(f, "{m}"),
        }
    }
}

impl Config {
    /// 读配置；文件不存在返回 `Ok(None)`。
    pub fn load(path: &Path) -> Result<Option<Config>, ConfigError> {
        let text = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ConfigError::Corrupt(format!("读取失败：{e}"))),
        };
        let text =
            String::from_utf8(text).map_err(|_| ConfigError::Corrupt("不是 UTF-8 文本".into()))?;
        let cfg = Self::parse(&text)?;
        Ok(Some(cfg))
    }

    pub fn parse(text: &str) -> Result<Config, ConfigError> {
        let cfg: Config =
            toml::from_str(text).map_err(|e| ConfigError::Corrupt(format!("格式错误：{e}")))?;
        cfg.validate().map_err(ConfigError::Corrupt)?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.listen_addr
            .parse::<IpAddr>()
            .map_err(|_| format!("listen_addr 不是 IP 地址：{}", self.listen_addr))?;
        if self.port == 0 {
            return Err("port 不能为 0".into());
        }
        Allowlist::parse(&self.ip_allowlist).map_err(|l| format!("ip_allowlist 有误：{l}"))?;
        if !(1..=365).contains(&self.audit_retention_days) {
            return Err("audit_retention_days 要在 1–365 之间".into());
        }
        if self.proxy.mode == ProxyMode::Manual {
            crate::proxy::validate_manual_url(&self.proxy.manual_url)?;
        }
        if !self.proxy.github_mirror.is_empty() {
            crate::download::validate_mirror(&self.proxy.github_mirror)?;
        }
        if !self.proxy.pypi_mirror.is_empty() {
            crate::download::validate_pypi_mirror(&self.proxy.pypi_mirror)?;
        }
        let mut names = std::collections::HashSet::new();
        for t in &self.tokens {
            crate::auth::validate_token_name(&t.name)
                .map_err(|e| format!("令牌「{}」：{e}", t.name))?;
            if t.sha256.len() != 64 || !t.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(format!("令牌「{}」的 sha256 格式不对", t.name));
            }
            if !names.insert(t.name.clone()) {
                return Err(format!("令牌名称重复：{}", t.name));
            }
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let body = format!(
            "# Loki CUA 插件配置。令牌只存 SHA-256；改监听地址或端口后要重启插件。\n{text}"
        );
        crate::paths::write_atomic(path, body.as_bytes())
    }

    pub fn allowlist(&self) -> Allowlist {
        Allowlist::parse(&self.ip_allowlist).unwrap_or_default()
    }
}

pub fn now_iso() -> String {
    chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = Config::parse("").unwrap();
        assert_eq!(c.listen_addr, "0.0.0.0");
        assert_eq!(c.port, 18780);
        assert!(c.ip_allowlist.is_empty());
        assert_eq!(c.audit_retention_days, 30);
        assert_eq!(c.proxy.mode, ProxyMode::System);
        assert!(c.tokens.is_empty());
    }

    /// R2-S2：手改配置文件写进带账号的 PyPI 镜像同样不认。
    #[test]
    fn pypi_mirror_with_userinfo_rejected() {
        let e = Config::parse("[proxy]\npypi_mirror = \"https://u:t@192.0.2.10/simple\"\n")
            .unwrap_err();
        assert!(
            e.to_string().contains("不支持带账号的 PyPI 镜像地址"),
            "{e}"
        );
        let c = Config::parse("[proxy]\npypi_mirror = \"https://192.0.2.10/simple\"\n").unwrap();
        assert_eq!(c.proxy.pypi_mirror, "https://192.0.2.10/simple");
    }

    #[test]
    fn roundtrip_with_tokens_table() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        let mut c = Config::default();
        c.tokens.push(TokenEntry {
            name: "默认".into(),
            sha256: crate::auth::hash_token("x"),
            created_at: now_iso(),
        });
        c.ip_allowlist = vec!["192.0.2.0/24".into(), "2001:db8::/32".into()];
        c.save(&p).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("[[tokens]]"));
        assert!(text.contains("sha256 = "));
        assert!(text.contains("created_at = "));
        let back = Config::load(&p).unwrap().unwrap();
        assert_eq!(back, c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn missing_is_none() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Config::load(&dir.path().join("nope.toml"))
            .unwrap()
            .is_none());
    }

    #[test]
    fn corrupt_detected() {
        assert!(Config::parse("port = \"abc\"").is_err());
        assert!(Config::parse("port = 0").is_err());
        assert!(Config::parse("listen_addr = \"localhost\"").is_err());
        assert!(Config::parse("ip_allowlist = [\"192.0.2.0/40\"]").is_err());
        assert!(Config::parse("audit_retention_days = 0").is_err());
        assert!(Config::parse("audit_retention_days = 366").is_err());
        assert!(
            Config::parse("[[tokens]]\nname = \"a\"\nsha256 = \"12\"\ncreated_at = \"x\"").is_err()
        );
        assert!(Config::parse("this is not toml ===").is_err());
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.toml");
        std::fs::write(&p, [0xff, 0xfe, 0x00]).unwrap();
        assert!(Config::load(&p).is_err());
    }
}
