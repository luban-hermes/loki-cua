//! 下载代理（R14-21）：自动识别系统代理（方式同 R14-10）、手动、不用代理。
//!
//! - Windows：WinHTTP 读当前用户的 IE / 系统代理设置，含 PAC 与自动检测（WinHttpGetProxyForUrl 求值）。
//! - macOS：`scutil --proxy` 读系统网络代理设置（HTTPS、HTTP、SOCKS）。
//! - Linux：`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY`（含小写），再读桌面代理设置
//!   （GNOME `gsettings org.gnome.system.proxy`、KDE `~/.config/kioslaverc`）。

use crate::config::{ProxyConfig, ProxyMode};
use serde::Serialize;

/// 实际使用的代理。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effective {
    Direct,
    Url(String),
}

/// 自动识别的结果（设置页显示）。
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct Detected {
    /// 来源说明，如 `环境变量 HTTPS_PROXY`、`GNOME 桌面代理设置`、`Windows 系统代理（PAC）`
    pub source: String,
    /// 代理地址；`None` 表示直连
    pub url: Option<String>,
}

/// `https://` 代理（到代理本身走 TLS）下载用的 HTTP 库不支持时的提示。
pub const HTTPS_PROXY_HINT: &str =
    "不支持 https:// 代理地址（到代理的连接走 TLS），请写成 http://（HTTPS 网站也经 http:// 代理访问）或 socks5://";

/// 手动代理地址校验：`http://`、`socks5://`、`socks5h://`，必须有主机和端口；`https://` 拒绝并提示。
pub fn validate_manual_url(url: &str) -> Result<(), String> {
    let u = url.trim();
    if u.to_ascii_lowercase().starts_with("https://") {
        return Err(HTTPS_PROXY_HINT.into());
    }
    let rest = ["http://", "socks5://", "socks5h://"]
        .iter()
        .find_map(|p| u.strip_prefix(p))
        .ok_or_else(|| "代理地址要以 http:// 或 socks5:// 开头".to_string())?;
    let hostport = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or(rest);
    let hostport = hostport.trim_end_matches('/');
    let (host, port) = hostport
        .rsplit_once(':')
        .ok_or_else(|| "代理地址要带端口，如 http://192.0.2.1:8080".to_string())?;
    if host.is_empty() || host.contains('/') {
        return Err("代理地址缺少主机名".into());
    }
    port.parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or_else(|| "代理端口不对".to_string())?;
    Ok(())
}

/// 设置页、日志显示用：用户名和密码都换成 `***`（有的代理把令牌放在用户名里）。
pub fn mask_url(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        if let Some((_, host)) = rest.rsplit_once('@') {
            return format!("{scheme}://***@{host}");
        }
    }
    url.to_string()
}

/// 按设置算出实际使用的代理。
pub fn effective(cfg: &ProxyConfig) -> (Effective, Detected) {
    match cfg.mode {
        ProxyMode::None => (
            Effective::Direct,
            Detected {
                source: "不用代理".into(),
                url: None,
            },
        ),
        ProxyMode::Manual => {
            let u = cfg.manual_url.trim().to_string();
            (
                Effective::Url(u.clone()),
                Detected {
                    source: "手动".into(),
                    url: Some(mask_url(&u)),
                },
            )
        }
        ProxyMode::System => {
            let d = detect_system();
            let eff = match &d.url {
                Some(u) => Effective::Url(u.clone()),
                None => Effective::Direct,
            };
            let shown = Detected {
                source: d.source.clone(),
                url: d.url.as_deref().map(mask_url),
            };
            (eff, shown)
        }
    }
}

/// 给没有协议头的 `host:port` 补上 `http://`。
fn with_scheme(s: &str, default_scheme: &str) -> String {
    let s = s.trim();
    if s.contains("://") {
        s.to_string()
    } else {
        format!("{default_scheme}://{s}")
    }
}

/// 环境变量（Linux 优先读；其他系统作为补充）。顺序：HTTPS_PROXY、ALL_PROXY、HTTP_PROXY，各含小写。
pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Option<Detected> {
    for k in [
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "HTTP_PROXY",
        "http_proxy",
    ] {
        if let Some(v) = get(k) {
            let v = v.trim();
            if !v.is_empty() {
                let url = with_scheme(v, "http");
                let note = if url.to_ascii_lowercase().starts_with("https://") {
                    format!("（{HTTPS_PROXY_HINT}）")
                } else {
                    String::new()
                };
                return Some(Detected {
                    source: format!("环境变量 {k}{note}"),
                    url: Some(url),
                });
            }
        }
    }
    None
}

/// 解析 `gsettings get` 的输出值：去掉引号；整数原样。
fn gs_value(s: &str) -> String {
    s.trim().trim_matches('\'').to_string()
}

/// GNOME：`org.gnome.system.proxy mode` 为 `manual` 时取 https，其次 socks，其次 http。
/// 入参是各键 `gsettings get` 的原始输出。`mode` 为 `auto`（PAC）时不支持求值，按直连并注明。
pub fn from_gsettings(get: impl Fn(&str, &str) -> Option<String>) -> Option<Detected> {
    let mode = gs_value(&get("org.gnome.system.proxy", "mode")?);
    match mode.as_str() {
        "manual" => {
            for (schema, scheme) in [
                ("org.gnome.system.proxy.https", "http"),
                ("org.gnome.system.proxy.socks", "socks5"),
                ("org.gnome.system.proxy.http", "http"),
            ] {
                let host = get(schema, "host")
                    .map(|v| gs_value(&v))
                    .unwrap_or_default();
                let port = get(schema, "port")
                    .map(|v| gs_value(&v))
                    .unwrap_or_default();
                let port: u16 = port.parse().unwrap_or(0);
                if !host.is_empty() && port > 0 {
                    let host = host
                        .trim_start_matches("http://")
                        .trim_start_matches("https://");
                    return Some(Detected {
                        source: "GNOME 桌面代理设置".into(),
                        url: Some(format!("{scheme}://{}:{port}", host.trim_end_matches('/'))),
                    });
                }
            }
            None
        }
        "auto" => Some(Detected {
            source: "GNOME 桌面代理设置为自动（PAC 暂不支持，按直连）".into(),
            url: None,
        }),
        _ => None,
    }
}

/// KDE：`~/.config/kioslaverc` 的 `[Proxy Settings]`，`ProxyType=1`（手动）时取 httpsProxy / socksProxy / httpProxy。
/// 值形如 `http://host:8080` 或 `http://host 8080`。
pub fn from_kioslaverc(text: &str) -> Option<Detected> {
    let mut in_section = false;
    let mut kv = std::collections::HashMap::new();
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            in_section = l == "[Proxy Settings]";
            continue;
        }
        if in_section {
            if let Some((k, v)) = l.split_once('=') {
                kv.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    if kv.get("ProxyType").map(String::as_str) != Some("1") {
        return None;
    }
    for (k, scheme) in [
        ("httpsProxy", "http"),
        ("socksProxy", "socks5"),
        ("httpProxy", "http"),
    ] {
        if let Some(v) = kv.get(k) {
            let v = v.trim();
            if v.is_empty() {
                continue;
            }
            let v = v.replace(' ', ":");
            let v = if k == "socksProxy" {
                let host = v.split_once("://").map(|(_, r)| r).unwrap_or(&v);
                format!("socks5://{host}")
            } else {
                with_scheme(&v, scheme)
            };
            return Some(Detected {
                source: "KDE 桌面代理设置".into(),
                url: Some(v),
            });
        }
    }
    None
}

/// macOS `scutil --proxy` 输出：HTTPSEnable/HTTPSProxy/HTTPSPort，其次 SOCKS，其次 HTTP。
pub fn from_scutil(text: &str) -> Option<Detected> {
    let mut kv = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(" : ") {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    for (prefix, scheme) in [("HTTPS", "http"), ("SOCKS", "socks5"), ("HTTP", "http")] {
        if kv.get(&format!("{prefix}Enable")).map(String::as_str) == Some("1") {
            let host = kv
                .get(&format!("{prefix}Proxy"))
                .cloned()
                .unwrap_or_default();
            let port = kv
                .get(&format!("{prefix}Port"))
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(0);
            if !host.is_empty() && port > 0 {
                return Some(Detected {
                    source: "macOS 系统网络代理设置".into(),
                    url: Some(format!("{scheme}://{host}:{port}")),
                });
            }
        }
    }
    if kv.get("ProxyAutoConfigEnable").map(String::as_str) == Some("1") {
        return Some(Detected {
            source: "macOS 系统代理为自动配置（PAC 暂不支持，按直连）".into(),
            url: None,
        });
    }
    None
}

/// Windows 代理字符串（`ProxyServer` 或 WinHTTP 结果）：
/// `host:port`，或 `http=a:1;https=b:2;socks=c:3`（也可能用空格分隔多个）。
/// 优先 https，其次 http，其次 socks；`DIRECT` 表示直连。
pub fn parse_windows_proxy_list(s: &str) -> Option<String> {
    let parts: Vec<&str> = s
        .split([';', ' '])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    let mut https = None;
    let mut http = None;
    let mut socks = None;
    let mut plain = None;
    for p in parts {
        if p.eq_ignore_ascii_case("direct") {
            continue;
        }
        match p.split_once('=') {
            Some((k, v)) => match k.to_ascii_lowercase().as_str() {
                "https" => https = https.or(Some(v.to_string())),
                "http" => http = http.or(Some(v.to_string())),
                "socks" | "socks5" => socks = socks.or(Some(v.to_string())),
                _ => {}
            },
            None => plain = plain.or(Some(p.to_string())),
        }
    }
    if let Some(v) = https.or(plain.clone()).or(http) {
        return Some(with_scheme(&v, "http"));
    }
    socks.map(|v| {
        let host = v.split_once("://").map(|(_, r)| r.to_string()).unwrap_or(v);
        format!("socks5://{host}")
    })
}

/// 设置页用：识别结果缓存 30 秒（设置页每 3 秒刷新一次，Linux 每次识别要起几个 gsettings，
/// Windows 自动检测可能阻塞几秒）。下载驱动时用 [`detect_system`] 现查。
pub fn detect_system_cached() -> Detected {
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    static CACHE: Mutex<Option<(Instant, Detected)>> = Mutex::new(None);
    const TTL: Duration = Duration::from_secs(30);
    if let Some((t, d)) = CACHE.lock().unwrap().as_ref() {
        if t.elapsed() < TTL {
            return d.clone();
        }
    }
    let d = detect_system();
    *CACHE.lock().unwrap() = Some((Instant::now(), d.clone()));
    d
}

/// 同 [`effective`]，自动识别用 30 秒缓存（设置页显示用）。
pub fn effective_cached(cfg: &ProxyConfig) -> (Effective, Detected) {
    if cfg.mode == ProxyMode::System {
        let d = detect_system_cached();
        let eff = match &d.url {
            Some(u) => Effective::Url(u.clone()),
            None => Effective::Direct,
        };
        let shown = Detected {
            source: d.source.clone(),
            url: d.url.as_deref().map(mask_url),
        };
        return (eff, shown);
    }
    effective(cfg)
}

/// 识别系统代理。
pub fn detect_system() -> Detected {
    let d = detect_platform();
    d.unwrap_or(Detected {
        source: "未识别到系统代理（直连）".into(),
        url: None,
    })
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn detect_platform() -> Option<Detected> {
    if let Some(d) = from_env(|k| std::env::var(k).ok()) {
        return Some(d);
    }
    if let Some(d) = from_gsettings(run_gsettings) {
        return Some(d);
    }
    let home = std::env::var_os("HOME")?;
    let kio = std::path::Path::new(&home)
        .join(".config")
        .join("kioslaverc");
    std::fs::read_to_string(kio)
        .ok()
        .and_then(|t| from_kioslaverc(&t))
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn run_gsettings(schema: &str, key: &str) -> Option<String> {
    let out = std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

#[cfg(target_os = "macos")]
fn detect_platform() -> Option<Detected> {
    let out = std::process::Command::new("scutil")
        .arg("--proxy")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok();
    if let Some(o) = out {
        if let Some(d) = from_scutil(&String::from_utf8_lossy(&o.stdout)) {
            return Some(d);
        }
    }
    from_env(|k| std::env::var(k).ok())
}

#[cfg(windows)]
fn detect_platform() -> Option<Detected> {
    if let Some(d) = winhttp::detect("https://github.com/") {
        return Some(d);
    }
    from_env(|k| std::env::var(k).ok())
}

#[cfg(windows)]
mod winhttp {
    use super::{parse_windows_proxy_list, Detected};
    use windows_sys::Win32::Foundation::{GlobalFree, FALSE};
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn take(p: *mut u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, n));
        GlobalFree(p as _);
        Some(s)
    }

    pub fn detect(url: &str) -> Option<Detected> {
        unsafe {
            let mut ie: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = std::mem::zeroed();
            if WinHttpGetIEProxyConfigForCurrentUser(&mut ie) == FALSE {
                return None;
            }
            let auto_detect = ie.fAutoDetect != FALSE;
            let pac = take(ie.lpszAutoConfigUrl);
            let manual = take(ie.lpszProxy);
            let _ = take(ie.lpszProxyBypass);

            if auto_detect || pac.is_some() {
                let agent = wide("loki-cua");
                let session = WinHttpOpen(
                    agent.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                );
                if !session.is_null() {
                    let mut opts: WINHTTP_AUTOPROXY_OPTIONS = std::mem::zeroed();
                    let pac_w = pac.as_deref().map(wide);
                    if let Some(p) = &pac_w {
                        opts.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
                        opts.lpszAutoConfigUrl = p.as_ptr();
                    } else {
                        opts.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
                        opts.dwAutoDetectFlags =
                            WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
                    }
                    opts.fAutoLogonIfChallenged = 1;
                    let mut info: WINHTTP_PROXY_INFO = std::mem::zeroed();
                    let u = wide(url);
                    let ok =
                        WinHttpGetProxyForUrl(session, u.as_ptr(), &mut opts, &mut info) != FALSE;
                    WinHttpCloseHandle(session);
                    if ok {
                        let list = take(info.lpszProxy);
                        let _ = take(info.lpszProxyBypass);
                        let src = if pac.is_some() {
                            "Windows 系统代理（PAC）"
                        } else {
                            "Windows 系统代理（自动检测）"
                        };
                        return Some(Detected {
                            source: src.into(),
                            url: list.as_deref().and_then(parse_windows_proxy_list),
                        });
                    }
                }
            }
            if let Some(m) = manual {
                if let Some(u) = parse_windows_proxy_list(&m) {
                    return Some(Detected {
                        source: "Windows 系统代理".into(),
                        url: Some(u),
                    });
                }
            }
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn env_order_and_scheme() {
        let env: HashMap<&str, &str> = [
            ("HTTP_PROXY", "192.0.2.1:8080"),
            ("https_proxy", "http://p:3128"),
        ]
        .into();
        let d = from_env(|k| env.get(k).map(|s| s.to_string())).unwrap();
        assert_eq!(d.url.as_deref(), Some("http://p:3128"));
        assert_eq!(d.source, "环境变量 https_proxy");
        let env: HashMap<&str, &str> = [("HTTP_PROXY", "192.0.2.1:8080")].into();
        let d = from_env(|k| env.get(k).map(|s| s.to_string())).unwrap();
        assert_eq!(d.url.as_deref(), Some("http://192.0.2.1:8080"));
        let env: HashMap<&str, &str> = [
            ("ALL_PROXY", "socks5://127.0.0.1:1080"),
            ("HTTP_PROXY", "x:1"),
        ]
        .into();
        let d = from_env(|k| env.get(k).map(|s| s.to_string())).unwrap();
        assert_eq!(d.url.as_deref(), Some("socks5://127.0.0.1:1080"));
        let env: HashMap<&str, &str> = [("HTTPS_PROXY", "https://192.0.2.1:8443")].into();
        let d = from_env(|k| env.get(k).map(|s| s.to_string())).unwrap();
        assert!(d.source.contains(HTTPS_PROXY_HINT), "{}", d.source);
        let env: HashMap<&str, &str> = [("HTTPS_PROXY", "  ")].into();
        assert!(from_env(|k| env.get(k).map(|s| s.to_string())).is_none());
    }

    #[test]
    fn gsettings_manual() {
        let kv: HashMap<(&str, &str), &str> = [
            (("org.gnome.system.proxy", "mode"), "'manual'"),
            (("org.gnome.system.proxy.https", "host"), "''"),
            (("org.gnome.system.proxy.https", "port"), "0"),
            (("org.gnome.system.proxy.socks", "host"), "'192.0.2.12'"),
            (("org.gnome.system.proxy.socks", "port"), "1080"),
            (("org.gnome.system.proxy.http", "host"), "'192.0.2.12'"),
            (("org.gnome.system.proxy.http", "port"), "10808"),
        ]
        .into();
        let d = from_gsettings(|s, k| kv.get(&(s, k)).map(|v| v.to_string())).unwrap();
        assert_eq!(d.url.as_deref(), Some("socks5://192.0.2.12:1080"));
        let kv2: HashMap<(&str, &str), &str> = [
            (("org.gnome.system.proxy", "mode"), "'manual'"),
            (("org.gnome.system.proxy.https", "host"), "'proxy.lan'"),
            (("org.gnome.system.proxy.https", "port"), "3128"),
        ]
        .into();
        let d = from_gsettings(|s, k| kv2.get(&(s, k)).map(|v| v.to_string())).unwrap();
        assert_eq!(d.url.as_deref(), Some("http://proxy.lan:3128"));
        let none: HashMap<(&str, &str), &str> =
            [(("org.gnome.system.proxy", "mode"), "'none'")].into();
        assert!(from_gsettings(|s, k| none.get(&(s, k)).map(|v| v.to_string())).is_none());
        let auto: HashMap<(&str, &str), &str> =
            [(("org.gnome.system.proxy", "mode"), "'auto'")].into();
        let d = from_gsettings(|s, k| auto.get(&(s, k)).map(|v| v.to_string())).unwrap();
        assert!(d.url.is_none());
    }

    #[test]
    fn kioslaverc() {
        let t = "[General]\nx=1\n[Proxy Settings]\nProxyType=1\nhttpProxy=http://192.0.2.12 10808\nhttpsProxy=http://192.0.2.12:10809\nsocksProxy=\n";
        assert_eq!(
            from_kioslaverc(t).unwrap().url.as_deref(),
            Some("http://192.0.2.12:10809")
        );
        let t = "[Proxy Settings]\nProxyType=1\nsocksProxy=socks://192.0.2.12 1080\n";
        assert_eq!(
            from_kioslaverc(t).unwrap().url.as_deref(),
            Some("socks5://192.0.2.12:1080")
        );
        let t = "[Proxy Settings]\nProxyType=0\nhttpProxy=http://a 1\n";
        assert!(from_kioslaverc(t).is_none());
    }

    #[test]
    fn scutil() {
        let t = "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n  }\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n  HTTPSPort : 7891\n  HTTPSProxy : 127.0.0.1\n  SOCKSEnable : 0\n}\n";
        assert_eq!(
            from_scutil(t).unwrap().url.as_deref(),
            Some("http://127.0.0.1:7891")
        );
        let t =
            "<dictionary> {\n  SOCKSEnable : 1\n  SOCKSPort : 1080\n  SOCKSProxy : 198.51.100.1\n}\n";
        assert_eq!(
            from_scutil(t).unwrap().url.as_deref(),
            Some("socks5://198.51.100.1:1080")
        );
        let t = "<dictionary> {\n  HTTPEnable : 0\n}\n";
        assert!(from_scutil(t).is_none());
        let t = "<dictionary> {\n  ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://x/pac\n}\n";
        assert!(from_scutil(t).unwrap().url.is_none());
    }

    #[test]
    fn windows_lists() {
        assert_eq!(
            parse_windows_proxy_list("192.0.2.12:10808").as_deref(),
            Some("http://192.0.2.12:10808")
        );
        assert_eq!(
            parse_windows_proxy_list("http=a:1;https=b:2;socks=c:3").as_deref(),
            Some("http://b:2")
        );
        assert_eq!(
            parse_windows_proxy_list("http=a:1;socks=c:3").as_deref(),
            Some("http://a:1")
        );
        assert_eq!(
            parse_windows_proxy_list("socks=c:3").as_deref(),
            Some("socks5://c:3")
        );
        assert_eq!(parse_windows_proxy_list("DIRECT"), None);
        assert_eq!(
            parse_windows_proxy_list("p1:80 p2:81").as_deref(),
            Some("http://p1:80")
        );
        assert_eq!(parse_windows_proxy_list(""), None);
    }

    #[test]
    fn manual_validation_and_mask() {
        assert!(validate_manual_url("http://192.0.2.1:8080").is_ok());
        assert!(validate_manual_url("socks5://u:p@192.0.2.1:1080").is_ok());
        assert!(validate_manual_url("socks5h://[::1]:1080").is_ok());
        assert!(validate_manual_url("192.0.2.1:8080").is_err());
        assert!(validate_manual_url("http://192.0.2.1").is_err());
        assert!(validate_manual_url("http://:80").is_err());
        assert!(validate_manual_url("ftp://a:1").is_err());
        assert_eq!(
            validate_manual_url("https://192.0.2.1:8443").unwrap_err(),
            HTTPS_PROXY_HINT
        );
        assert!(validate_manual_url("HTTPS://192.0.2.1:8443").is_err());
        assert!(validate_manual_url("http://a:99999").is_err());
        assert_eq!(mask_url("socks5://u:secret@h:1"), "socks5://***@h:1");
        assert_eq!(mask_url("http://longusertoken@h:1"), "http://***@h:1");
        assert_eq!(mask_url("http://h:1"), "http://h:1");
    }

    #[test]
    fn effective_modes() {
        let mut c = ProxyConfig {
            mode: ProxyMode::None,
            ..Default::default()
        };
        assert_eq!(effective(&c).0, Effective::Direct);
        c.mode = ProxyMode::Manual;
        c.manual_url = "http://u:pw@h:3128".into();
        let (e, d) = effective(&c);
        assert_eq!(e, Effective::Url("http://u:pw@h:3128".into()));
        assert_eq!(d.url.as_deref(), Some("http://***@h:3128"));
    }
}
