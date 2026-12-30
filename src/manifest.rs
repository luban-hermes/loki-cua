//! 发布用：生成 `loki-plugin.json`（R14-12）、安装包名、`SHA256SUMS`。CI 经 `examples/release.rs` 调用。

use serde_json::{json, Value};

pub const PLUGIN_ID: &str = "loki-cua";
pub const PLATFORMS: &[&str] = &["windows-x64", "linux-x64", "macos-arm64"];

/// 标签 `v0.1.0-rc.1` → 版本 `0.1.0-rc.1`。
pub fn tag_to_version(tag: &str) -> Result<String, String> {
    let v = tag
        .strip_prefix('v')
        .ok_or_else(|| format!("标签要以 v 开头：{tag}"))?;
    let (core, pre) = match v.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (v, None),
    };
    let nums: Vec<&str> = core.split('.').collect();
    if nums.len() != 3
        || nums
            .iter()
            .any(|n| n.is_empty() || !n.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(format!("标签不是 vX.Y.Z[-预发布] 格式：{tag}"));
    }
    if let Some(p) = pre {
        if p.is_empty()
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            return Err(format!("预发布部分不合法：{tag}"));
        }
    }
    Ok(v.to_string())
}

/// 安装包名：`loki-cua-<标签>-<系统>-<架构>.<zip|tar.gz>`（Windows 用 zip）。
pub fn asset_name(tag: &str, platform: &str) -> String {
    let ext = if platform.starts_with("windows") {
        "zip"
    } else {
        "tar.gz"
    };
    format!("{PLUGIN_ID}-{tag}-{platform}.{ext}")
}

pub fn entry_for(platform: &str) -> &'static str {
    if platform.starts_with("windows") {
        "loki-cua.exe"
    } else {
        "loki-cua"
    }
}

/// 生成清单。端口用默认 18780（插件改端口后客户端读 runtime.json，见 R14-12）。
pub fn manifest(version: &str, port: u16) -> Value {
    let mut entry = serde_json::Map::new();
    for p in PLATFORMS {
        entry.insert((*p).to_string(), Value::String(entry_for(p).into()));
    }
    json!({
        "schema": 1,
        "id": PLUGIN_ID,
        "name": "Loki CUA",
        "version": version,
        "entry": entry,
        "args": ["serve"],
        "health_url": format!("http://127.0.0.1:{port}/healthz"),
        "shutdown_url": format!("http://127.0.0.1:{port}/shutdown"),
        "settings_url": format!("http://127.0.0.1:{port}/settings"),
    })
}

fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    (2..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn valid_entry_path(p: &str) -> bool {
    if p.is_empty() || p.starts_with('/') || p.starts_with('\\') {
        return false;
    }
    let bytes = p.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return false;
    }
    !p.split(|c| c == '/' || c == '\\').any(|seg| seg == "..")
}

/// 按 R14-12 校验清单，返回第一处错误。
pub fn validate(m: &Value) -> Result<(), String> {
    if m.get("schema").and_then(Value::as_i64) != Some(1) {
        return Err("schema 只认 1".into());
    }
    let id = m.get("id").and_then(Value::as_str).ok_or("缺少 id")?;
    if !valid_id(id) {
        return Err(format!("id 不符合 ^[a-z][a-z0-9-]{{1,39}}$：{id}"));
    }
    for k in ["name", "version"] {
        if m.get(k)
            .and_then(Value::as_str)
            .map(str::is_empty)
            .unwrap_or(true)
        {
            return Err(format!("缺少 {k}"));
        }
    }
    let entry = m
        .get("entry")
        .and_then(Value::as_object)
        .ok_or("缺少 entry")?;
    if entry.is_empty() {
        return Err("entry 至少一个键".into());
    }
    for (k, v) in entry {
        if !PLATFORMS.contains(&k.as_str()) {
            return Err(format!("entry 的系统-架构不认：{k}"));
        }
        let p = v.as_str().ok_or(format!("entry.{k} 要是字符串"))?;
        if !valid_entry_path(p) {
            return Err(format!("entry.{k} 路径不合法：{p}"));
        }
    }
    if let Some(a) = m.get("args") {
        if !a
            .as_array()
            .map(|x| x.iter().all(Value::is_string))
            .unwrap_or(false)
        {
            return Err("args 要是字符串数组".into());
        }
    }
    for k in ["health_url", "shutdown_url", "settings_url"] {
        let u = m
            .get(k)
            .and_then(Value::as_str)
            .ok_or(format!("缺少 {k}"))?;
        if !u.starts_with("http://127.0.0.1:") {
            return Err(format!("{k} 只许 http://127.0.0.1: 开头"));
        }
    }
    Ok(())
}

/// `SHA256SUMS` 内容（与 `sha256sum` 输出一致：`<hex>  <文件名>`）。
pub fn sha256sums(entries: &[(String, String)]) -> String {
    let mut v: Vec<&(String, String)> = entries.iter().collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v.iter()
        .map(|(name, hex)| format!("{hex}  {name}\n"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags() {
        assert_eq!(tag_to_version("v0.1.0").unwrap(), "0.1.0");
        assert_eq!(tag_to_version("v0.1.0-rc.1").unwrap(), "0.1.0-rc.1");
        assert!(tag_to_version("0.1.0").is_err());
        assert!(tag_to_version("v0.1").is_err());
        assert!(tag_to_version("v0.1.x").is_err());
        assert!(tag_to_version("v0.1.0-").is_err());
        assert!(tag_to_version("v0.1.0-rc/1").is_err());
    }

    #[test]
    fn asset_names_match_r14() {
        assert_eq!(
            asset_name("v0.1.0-rc.1", "windows-x64"),
            "loki-cua-v0.1.0-rc.1-windows-x64.zip"
        );
        assert_eq!(
            asset_name("v0.1.0-rc.1", "linux-x64"),
            "loki-cua-v0.1.0-rc.1-linux-x64.tar.gz"
        );
        assert_eq!(
            asset_name("v0.1.0-rc.1", "macos-arm64"),
            "loki-cua-v0.1.0-rc.1-macos-arm64.tar.gz"
        );
    }

    #[test]
    fn generated_manifest_is_valid() {
        let m = manifest("0.1.0-rc.1", 18780);
        validate(&m).unwrap();
        assert_eq!(m["version"], "0.1.0-rc.1");
        assert_eq!(m["id"], "loki-cua");
        assert_eq!(m["entry"]["windows-x64"], "loki-cua.exe");
        assert_eq!(m["entry"]["linux-x64"], "loki-cua");
        assert_eq!(m["entry"]["macos-arm64"], "loki-cua");
        assert_eq!(m["args"], json!(["serve"]));
        assert_eq!(m["health_url"], "http://127.0.0.1:18780/healthz");
        assert_eq!(m["shutdown_url"], "http://127.0.0.1:18780/shutdown");
        assert_eq!(m["settings_url"], "http://127.0.0.1:18780/settings");
    }

    #[test]
    fn validation_catches_errors() {
        let ok = manifest("0.1.0", 18780);
        let with = |k: &str, v: Value| {
            let mut m = ok.clone();
            m[k] = v;
            validate(&m)
        };
        assert!(with("schema", json!(2)).is_err());
        assert!(with("id", json!("Loki")).is_err());
        assert!(with("id", json!("a")).is_err());
        assert!(with("id", json!(format!("a{}", "b".repeat(40)))).is_err());
        assert!(with("id", json!(format!("a{}", "b".repeat(39)))).is_ok());
        assert!(with("entry", json!({})).is_err());
        assert!(with("entry", json!({"linux-x64": "../x"})).is_err());
        assert!(with("entry", json!({"linux-x64": "a/../../x"})).is_err());
        assert!(with("entry", json!({"linux-x64": "/usr/bin/x"})).is_err());
        assert!(with("entry", json!({"windows-x64": "C:\\x.exe"})).is_err());
        assert!(with("entry", json!({"linux-arm64": "x"})).is_err());
        assert!(with("entry", json!({"linux-x64": "bin/loki-cua"})).is_ok());
        assert!(with("health_url", json!("http://localhost:18780/healthz")).is_err());
        assert!(with("shutdown_url", json!("https://127.0.0.1:18780/shutdown")).is_err());
        assert!(with("settings_url", json!("http://0.0.0.0:18780/settings")).is_err());
        assert!(with("args", json!([1])).is_err());
    }

    #[test]
    fn sums_format() {
        let s = sha256sums(&[
            ("loki-plugin.json".into(), "b".repeat(64)),
            ("loki-cua-v1.0.0-linux-x64.tar.gz".into(), "a".repeat(64)),
        ]);
        assert_eq!(
            s,
            format!(
                "{}  loki-cua-v1.0.0-linux-x64.tar.gz\n{}  loki-plugin.json\n",
                "a".repeat(64),
                "b".repeat(64)
            )
        );
    }

    #[test]
    fn cargo_version_is_a_valid_tag_version() {
        assert_eq!(
            tag_to_version(&format!("v{}", crate::VERSION)).unwrap(),
            crate::VERSION
        );
    }
}
