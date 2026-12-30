//! 审计（R14-18）：每个到达 `/mcp` 的请求记一行 JSON 到 `audit/YYYY-MM-DD.jsonl`（本机时区）。
//! 写失败不阻断请求，只记日志。

use chrono::{DateTime, Datelike, Local, NaiveDate};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;

/// 字符串超过这么多字（按字符计）就截断。
pub const MAX_STR_CHARS: usize = 200;
/// 设置页最多显示的条数。
pub const RECENT_LIMIT: usize = 500;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AuditRecord {
    pub time: String,
    pub ip: String,
    pub token: String,
    pub method: String,
    pub tool: String,
    pub args: Value,
    pub result: String,
    pub duration_ms: u64,
    /// 返回内容的大小（字节）。截图等不存原图，只记大小。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_bytes: Option<u64>,
}

/// 截断参数：字符串 > 200 字截成前 200 字并加 `…(原长 N)`；
/// 图片 / 二进制（MCP `image`、`audio`、`blob`，或 `data:` URL）只记大小。
pub fn sanitize_args(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(sanitize_str(s)),
        Value::Array(a) => Value::Array(a.iter().map(sanitize_args).collect()),
        Value::Object(o) => {
            let kind = o.get("type").and_then(Value::as_str).unwrap_or("");
            let binary_object = matches!(kind, "image" | "audio") || o.contains_key("blob");
            let mut out = Map::new();
            for (k, val) in o {
                let is_binary_field = binary_object && (k == "data" || k == "blob");
                match (is_binary_field, val) {
                    (true, Value::String(s)) => {
                        out.insert(
                            k.clone(),
                            Value::String(binary_marker(base64_decoded_len(s))),
                        );
                    }
                    _ => {
                        out.insert(k.clone(), sanitize_args(val));
                    }
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn sanitize_str(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("data:") {
        if let Some(idx) = rest.find(";base64,") {
            return binary_marker(base64_decoded_len(&rest[idx + 8..]));
        }
    }
    let n = s.chars().count();
    if n > MAX_STR_CHARS {
        let head: String = s.chars().take(MAX_STR_CHARS).collect();
        format!("{head}…(原长 {n})")
    } else {
        s.to_string()
    }
}

fn binary_marker(bytes: usize) -> String {
    format!("<二进制 {bytes} 字节>")
}

/// base64 文本解码后的字节数（不实际解码）。
pub fn base64_decoded_len(s: &str) -> usize {
    let t = s.trim();
    let pad = t.chars().rev().take_while(|&c| c == '=').count();
    let len = t.len() - pad;
    len * 3 / 4
}

/// 审计写入与查询。
pub struct Audit {
    dir: PathBuf,
    retention_days: AtomicU32,
    lock: Mutex<()>,
}

impl Audit {
    pub fn new(dir: impl Into<PathBuf>, retention_days: u32) -> Self {
        Self {
            dir: dir.into(),
            retention_days: AtomicU32::new(retention_days),
            lock: Mutex::new(()),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn set_retention(&self, days: u32) {
        self.retention_days.store(days, Ordering::Relaxed);
    }

    pub fn retention(&self) -> u32 {
        self.retention_days.load(Ordering::Relaxed)
    }

    pub fn file_for(&self, date: NaiveDate) -> PathBuf {
        self.dir.join(format!("{}.jsonl", date.format("%Y-%m-%d")))
    }

    /// 写一行；失败只记日志，返回是否写成功。
    pub fn write(&self, rec: &AuditRecord) -> bool {
        let date = DateTime::parse_from_rfc3339(&rec.time)
            .map(|t| t.with_timezone(&Local).date_naive())
            .unwrap_or_else(|_| Local::now().date_naive());
        let path = self.file_for(date);
        let res = (|| -> std::io::Result<()> {
            let mut line = serde_json::to_vec(rec).map_err(std::io::Error::other)?;
            line.push(b'\n');
            let _g = self.lock.lock().unwrap_or_else(|e| e.into_inner());
            std::fs::create_dir_all(&self.dir)?;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)?;
            f.write_all(&line)
        })();
        match res {
            Ok(()) => true,
            Err(e) => {
                crate::log_warn!("写审计失败（不影响请求）：{}：{e}", path.display());
                false
            }
        }
    }

    /// 删除超过保留天数的文件：保留今天在内的最近 N 天。返回删除的文件名。
    pub fn cleanup(&self, today: NaiveDate) -> Vec<String> {
        let keep = self.retention() as i64;
        let oldest_kept = today - chrono::Duration::days(keep - 1);
        let mut removed = Vec::new();
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return removed;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".jsonl") else {
                continue;
            };
            let Ok(d) = NaiveDate::parse_from_str(stem, "%Y-%m-%d") else {
                continue;
            };
            if d < oldest_kept {
                if std::fs::remove_file(e.path()).is_ok() {
                    removed.push(name);
                }
            }
        }
        removed.sort();
        removed
    }

    /// 最近的审计（新的在前），按 IP、令牌名、工具筛选（包含匹配），最多 `limit` 条。
    pub fn recent(&self, filter: &AuditFilter, limit: usize) -> Vec<Value> {
        let mut files: Vec<(NaiveDate, PathBuf)> = std::fs::read_dir(&self.dir)
            .map(|rd| {
                rd.flatten()
                    .filter_map(|e| {
                        let name = e.file_name().to_string_lossy().to_string();
                        let stem = name.strip_suffix(".jsonl")?.to_string();
                        NaiveDate::parse_from_str(&stem, "%Y-%m-%d")
                            .ok()
                            .map(|d| (d, e.path()))
                    })
                    .collect()
            })
            .unwrap_or_default();
        files.sort_by(|a, b| b.0.cmp(&a.0));
        let mut out = Vec::new();
        for (_, path) in files {
            let Ok(f) = std::fs::File::open(&path) else {
                continue;
            };
            let mut lines: Vec<Value> = std::io::BufReader::new(f)
                .lines()
                .map_while(Result::ok)
                .filter_map(|l| serde_json::from_str::<Value>(&l).ok())
                .filter(|v| filter.matches(v))
                .collect();
            lines.reverse();
            for v in lines {
                out.push(v);
                if out.len() >= limit {
                    return out;
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct AuditFilter {
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub tool: String,
}

impl AuditFilter {
    pub fn matches(&self, v: &Value) -> bool {
        let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        (self.ip.is_empty() || field("ip").contains(self.ip.trim()))
            && (self.token.is_empty() || field("token").contains(self.token.trim()))
            && (self.tool.is_empty() || field("tool").contains(self.tool.trim()))
    }
}

/// 距下一个本机零点的时长（用于零点清理）。
pub fn until_next_midnight(now: DateTime<Local>) -> std::time::Duration {
    let tomorrow = now.date_naive().succ_opt().unwrap_or(now.date_naive());
    let next = tomorrow
        .and_hms_opt(0, 0, 5)
        .and_then(|t| t.and_local_timezone(Local).earliest())
        .unwrap_or(now + chrono::Duration::hours(24));
    let d = (next - now).num_milliseconds().max(1000) as u64;
    let _ = now.year();
    std::time::Duration::from_millis(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn short_strings_kept() {
        let v = json!({"text": "你好", "n": 3, "ok": true, "list": ["a", null]});
        assert_eq!(sanitize_args(&v), v);
    }

    #[test]
    fn exactly_200_kept_201_truncated() {
        let s200 = "字".repeat(200);
        assert_eq!(sanitize_args(&json!(s200)), json!(s200));
        let s201 = "字".repeat(201);
        let out = sanitize_args(&json!({"text": s201}));
        let t = out["text"].as_str().unwrap();
        assert_eq!(t, format!("{}…(原长 201)", "字".repeat(200)));
    }

    #[test]
    fn nested_truncation_and_keys_recorded() {
        let long = "a".repeat(1000);
        let v = json!({"keys": ["ctrl", "alt"], "steps": [{"text": long}]});
        let out = sanitize_args(&v);
        assert_eq!(out["keys"], json!(["ctrl", "alt"]));
        let t = out["steps"][0]["text"].as_str().unwrap();
        assert!(t.starts_with(&"a".repeat(200)));
        assert!(t.ends_with("…(原长 1000)"));
        assert_eq!(t.chars().count(), 200 + "…(原长 1000)".chars().count());
    }

    #[test]
    fn images_only_size() {
        let b64 = "QUJDRA=="; // "ABCD"
        let v = json!({"type": "image", "mimeType": "image/png", "data": b64});
        let out = sanitize_args(&v);
        assert_eq!(out["data"], json!("<二进制 4 字节>"));
        assert_eq!(out["mimeType"], json!("image/png"));
        let v = json!({"file": "data:image/png;base64,QUJDREVG"});
        assert_eq!(sanitize_args(&v)["file"], json!("<二进制 6 字节>"));
        let v = json!({"resource": {"uri": "x", "blob": "QUJD"}});
        assert_eq!(
            sanitize_args(&v)["resource"]["blob"],
            json!("<二进制 3 字节>")
        );
    }

    #[test]
    fn base64_len() {
        assert_eq!(base64_decoded_len(""), 0);
        assert_eq!(base64_decoded_len("QQ=="), 1);
        assert_eq!(base64_decoded_len("QUI="), 2);
        assert_eq!(base64_decoded_len("QUJD"), 3);
    }

    fn rec(time: &str, ip: &str, token: &str, tool: &str) -> AuditRecord {
        AuditRecord {
            time: time.into(),
            ip: ip.into(),
            token: token.into(),
            method: "tools/call".into(),
            tool: tool.into(),
            args: json!({}),
            result: "ok".into(),
            duration_ms: 1,
            result_bytes: None,
        }
    }

    #[test]
    fn write_recent_filter() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path().join("audit"), 30);
        let now = Local::now();
        let yday = (now - chrono::Duration::days(1)).to_rfc3339();
        assert!(a.write(&rec(&yday, "10.0.0.1", "默认", "desktop_click")));
        assert!(a.write(&rec(
            &now.to_rfc3339(),
            "10.0.0.2",
            "同事",
            "desktop_screenshot"
        )));
        assert!(a.write(&rec(&now.to_rfc3339(), "10.0.0.1", "", "")));
        let all = a.recent(&AuditFilter::default(), 500);
        assert_eq!(all.len(), 3);
        // 新的在前
        assert_eq!(all[0]["token"], json!(""));
        assert_eq!(all[2]["tool"], json!("desktop_click"));
        let f = AuditFilter {
            ip: "10.0.0.1".into(),
            ..Default::default()
        };
        assert_eq!(a.recent(&f, 500).len(), 2);
        let f = AuditFilter {
            token: "同事".into(),
            ..Default::default()
        };
        assert_eq!(a.recent(&f, 500).len(), 1);
        let f = AuditFilter {
            tool: "screenshot".into(),
            ..Default::default()
        };
        assert_eq!(a.recent(&f, 500).len(), 1);
        assert_eq!(a.recent(&AuditFilter::default(), 2).len(), 2);
        // 文件名按本机日期
        assert!(a.file_for(now.date_naive()).exists());
        let line = std::fs::read_to_string(a.file_for(now.date_naive())).unwrap();
        assert_eq!(line.lines().count(), 2);
        let v: Value = serde_json::from_str(line.lines().next().unwrap()).unwrap();
        for k in [
            "time",
            "ip",
            "token",
            "method",
            "tool",
            "args",
            "result",
            "duration_ms",
        ] {
            assert!(v.get(k).is_some(), "缺字段 {k}");
        }
    }

    #[test]
    fn write_failure_does_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        // 用一个文件占住审计目录位置，写入必然失败
        let blocker = dir.path().join("audit");
        std::fs::write(&blocker, b"x").unwrap();
        let a = Audit::new(&blocker, 30);
        assert!(!a.write(&rec(&Local::now().to_rfc3339(), "1.1.1.1", "", "")));
    }

    #[test]
    fn cleanup_keeps_retention_days() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path(), 30);
        let today = NaiveDate::from_ymd_opt(2026, 12, 30).unwrap();
        for back in [0i64, 1, 29, 30, 31, 100] {
            let d = today - chrono::Duration::days(back);
            std::fs::write(a.file_for(d), b"{}\n").unwrap();
        }
        std::fs::write(dir.path().join("notes.txt"), b"x").unwrap();
        let removed = a.cleanup(today);
        assert_eq!(
            removed,
            vec!["2026-09-21.jsonl", "2026-11-29.jsonl", "2026-11-30.jsonl"]
        );
        assert!(a.file_for(today - chrono::Duration::days(29)).exists());
        assert!(dir.path().join("notes.txt").exists());
        a.set_retention(1);
        let removed = a.cleanup(today);
        assert_eq!(removed, vec!["2026-12-01.jsonl", "2026-12-29.jsonl"]);
        assert!(a.file_for(today).exists());
    }

    #[test]
    fn midnight_delay_positive() {
        let d = until_next_midnight(Local::now());
        assert!(d.as_secs() <= 25 * 3600 && d.as_millis() >= 1000);
    }
}
