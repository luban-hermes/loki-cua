//! 审计（R14-18）：每个到达 `/mcp` 的请求记一行 JSON 到 `audit/YYYY-MM-DD.jsonl`（本机时区）。
//! 写失败不阻断请求，只记日志。
//!
//! 当天文件写到 [`DAILY_CAP_BYTES`] 后不再逐条记录，只在文件末尾保留一行
//! `result=audit_capped`「已达上限，丢弃 N 行」，N 随丢弃就地更新；次日换新文件后恢复（#1990，R14-18 的例外）。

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
/// 每行审计（JSON，不含换行）的总长度上限（字节）。超出时 `args` 整段换成 `…(原长 N)`。
pub const MAX_LINE_BYTES: usize = 4096;
/// 读审计（设置页列表）时每个文件最多从末尾往前读这么多字节。
pub const RECENT_SCAN_BYTES_PER_FILE: u64 = 8 * 1024 * 1024;
/// 读审计时所有文件合计最多读这么多字节。
pub const RECENT_SCAN_BYTES_TOTAL: u64 = 64 * 1024 * 1024;
/// 读审计时跳过超过这个长度的行（旧版本可能写过超长行）。
const MAX_READ_LINE_BYTES: usize = 64 * 1024;
/// 当天审计文件的大小上限（字节，200 MB）。达到后只保留一行「已达上限，丢弃 N 行」（#1990）。
pub const DAILY_CAP_BYTES: u64 = 200 * 1024 * 1024;
/// 「已达上限」那一行的审计结果。
pub const RESULT_CAPPED: &str = "audit_capped";
/// 「已达上限」那一行补空格到这个固定长度（不含换行），N 变大时原地覆盖，不用截断文件。
const CAP_LINE_WIDTH: usize = 384;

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
    /// 只有「已达上限」那一行（`result=audit_capped`）有：当天已丢弃的行数（#1990）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped: Option<u64>,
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

/// 字符串按 200 字规则截断（`data:` URL 只记大小）。
pub fn sanitize_str(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("data:") {
        if let Some(idx) = rest.find(";base64,") {
            return binary_marker(base64_decoded_len(&rest[idx + 8..]));
        }
    }
    cut_chars(s, MAX_STR_CHARS)
}

/// 截到 `max` 字（按字符计），超出加 `…(原长 N)`。
fn cut_chars(s: &str, max: usize) -> String {
    let n = s.chars().count();
    if n > max {
        let head: String = s.chars().take(max).collect();
        format!("{head}…(原长 {n})")
    } else {
        s.to_string()
    }
}

impl AuditRecord {
    /// 写盘前的统一限长：`method`、`tool`、`token`、`result`、`ip` 按 200 字截断；
    /// 整行超过 [`MAX_LINE_BYTES`] 时 `args` 整段换成 `…(原长 N)`（N 为 args 序列化后的字节数）；
    /// 仍超出（比如字段里全是要转义的控制字符）就把文本字段再截短，保证不超过上限。
    pub fn bounded(mut self) -> Self {
        for s in [
            &mut self.method,
            &mut self.tool,
            &mut self.token,
            &mut self.result,
            &mut self.ip,
            &mut self.time,
        ] {
            *s = cut_chars(s, MAX_STR_CHARS);
        }
        let len = |r: &AuditRecord| serde_json::to_vec(r).map(|v| v.len()).unwrap_or(usize::MAX);
        if len(&self) <= MAX_LINE_BYTES {
            return self;
        }
        let args_len = serde_json::to_vec(&self.args).map(|v| v.len()).unwrap_or(0);
        self.args = Value::String(format!("…(原长 {args_len})"));
        let mut max = 64;
        while len(&self) > MAX_LINE_BYTES && max > 0 {
            for s in [
                &mut self.method,
                &mut self.tool,
                &mut self.token,
                &mut self.result,
                &mut self.ip,
                &mut self.time,
            ] {
                *s = s.chars().take(max).collect();
            }
            max /= 2;
        }
        self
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
    day_cap: u64,
    /// 写入锁，同时记着当天文件的大小和丢弃情况。
    cap: Mutex<CapState>,
}

/// 当天文件的写入状态（换日或启动后第一次写时从文件读出）。
#[derive(Default)]
struct CapState {
    date: Option<NaiveDate>,
    size: u64,
    dropped: u64,
    /// 「已达上限」那一行在文件里的起始位置；`None` = 还没达到上限。
    capped_at: Option<u64>,
    capped_time: String,
}

impl Audit {
    pub fn new(dir: impl Into<PathBuf>, retention_days: u32) -> Self {
        Self::with_day_cap(dir, retention_days, DAILY_CAP_BYTES)
    }

    /// 同 [`Audit::new`]，当天文件上限改为 `day_cap` 字节（测试用）。
    pub fn with_day_cap(dir: impl Into<PathBuf>, retention_days: u32, day_cap: u64) -> Self {
        Self {
            dir: dir.into(),
            retention_days: AtomicU32::new(retention_days),
            day_cap,
            cap: Mutex::new(CapState::default()),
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

    /// 写一行；失败只记日志，返回是否写成功。当天文件已达上限时不写这一行，只更新「已达上限，丢弃 N 行」，返回 false。
    pub fn write(&self, rec: &AuditRecord) -> bool {
        let rec = &rec.clone().bounded();
        let date = DateTime::parse_from_rfc3339(&rec.time)
            .map(|t| t.with_timezone(&Local).date_naive())
            .unwrap_or_else(|_| Local::now().date_naive());
        let path = self.file_for(date);
        let mut st = self.cap.lock().unwrap_or_else(|e| e.into_inner());
        let res = (|| -> std::io::Result<bool> {
            let mut line = serde_json::to_vec(rec).map_err(std::io::Error::other)?;
            line.push(b'\n');
            std::fs::create_dir_all(&self.dir)?;
            if st.date != Some(date) {
                *st = load_cap_state(&path, date)?;
            }
            if st.capped_at.is_none() && st.size + line.len() as u64 <= self.day_cap {
                let mut f = crate::paths::open_private_append(&path)?;
                f.write_all(&line)?;
                st.size += line.len() as u64;
                return Ok(true);
            }
            if st.dropped == 0 {
                st.capped_time = rec.time.clone();
                crate::log_warn!(
                    "当天审计文件已达上限 {} 字节，之后的请求不再逐条记录：{}",
                    self.day_cap,
                    path.display()
                );
            }
            st.dropped += 1;
            write_cap_line(&path, &mut st, self.day_cap)?;
            Ok(false)
        })();
        match res {
            Ok(written) => written,
            Err(e) => {
                // 下次重新从文件读大小，免得记错
                st.date = None;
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
            if d < oldest_kept && std::fs::remove_file(e.path()).is_ok() {
                removed.push(name);
            }
        }
        removed.sort();
        removed
    }

    /// 最近的审计（新的在前），按 IP、令牌名、工具筛选（包含匹配），最多 `limit` 条。
    ///
    /// 不把文件整份读进内存：每个文件只从末尾往前读 [`RECENT_SCAN_BYTES_PER_FILE`]，
    /// 所有文件合计最多读 [`RECENT_SCAN_BYTES_TOTAL`]，内存里最多留 `limit` 条；超长行跳过。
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
        files.sort_by_key(|f| std::cmp::Reverse(f.0));
        let mut out = Vec::new();
        let mut budget = RECENT_SCAN_BYTES_TOTAL;
        for (_, path) in files {
            if out.len() >= limit || budget == 0 {
                break;
            }
            let want = limit - out.len();
            let scan = budget.min(RECENT_SCAN_BYTES_PER_FILE);
            let Ok((lines, read)) = tail_matching(&path, filter, want, scan) else {
                continue;
            };
            budget = budget.saturating_sub(read);
            out.extend(lines);
        }
        out
    }
}

/// 「已达上限」那一行的内容。
fn cap_record(st: &CapState, day_cap: u64) -> AuditRecord {
    AuditRecord {
        time: st.capped_time.clone(),
        ip: String::new(),
        token: String::new(),
        method: String::new(),
        tool: String::new(),
        args: Value::String(format!(
            "已达上限（当天审计 {}），丢弃 {} 行",
            cap_text(day_cap),
            st.dropped
        )),
        result: RESULT_CAPPED.into(),
        duration_ms: 0,
        result_bytes: None,
        dropped: Some(st.dropped),
    }
}

/// 上限的显示：整 MB 写「200 MB」，否则写字节数。
fn cap_text(day_cap: u64) -> String {
    const MB: u64 = 1024 * 1024;
    if day_cap >= MB && day_cap.is_multiple_of(MB) {
        format!("{} MB", day_cap / MB)
    } else {
        format!("{day_cap} 字节")
    }
}

/// 写或原地更新「已达上限」那一行（补空格到固定长度，N 变大不用截断文件）。
fn write_cap_line(path: &Path, st: &mut CapState, day_cap: u64) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom};
    let mut line = serde_json::to_vec(&cap_record(st, day_cap)).map_err(std::io::Error::other)?;
    if line.len() < CAP_LINE_WIDTH {
        line.resize(CAP_LINE_WIDTH, b' ');
    }
    line.push(b'\n');
    match st.capped_at {
        Some(at) => {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true);
            let mut f = opts.open(path)?;
            f.seek(SeekFrom::Start(at))?;
            f.write_all(&line)?;
            st.size = st.size.max(at + line.len() as u64);
        }
        None => {
            let mut f = crate::paths::open_private_append(path)?;
            f.write_all(&line)?;
            st.capped_at = Some(st.size);
            st.size += line.len() as u64;
        }
    }
    Ok(())
}

/// 换日或启动后第一次写：读当天文件的大小；文件末行是「已达上限」时接着它的计数。
fn load_cap_state(path: &Path, date: NaiveDate) -> std::io::Result<CapState> {
    let mut st = CapState {
        date: Some(date),
        ..Default::default()
    };
    let size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(st),
        Err(e) => return Err(e),
    };
    st.size = size;
    let (tail, _) = read_tail(path, (CAP_LINE_WIDTH as u64 + 1) * 2)?;
    let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
    let last = match body.iter().rposition(|&b| b == b'\n') {
        Some(i) => &body[i + 1..],
        None => body,
    };
    if let Ok(r) = serde_json::from_slice::<AuditRecord>(last) {
        if r.result == RESULT_CAPPED && tail.ends_with(b"\n") {
            st.dropped = r.dropped.unwrap_or(0);
            st.capped_time = r.time;
            st.capped_at = Some(size - last.len() as u64 - 1);
        }
    }
    Ok(st)
}

/// 读文件最后 `max` 字节（从完整的一行开始）。返回（内容，文件原大小）。
pub fn read_tail(path: &Path, max: u64) -> std::io::Result<(Vec<u8>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let size = f.metadata()?.len();
    let start = size.saturating_sub(max);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((size - start) as usize);
    f.take(size - start).read_to_end(&mut buf)?;
    if start > 0 {
        let cut = buf
            .iter()
            .position(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(buf.len());
        buf.drain(..cut);
    }
    Ok((buf, size))
}

/// 读文件最后 `scan` 字节里匹配的行，保留最后 `want` 条（新的在前）。返回（行，读了多少字节）。
fn tail_matching(
    path: &Path,
    filter: &AuditFilter,
    want: usize,
    scan: u64,
) -> std::io::Result<(Vec<Value>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let size = f.metadata()?.len();
    let start = size.saturating_sub(scan);
    f.seek(SeekFrom::Start(start))?;
    let mut r = std::io::BufReader::new(f.take(size - start));
    let mut keep: std::collections::VecDeque<Value> = std::collections::VecDeque::new();
    let mut buf = Vec::new();
    let mut first = start > 0; // 从中间开始时第一行不完整，丢掉
    loop {
        buf.clear();
        let n = read_line_capped(&mut r, &mut buf, MAX_READ_LINE_BYTES)?;
        if n == 0 {
            break;
        }
        if std::mem::take(&mut first) || buf.len() > MAX_READ_LINE_BYTES {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&buf) else {
            continue;
        };
        if filter.matches(&v) {
            if keep.len() == want {
                keep.pop_front();
            }
            keep.push_back(v);
        }
    }
    Ok((keep.into_iter().rev().collect(), size - start))
}

/// 读一行（不含换行）。超过 `cap` 的部分不放进 `buf`（`buf.len()` 会等于 `cap + 1` 作为超长标记）。
/// 返回读掉的字节数（0 = 文件结束）。
fn read_line_capped(r: &mut impl BufRead, buf: &mut Vec<u8>, cap: usize) -> std::io::Result<usize> {
    let mut total = 0;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            return Ok(total);
        }
        let (chunk, done) = match avail.iter().position(|&b| b == b'\n') {
            Some(i) => (&avail[..i], Some(i + 1)),
            None => (avail, None),
        };
        if buf.len() <= cap {
            let room = cap + 1 - buf.len();
            buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        }
        let used = done.unwrap_or(avail.len());
        r.consume(used);
        total += used;
        if done.is_some() {
            return Ok(total);
        }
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
            dropped: None,
        }
    }

    #[test]
    fn write_recent_filter() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path().join("audit"), 30);
        let now = Local::now();
        let yday = (now - chrono::Duration::days(1)).to_rfc3339();
        assert!(a.write(&rec(&yday, "192.0.2.1", "默认", "desktop_click")));
        assert!(a.write(&rec(
            &now.to_rfc3339(),
            "192.0.2.2",
            "同事",
            "desktop_screenshot"
        )));
        assert!(a.write(&rec(&now.to_rfc3339(), "192.0.2.1", "", "")));
        let all = a.recent(&AuditFilter::default(), 500);
        assert_eq!(all.len(), 3);
        // 新的在前
        assert_eq!(all[0]["token"], json!(""));
        assert_eq!(all[2]["tool"], json!("desktop_click"));
        let f = AuditFilter {
            ip: "192.0.2.1".into(),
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
    fn bounded_line_length() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path(), 30);
        let mut r = rec(
            &Local::now().to_rfc3339(),
            "192.0.2.1",
            "",
            &"t".repeat(5000),
        );
        r.method = "m".repeat(100_000);
        r.args = json!(vec!["ab"; 50_000]);
        assert!(a.write(&r));
        let text = std::fs::read_to_string(a.file_for(Local::now().date_naive())).unwrap();
        let line = text.lines().next().unwrap();
        assert!(line.len() <= MAX_LINE_BYTES, "审计行 {} 字节", line.len());
        let v: Value = serde_json::from_str(line).unwrap();
        assert!(v["tool"].as_str().unwrap().ends_with("…(原长 5000)"));
        assert!(v["method"].as_str().unwrap().ends_with("…(原长 100000)"));
        assert!(v["args"].as_str().unwrap().starts_with("…(原长 "));
        // 全是要转义的控制字符时也不超
        let mut r = rec(
            &Local::now().to_rfc3339(),
            "192.0.2.1",
            "",
            &"\u{1}".repeat(300),
        );
        r.method = "\u{2}".repeat(300);
        r.result = "\u{3}".repeat(300);
        let b = serde_json::to_vec(&r.bounded()).unwrap();
        assert!(b.len() <= MAX_LINE_BYTES, "{}", b.len());
    }

    #[test]
    fn recent_bounded_and_skips_long_lines() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path(), 30);
        let today = Local::now().date_naive();
        let mut text = String::new();
        // 旧版本写的超长行跳过
        text.push_str(&format!(
            "{{\"ip\":\"{}\"}}\n",
            "x".repeat(MAX_READ_LINE_BYTES + 10)
        ));
        for i in 0..2000 {
            text.push_str(&format!("{{\"ip\":\"192.0.2.1\",\"tool\":\"t{i}\"}}\n"));
        }
        std::fs::write(a.file_for(today), text).unwrap();
        let got = a.recent(&AuditFilter::default(), 10);
        assert_eq!(got.len(), 10);
        assert_eq!(got[0]["tool"], json!("t1999"));
        assert_eq!(got[9]["tool"], json!("t1990"));
        let all = a.recent(&AuditFilter::default(), 5000);
        assert_eq!(all.len(), 2000);
        // 从中间开始读时丢掉不完整的第一行
        let (v, read) =
            tail_matching(&a.file_for(today), &AuditFilter::default(), 5000, 1000).unwrap();
        assert_eq!(read, 1000);
        assert!(!v.is_empty() && v.len() < 40);
        assert_eq!(v[0]["tool"], json!("t1999"));
    }

    #[test]
    fn read_tail_starts_at_line() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.jsonl");
        std::fs::write(&p, b"aaaa\nbbbb\ncccc\n").unwrap();
        assert_eq!(
            read_tail(&p, 100).unwrap(),
            (b"aaaa\nbbbb\ncccc\n".to_vec(), 15)
        );
        assert_eq!(read_tail(&p, 7).unwrap(), (b"cccc\n".to_vec(), 15));
        assert_eq!(read_tail(&p, 10).unwrap(), (b"cccc\n".to_vec(), 15));
        assert_eq!(read_tail(&p, 11).unwrap(), (b"bbbb\ncccc\n".to_vec(), 15));
    }

    #[cfg(unix)]
    #[test]
    fn audit_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::new(dir.path().join("audit"), 30);
        assert!(a.write(&rec(&Local::now().to_rfc3339(), "192.0.2.1", "", "")));
        let m = std::fs::metadata(a.file_for(Local::now().date_naive()))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }

    #[test]
    fn midnight_delay_positive() {
        let d = until_next_midnight(Local::now());
        assert!(d.as_secs() <= 25 * 3600 && d.as_millis() >= 1000);
    }

    /// #1990：当天文件到上限后只留一行「已达上限，丢弃 N 行」，N 原地更新；重启接着计数；次日恢复。
    #[test]
    fn daily_cap_keeps_one_summary_line() {
        let dir = tempfile::tempdir().unwrap();
        let cap = 2000u64;
        let a = Audit::with_day_cap(dir.path(), 30, cap);
        let t = |s: u32| format!("2026-12-30T10:00:{:02}+00:00", s % 60);
        let mut written = 0;
        for i in 0..40 {
            if a.write(&rec(&t(i), "192.0.2.7", "", "desktop_click")) {
                written += 1;
            }
        }
        assert!(written > 0 && written < 40, "{written}");
        let date = DateTime::parse_from_rfc3339(&t(0))
            .unwrap()
            .with_timezone(&Local)
            .date_naive();
        let path = a.file_for(date);
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), written + 1);
        // 正常行合计不超过上限
        let normal: usize = lines[..written].iter().map(|l| l.len() + 1).sum();
        assert!(normal as u64 <= cap, "{normal}");
        let last: AuditRecord = serde_json::from_str(lines[written]).unwrap();
        assert_eq!(last.result, RESULT_CAPPED);
        assert_eq!(last.dropped, Some(40 - written as u64));
        assert_eq!(
            last.args,
            json!(format!(
                "已达上限（当天审计 2000 字节），丢弃 {} 行",
                40 - written
            ))
        );
        assert_eq!(last.time, t(written as u32));
        assert_eq!(lines[written].len(), CAP_LINE_WIDTH);
        // 设置页列表：最新一条就是「已达上限」
        let recent = a.recent(&AuditFilter::default(), 5);
        assert_eq!(recent[0]["result"], RESULT_CAPPED);

        // 重启（新实例）同一天：接着原来的计数改同一行，不新增行
        let b = Audit::with_day_cap(dir.path(), 30, cap);
        assert!(!b.write(&rec(&t(50), "192.0.2.8", "", "x")));
        assert!(!b.write(&rec(&t(51), "192.0.2.8", "", "x")));
        let text2 = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text2.lines().count(), written + 1);
        assert_eq!(text2.len(), text.len());
        let last: AuditRecord = serde_json::from_str(text2.lines().last().unwrap()).unwrap();
        assert_eq!(last.dropped, Some(42 - written as u64));
        assert_eq!(last.time, t(written as u32));

        // 次日换新文件，恢复逐条记录
        assert!(b.write(&rec("2026-12-31T12:00:00+00:00", "192.0.2.8", "", "x")));
        let next = a.file_for(
            DateTime::parse_from_rfc3339("2026-12-31T12:00:00+00:00")
                .unwrap()
                .with_timezone(&Local)
                .date_naive(),
        );
        let t3 = std::fs::read_to_string(next).unwrap();
        assert_eq!(t3.lines().count(), 1);
        assert!(!t3.contains(RESULT_CAPPED));
    }

    /// 旧文件已经超过上限（升级前写的）：第一次写就追加「已达上限」行，之后原地更新。
    #[test]
    fn daily_cap_existing_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let a = Audit::with_day_cap(dir.path(), 30, 100);
        let time = "2026-12-30T10:00:00+00:00";
        let date = DateTime::parse_from_rfc3339(time)
            .unwrap()
            .with_timezone(&Local)
            .date_naive();
        let path = a.file_for(date);
        let old = serde_json::to_string(&rec(time, "192.0.2.1", "", "old")).unwrap() + "\n";
        std::fs::write(&path, old.repeat(3)).unwrap();
        for _ in 0..3 {
            assert!(!a.write(&rec(time, "192.0.2.2", "", "new")));
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        let last: AuditRecord = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(last.dropped, Some(3));
        assert!(!text.contains("\"new\""));
        assert_eq!(cap_text(DAILY_CAP_BYTES), "200 MB");
    }
}
