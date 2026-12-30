//! 简单日志：写 `loki-cua.log`，同时输出到 stderr。不记令牌明文。

use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

static LOG_FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// 超过 10 MB 时启动时把旧日志改名为 `loki-cua.log.1`。
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

pub fn init(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_LOG_BYTES {
            let _ = std::fs::rename(path, path.with_extension("log.1"));
        }
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(f) => *LOG_FILE.lock().unwrap() = Some(f),
        Err(e) => eprintln!("无法打开日志文件 {}: {e}", path.display()),
    }
}

pub fn log(level: &str, msg: &str) {
    let line = format!(
        "{} {level} {msg}\n",
        chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, false)
    );
    let _ = std::io::stderr().write_all(line.as_bytes());
    if let Ok(mut g) = LOG_FILE.lock() {
        if let Some(f) = g.as_mut() {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

#[macro_export]
macro_rules! log_info {
    ($($t:tt)*) => { $crate::logger::log("INFO", &format!($($t)*)) };
}
#[macro_export]
macro_rules! log_warn {
    ($($t:tt)*) => { $crate::logger::log("WARN", &format!($($t)*)) };
}
#[macro_export]
macro_rules! log_error {
    ($($t:tt)*) => { $crate::logger::log("ERROR", &format!($($t)*)) };
}
