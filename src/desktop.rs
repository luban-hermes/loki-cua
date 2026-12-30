//! 是否有桌面会话（R14-20）：Linux 没有 `DISPLAY` 和 `WAYLAND_DISPLAY`、Windows 在 session 0 时没有。

/// 根据环境变量判断 Linux 是否有桌面会话。
pub fn linux_has_desktop(get: impl Fn(&str) -> Option<String>) -> bool {
    ["DISPLAY", "WAYLAND_DISPLAY"]
        .iter()
        .any(|k| get(k).map(|v| !v.trim().is_empty()).unwrap_or(false))
}

/// 当前进程是否在桌面会话里。
pub fn has_desktop_session() -> bool {
    platform()
}

#[cfg(windows)]
fn platform() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    let mut sid: u32 = 0;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    // 会话 id 为 0（服务、SYSTEM 计划任务）时没有桌面；取不到会话号时按有桌面处理，交给驱动自己报错
    crate::drivers::windows::session_has_desktop((ok != 0).then_some(sid))
}

#[cfg(target_os = "macos")]
fn platform() -> bool {
    true
}

#[cfg(all(not(windows), not(target_os = "macos")))]
fn platform() -> bool {
    linux_has_desktop(|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn linux_env() {
        let e: HashMap<&str, &str> = HashMap::new();
        assert!(!linux_has_desktop(|k| e.get(k).map(|s| s.to_string())));
        let e: HashMap<&str, &str> = [("DISPLAY", ":0")].into();
        assert!(linux_has_desktop(|k| e.get(k).map(|s| s.to_string())));
        let e: HashMap<&str, &str> = [("WAYLAND_DISPLAY", "wayland-0")].into();
        assert!(linux_has_desktop(|k| e.get(k).map(|s| s.to_string())));
        let e: HashMap<&str, &str> = [("DISPLAY", ""), ("WAYLAND_DISPLAY", " ")].into();
        assert!(!linux_has_desktop(|k| e.get(k).map(|s| s.to_string())));
    }
}
