//! 各系统驱动的专用部分（R14-19）：
//! - [`windows`]：经 astral-sh/uv 安装 CursorTouch/Windows-MCP（uv 与 Python 都装在插件 `drivers/` 下），会话判断。
//! - [`macos`]：trycua/cua 的 Cua Driver 授权状态（辅助功能、屏幕录制）与打开系统设置。
//!
//! 通用的下载、核对、子进程看护在 [`crate::driver`]。

pub mod macos;
pub mod windows;
