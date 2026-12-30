//! Loki CUA 插件：把这台电脑的桌面以 MCP（Streamable HTTP，2025-06-18）提供给远程 Agent。
//! 鉴权（令牌 + IP 白名单）、审计、驱动管理都在本程序内完成。

pub mod audit;
pub mod auth;
pub mod config;
pub mod desktop;
pub mod download;
pub mod driver;
pub mod drivers;
pub mod logger;
pub mod manifest;
pub mod mcp;
pub mod netinfo;
pub mod paths;
pub mod proxy;
pub mod server;
pub mod settings;

/// 程序版本（与发布标签去掉 `v` 后一致，CI 会核对）。
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// 默认端口（R14-15）。
pub const DEFAULT_PORT: u16 = 18780;
