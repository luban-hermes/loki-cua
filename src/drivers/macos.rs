//! macOS 驱动：trycua/cua 的 Cua Driver（R14-19，只装核心 `CuaDriver.app`，不装 AGPL 的 `cua-perception`、`cua-som`）。
//!
//! 下载、核对、启动 `cua-driver mcp` 走通用流程（[`crate::driver`]）。这里是设置页的授权部分：
//! - 授权状态：调驱动自己的只读工具 `check_permissions`（`{"prompt": false}`，不弹窗），
//!   读 `structuredContent.accessibility` / `screen_recording`。Cua Driver 独立运行时把授权记在自己的
//!   身份（`com.trycua.driver`）上，所以问驱动本身才准，插件进程自己的授权不算数。
//! - 打开系统设置：`open x-apple.systempreferences:…Privacy_Accessibility` / `…Privacy_ScreenCapture`。

use serde::Serialize;
use serde_json::{json, Value};

/// 读授权状态用的 MCP 工具与参数（只读，不弹系统授权框）。
pub const PERMISSION_TOOL: &str = "check_permissions";

pub fn permission_request_params() -> Value {
    json!({"name": PERMISSION_TOOL, "arguments": {"prompt": false}})
}

/// 设置页要打开的系统设置面板。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Accessibility,
    ScreenRecording,
}

impl Pane {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "accessibility" => Some(Pane::Accessibility),
            "screen_recording" => Some(Pane::ScreenRecording),
            _ => None,
        }
    }

    /// 「系统设置 › 隐私与安全性」对应面板的地址（macOS 13+ 同样认这个 scheme）。
    pub fn url(self) -> &'static str {
        match self {
            Pane::Accessibility => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
            }
            Pane::ScreenRecording => {
                "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
            }
        }
    }
}

/// 设置页显示的授权状态；`None` 表示读不到（驱动没就绪、工具报错）。
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Permissions {
    pub accessibility: Option<bool>,
    pub screen_recording: Option<bool>,
    /// 驱动报告的授权归属：`driver-daemon`（记在 CuaDriver 上）、`caller`（记在启动它的程序上）等
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<String>,
    pub detail: String,
}

/// 从驱动对 `tools/call check_permissions` 的 JSON-RPC 应答里读授权状态。
pub fn parse_permissions(resp: &Value) -> Permissions {
    let r = &resp["result"];
    if resp.get("error").is_some() || r["isError"] == true || !r.is_object() {
        let msg = resp["error"]["message"]
            .as_str()
            .map(str::to_string)
            .or_else(|| r["content"][0]["text"].as_str().map(str::to_string))
            .unwrap_or_else(|| "驱动没有返回授权状态".into());
        let msg: String = msg.chars().take(200).collect();
        return Permissions {
            detail: format!("读不到授权状态：{msg}"),
            ..Default::default()
        };
    }
    let s = &r["structuredContent"];
    let p = Permissions {
        accessibility: s["accessibility"].as_bool(),
        screen_recording: s["screen_recording"].as_bool(),
        attribution: s["source"]["attribution"].as_str().map(str::to_string),
        detail: String::new(),
    };
    let detail = match (p.accessibility, p.screen_recording) {
        (Some(true), Some(true)) => "两项都已授权".to_string(),
        (None, _) | (_, None) => "驱动没有返回授权状态".to_string(),
        _ => "在「系统设置 › 隐私与安全性」里给 CuaDriver 打开缺少的授权，然后重启插件".to_string(),
    };
    Permissions { detail, ..p }
}

/// 打开系统设置的对应面板（只在 macOS 上可用）。
pub fn open_pane(pane: Pane) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let st = std::process::Command::new("/usr/bin/open")
            .arg(pane.url())
            .status()
            .map_err(|e| format!("打开系统设置失败：{e}"))?;
        if st.success() {
            Ok(())
        } else {
            Err(format!("打开系统设置失败（{st}）"))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = pane;
        Err("只有 macOS 有这项设置".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_granted_and_missing() {
        let v = json!({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"ok"}],
            "structuredContent":{"accessibility":true,"screen_recording":false,"accessibility_scope":"per_app",
            "source":{"attribution":"driver-daemon"}}}});
        let p = parse_permissions(&v);
        assert_eq!(p.accessibility, Some(true));
        assert_eq!(p.screen_recording, Some(false));
        assert_eq!(p.attribution.as_deref(), Some("driver-daemon"));
        assert!(p.detail.contains("CuaDriver"), "{}", p.detail);
        let v =
            json!({"result":{"structuredContent":{"accessibility":true,"screen_recording":true}}});
        let p = parse_permissions(&v);
        assert_eq!(
            (p.accessibility, p.screen_recording),
            (Some(true), Some(true))
        );
        assert_eq!(p.detail, "两项都已授权");
    }

    #[test]
    fn parse_errors_give_unknown() {
        for v in [
            json!({"error":{"code":-32601,"message":"Method not found"}}),
            json!({"result":{"isError":true,"content":[{"type":"text","text":"unknown tool"}]}}),
            json!({"result":{"content":[]}}),
            json!(null),
        ] {
            let p = parse_permissions(&v);
            assert_eq!(p.accessibility, None, "{v}");
            assert_eq!(p.screen_recording, None, "{v}");
            assert!(!p.detail.is_empty());
        }
        let p = parse_permissions(&json!({"error":{"message":"Method not found"}}));
        assert!(p.detail.contains("Method not found"));
    }

    #[test]
    fn panes() {
        assert_eq!(Pane::parse("accessibility"), Some(Pane::Accessibility));
        assert_eq!(Pane::parse("screen_recording"), Some(Pane::ScreenRecording));
        assert_eq!(Pane::parse("camera"), None);
        assert!(Pane::Accessibility.url().ends_with("Privacy_Accessibility"));
        assert!(Pane::ScreenRecording
            .url()
            .ends_with("Privacy_ScreenCapture"));
        assert_eq!(
            permission_request_params(),
            json!({"name":"check_permissions","arguments":{"prompt":false}})
        );
        #[cfg(not(target_os = "macos"))]
        assert!(open_pane(Pane::Accessibility).is_err());
    }
}
