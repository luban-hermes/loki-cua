//! 设置页的 macOS 授权部分（R14-19）：显示 Cua Driver 的「辅助功能」「屏幕录制」授权状态，
//! 按钮打开系统设置对应面板。其他系统返回 `supported: false`，页面不显示这一节。
//!
//! 路由挂在 `/api/settings/` 下，和其他设置接口一样只允许本机来源（见 [`crate::settings`]）。

use crate::driver::DriverManager;
use crate::drivers::macos::{self, Pane, Permissions};
use crate::server::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;

/// 读授权状态最多等这么久（驱动正忙于别的调用时也不让设置页卡住）。
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// 本系统是否有授权这一节（只有 macOS）。
pub fn supported() -> bool {
    cfg!(target_os = "macos")
}

/// 问驱动要授权状态（只读工具，不排队、不弹窗、不记审计）。
pub async fn read(driver: &DriverManager) -> Permissions {
    let call = driver.call(
        "tools/call",
        Some(macos::permission_request_params()),
        false,
    );
    match tokio::time::timeout(READ_TIMEOUT, call).await {
        Ok(Ok(v)) => macos::parse_permissions(&v),
        Ok(Err(e)) => Permissions {
            detail: format!("驱动未就绪，暂时读不到授权状态（{}）", e.message()),
            ..Default::default()
        },
        Err(_) => Permissions {
            detail: "驱动没有及时返回授权状态，稍后刷新".into(),
            ..Default::default()
        },
    }
}

/// `GET /api/settings/permissions`
pub async fn get_permissions(State(st): State<Arc<AppState>>) -> Json<Value> {
    if !supported() {
        return Json(json!({"supported": false}));
    }
    let p = read(&st.driver).await;
    let mut v = serde_json::to_value(p).unwrap_or_default();
    v["supported"] = json!(true);
    Json(v)
}

#[derive(Deserialize)]
pub struct OpenBody {
    pub pane: String,
}

/// `POST /api/settings/permissions/open`：`{"pane": "accessibility" | "screen_recording"}`
pub async fn open_settings(Json(b): Json<OpenBody>) -> Response {
    let Some(pane) = Pane::parse(&b.pane) else {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"error": "invalid_pane", "message": "pane 只能是 accessibility 或 screen_recording"})),
        )
            .into_response();
    };
    if !supported() {
        return (
            StatusCode::CONFLICT,
            Json(json!({"error": "not_supported", "message": "只有 macOS 有这项设置"})),
        )
            .into_response();
    }
    match tokio::task::spawn_blocking(move || macos::open_pane(pane)).await {
        Ok(Ok(())) => Json(json!({"ok": true})).into_response(),
        Ok(Err(m)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "open_failed", "message": m})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "open_failed", "message": e.to_string()})),
        )
            .into_response(),
    }
}
