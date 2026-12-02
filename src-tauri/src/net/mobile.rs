//! 手机浏览器端：一个极简页面，能用手机把文件传给电脑、把电脑收到的文件下载到手机。
//!
//! 为什么单独做而不是复用桌面 UI：桌面 UI 走 Tauri IPC（只有本机能用），
//! 而对等面 API 要求 HMAC 签名（手机没有密钥）。所以这里开一组**只认 PIN** 的
//! 简单接口，PIN 每次启动随机生成、显示在桌面界面上，只在本机所在的局域网里有效。
//!
//! 边界：PIN 走明文 HTTP，安全级别和配对码一样——够局域网内用，不做互联网暴露。

use axum::{
    body::Bytes,
    extract::{Path as AxPath, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use std::path::PathBuf;
use std::sync::Mutex;

use super::xfer::sanitize_rel;
use super::NetState;

/// 手机页（内嵌，不依赖构建产物）
const PAGE: &str = include_str!("mobile.html");

/// 上传大小上限：2 GiB，防止手机误传把磁盘塞满
const MAX_UPLOAD: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Default)]
pub struct PinGuard {
    /// 失败的 PIN 尝试：ip -> (次数, 首次时间)
    fails: Mutex<Vec<(String, u32, i64)>>,
}

impl PinGuard {
    fn too_many(&self, ip: &str) -> bool {
        let now = crate::db::now_ts();
        let g = self.fails.lock().unwrap();
        g.iter()
            .any(|(i, n, t)| i == ip && *n >= 5 && now - *t < 600)
    }

    fn note_fail(&self, ip: &str) {
        let now = crate::db::now_ts();
        let mut g = self.fails.lock().unwrap();
        if let Some(e) = g.iter_mut().find(|(i, _, t)| i == ip && now - *t < 600) {
            e.1 += 1;
        } else {
            g.retain(|(i, _, t)| !(i == ip && now - *t >= 600));
            g.push((ip.to_string(), 1, now));
        }
    }

    fn clear(&self, ip: &str) {
        self.fails.lock().unwrap().retain(|(i, _, _)| i != ip);
    }
}

fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("local")
        .to_string()
}

/// PIN 校验：头 `x-ll-pin`
fn pin_ok(state: &NetState, headers: &HeaderMap) -> Result<(), Response> {
    let ip = client_ip(headers);
    if state.pin_guard.too_many(&ip) {
        return Err(json(
            StatusCode::TOO_MANY_REQUESTS,
            serde_json::json!({ "error": "试错太多次，10 分钟后再试" }),
        ));
    }
    let Some(pin) = headers.get("x-ll-pin").and_then(|v| v.to_str().ok()) else {
        state.pin_guard.note_fail(&ip);
        return Err(json(StatusCode::UNAUTHORIZED, serde_json::json!({ "error": "缺少 PIN" })));
    };
    if pin != state.mobile_pin {
        state.pin_guard.note_fail(&ip);
        return Err(json(StatusCode::UNAUTHORIZED, serde_json::json!({ "error": "PIN 不对" })));
    }
    state.pin_guard.clear(&ip);
    Ok(())
}

fn json(status: StatusCode, body: serde_json::Value) -> Response {
    super::cors_json(status, &body)
}

/// 手机页面
pub async fn page() -> Html<&'static str> {
    Html(PAGE)
}

#[derive(Deserialize)]
pub struct AuthBody {
    pub pin: String,
}

/// 校验 PIN（前端先调这个，通过后把 PIN 存在 localStorage）
pub async fn auth(State(state): State<NetState>, Json(b): Json<AuthBody>) -> Response {
    if b.pin.trim() == state.mobile_pin {
        json(StatusCode::OK, serde_json::json!({ "ok": true }))
    } else {
        json(StatusCode::UNAUTHORIZED, serde_json::json!({ "error": "PIN 不对" }))
    }
}

/// 电脑上已经收到的文件（手机可以下载）
pub async fn list(State(state): State<NetState>, headers: HeaderMap) -> Response {
    if let Err(r) = pin_ok(&state, &headers) {
        return r;
    }
    let items: Vec<serde_json::Value> = match state.db.list_transfers(200) {
        Ok(v) => v
            .into_iter()
            .filter(|t| t.direction == "in" && t.state == "done" && t.local_path.is_some())
            .map(|t| {
                serde_json::json!({
                    "name": t.name,
                    "size": t.size,
                    "path": t.local_path,
                    "ts": t.ts,
                })
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    json(StatusCode::OK, serde_json::json!({ "files": items }))
}

/// 下载电脑上的某个已接收文件
pub async fn download(
    State(state): State<NetState>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = pin_ok(&state, &headers) {
        return r;
    }
    let target = PathBuf::from(&state.cfg.recv_dir).join(sanitize_rel(&name));
    if !target.is_file() {
        return json(StatusCode::NOT_FOUND, serde_json::json!({ "error": "文件不存在" }));
    }
    let Ok(bytes) = tokio::fs::read(&target).await else {
        return json(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": "读取失败" }));
    };
    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file.bin");
    let mut r = bytes.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/octet-stream"),
    );
    r.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        header::HeaderValue::from_str(&format!(
            "attachment; filename*=UTF-8''{}",
            urlencode(fname)
        ))
        .unwrap_or(header::HeaderValue::from_static("attachment")),
    );
    r
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// 手机上传文件到电脑（原始字节放在 body，文件名在 URL 里）
pub async fn upload(
    State(state): State<NetState>,
    AxPath(name): AxPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = pin_ok(&state, &headers) {
        return r;
    }
    if body.len() as u64 > MAX_UPLOAD {
        return json(
            StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::json!({ "error": "文件超过 2 GiB" }),
        );
    }
    if body.is_empty() {
        return json(StatusCode::BAD_REQUEST, serde_json::json!({ "error": "空文件" }));
    }
    let rel = sanitize_rel(&name);
    let dir = PathBuf::from(&state.cfg.recv_dir);
    let target = dir.join(&rel);
    if let Some(parent) = target.parent() {
        if tokio::fs::create_dir_all(parent).await.is_err() {
            return json(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({ "error": "建目录失败" }));
        }
    }
    if let Err(e) = tokio::fs::write(&target, &body).await {
        return json(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": format!("写盘失败：{e}") }),
        );
    }
    // 记一条接收记录，桌面上能看到「手机传过来的文件」
    let t = crate::db::Transfer {
        id: uuid::Uuid::new_v4().to_string(),
        friend_id: "mobile".into(),
        name: rel.clone(),
        size: body.len() as i64,
        sha256: None,
        state: "done".into(),
        done: body.len() as i64,
        ts: crate::db::now_ts(),
        local_path: Some(target.display().to_string()),
        direction: "in".into(),
    };
    let _ = state.db.add_transfer(&t);
    crate::notify("浏览器传来文件", &format!("{}（{} 字节）", rel, body.len()));
    json(
        StatusCode::OK,
        serde_json::json!({ "ok": true, "name": rel, "size": body.len() }),
    )
}
