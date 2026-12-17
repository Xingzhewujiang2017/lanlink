//! 单聊文本：对等面收消息、admin 面发消息和拉历史。
//!
//! 不做端到端加密之外的额外花样：链路已经有 HMAC 签名 + 局域网内直连，
//! 消息明文落本地 SQLite，跟文件传输的安全模型一致。

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde::Deserialize;

use super::{auth, cors_json, NetState};

/// 单条消息上限：够发一段长文本，又不至于被人塞爆数据库
const MAX_BODY: usize = 8000;

#[derive(Deserialize)]
struct Incoming {
    body: String,
}

#[derive(Deserialize)]
pub struct SendBody {
    pub friend_id: String,
    pub body: String,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub friend_id: String,
    #[serde(default)]
    pub limit: Option<i64>,
    /// 传 1 表示顺手把对方发来的消息标成已读
    #[serde(default)]
    pub mark_read: Option<i64>,
    /// 加载更早：只取 id 小于它的
    #[serde(default)]
    pub before_id: Option<i64>,
}

/// 对等面：收到对方发来的文本
pub async fn recv(State(state): State<NetState>, headers: HeaderMap, body: Bytes) -> Response {
    let friend = match super::check_auth(&state, &headers, "POST", "/api/msg", &body) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let Ok(m) = serde_json::from_slice::<Incoming>(&body) else {
        return cors_json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "消息格式错误" }),
        );
    };
    let text = m.body.trim();
    if text.is_empty() {
        return cors_json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "空消息" }),
        );
    }
    if text.chars().count() > MAX_BODY {
        return cors_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            &serde_json::json!({ "error": format!("消息超过 {MAX_BODY} 字") }),
        );
    }
    match state.db.add_message(&friend.id, "in", text) {
        Ok(ts) => {
            let brief: String = text.chars().take(60).collect();
            crate::notify(&format!("{} 发来消息", friend.name), &brief);
            cors_json(StatusCode::OK, &serde_json::json!({ "ok": true, "ts": ts }))
        }
        Err(e) => cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "error": format!("存消息失败：{e}") }),
        ),
    }
}

/// admin 面：发一条文本给好友
pub async fn admin_send(State(state): State<NetState>, Json(b): Json<SendBody>) -> Response {
    match send_to(&state, &b.friend_id, &b.body).await {
        Ok(ts) => cors_json(StatusCode::OK, &serde_json::json!({ "ok": true, "ts": ts })),
        Err((code, msg)) => cors_json(code, &serde_json::json!({ "error": msg })),
    }
}

/// 发消息的核心逻辑（Tauri 命令和 admin 接口共用）
pub async fn send_to(
    state: &NetState,
    friend_id: &str,
    body: &str,
) -> Result<i64, (StatusCode, String)> {
    let friend = match state.db.get_friend(friend_id) {
        Ok(Some(f)) => f,
        _ => return Err((StatusCode::NOT_FOUND, "好友不存在".into())),
    };
    let text = body.trim();
    if text.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "空消息".into()));
    }
    if text.chars().count() > MAX_BODY {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("消息超过 {MAX_BODY} 字"),
        ));
    }

    // 签名前对一次表
    state.refresh_skew(&friend).await;

    let path = "/api/msg";
    let raw = serde_json::to_vec(&serde_json::json!({ "body": text })).unwrap_or_default();
    let ts = state.signed_ts();
    let sig = auth::sign(&friend.secret, "POST", path, &auth::body_digest(&raw), ts);
    let url = format!("http://{}:{}{}", friend.ip, friend.port, path);
    let resp = state
        .http
        .post(url)
        .header("content-type", "application/json")
        .header("X-LL-Auth", format!("{}:{}:{}", state.cfg.device_id, ts, sig))
        .body(raw)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => state
            .db
            .add_message(&friend.id, "out", text)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("本地存消息失败：{e}"))),
        Ok(r) => {
            let code = r.status().as_u16();
            let body = r.text().await.unwrap_or_default();
            Err((
                StatusCode::BAD_GATEWAY,
                format!("对方拒绝（{code}）：{body}"),
            ))
        }
        Err(e) => Err((StatusCode::BAD_GATEWAY, format!("发不出去：{e}"))),
    }
}

/// admin 面：拉某位好友的历史消息
pub async fn admin_list(State(state): State<NetState>, Query(q): Query<ListQuery>) -> Response {
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    if q.mark_read.unwrap_or(0) == 1 {
        let _ = state.db.mark_messages_read(&q.friend_id);
    }
    match state.db.list_messages(&q.friend_id, limit, q.before_id) {
        Ok(v) => cors_json(StatusCode::OK, &v),
        Err(e) => cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "error": e }),
        ),
    }
}
