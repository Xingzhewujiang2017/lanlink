//! 文件传输：发送方登记文件 → 给对端发 offer → 接收方主动拉取（支持 Range 续传）
//! → 接收方算 sha256 校验 → `.part` 改名为正式文件。
//!
//! 为什么是"接收方拉"而不是"发送方推"：
//! 拉取天然支持断点续传（Range: bytes=done-），接收方掌握落盘位置和剩余空间，
//! 而且发送方不需要知道接收方的磁盘状态。

use axum::{
    body::{Body, Bytes},
    extract::{Path as AxPath, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;

use super::{auth, cors_json, NetState};
use crate::db::{now_ts, Friend, Transfer};

/// 进度落库的步长：每发/收这么多字节更新一次 transfers.done
const STEP: u64 = 4 * 1024 * 1024;

/// 传输控制位
pub const CTL_RUN: u8 = 0;
pub const CTL_PAUSE: u8 = 1;
pub const CTL_CANCEL: u8 = 2;

#[derive(Default)]
pub struct XferState {
    /// token -> 待发送的文件（发送方内存里，完成或过期后清理）
    shares: Mutex<HashMap<String, Share>>,
    /// 同时进行的接收任务上限：3 条（避免一次拖 20 个文件把磁盘/网络打满）
    permits: Mutex<Option<std::sync::Arc<tokio::sync::Semaphore>>>,
    /// xfer_id -> 控制位（0 跑 / 1 暂停 / 2 取消）
    ctl: Mutex<HashMap<String, Arc<AtomicU8>>>,
    /// 全局限速"预约表"：下一个可用的时间点。所有并发任务排队预约，
    /// 这样总吞吐 = 设定速率（每条任务各睡自己那块的时间会让总吞吐变成 N 倍）
    pace: Mutex<Option<std::time::Instant>>,
}

impl XferState {
    fn sem(&self) -> std::sync::Arc<tokio::sync::Semaphore> {
        let mut g = self.permits.lock().unwrap();
        g.get_or_insert_with(|| std::sync::Arc::new(tokio::sync::Semaphore::new(3)))
            .clone()
    }

    /// 取（或建）某条传输的控制位
    pub fn ctl_of(&self, id: &str) -> Arc<AtomicU8> {
        let mut g = self.ctl.lock().unwrap();
        g.entry(id.to_string())
            .or_insert_with(|| Arc::new(AtomicU8::new(CTL_RUN)))
            .clone()
    }

    pub fn forget_ctl(&self, id: &str) {
        self.ctl.lock().unwrap().remove(id);
    }
}

#[derive(Clone)]
pub struct Share {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub name: String,
    pub to: String,
    /// 对应 transfers 表里的 id：发字节时要按它更新进度
    pub xfer_id: String,
}

impl XferState {
    pub fn insert(&self, token: &str, s: Share) {
        self.shares.lock().unwrap().insert(token.to_string(), s);
    }
    pub fn get(&self, token: &str) -> Option<Share> {
        self.shares.lock().unwrap().get(token).cloned()
    }
    pub fn remove(&self, token: &str) {
        self.shares.lock().unwrap().remove(token);
    }
}

// ---------------- 接收方 ----------------

#[derive(Deserialize)]
pub struct Offer {
    pub xfer_id: String,
    pub token: String,
    pub name: String,
    pub size: i64,
    pub sha256: String,
}

#[derive(Serialize)]
struct OfferResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

/// 对端（发送方）发来 offer：校验签名 → 检查空间 → 起一个下载任务
pub async fn offer(State(state): State<NetState>, headers: HeaderMap, body: Bytes) -> Response {
    let path = "/api/xfer/offer";
    let friend = match super::check_auth(&state, &headers, "POST", path, &body) {
        Ok(f) => f,
        Err(r) => return r,
    };
    let o: Offer = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return cors_json(
                StatusCode::BAD_REQUEST,
                &OfferResp { ok: false, error: Some(format!("解析失败：{e}")), reason: None },
            )
        }
    };

    if o.size <= 0 {
        return cors_json(
            StatusCode::BAD_REQUEST,
            &OfferResp { ok: false, error: Some("文件大小非法".into()), reason: None },
        );
    }
    let recv_dir = PathBuf::from(&state.cfg.recv_dir);
    if let Err(e) = tokio::fs::create_dir_all(&recv_dir).await {
        return cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &OfferResp { ok: false, error: Some(format!("创建接收目录失败：{e}")), reason: None },
        );
    }
    // 空间预检：不够就别开始，避免传到 99% 才失败
    let need = o.size as u64 + (o.size as u64 / 10);
    match fs2::available_space(&recv_dir) {
        Ok(free) if free < need => {
            return cors_json(
                StatusCode::INSUFFICIENT_STORAGE,
                &OfferResp {
                    ok: false,
                    error: Some(format!(
                        "接收目录剩余 {:.1} GB，不足（需要 {:.1} GB）",
                        free as f64 / 1e9,
                        need as f64 / 1e9
                    )),
                    reason: None,
                },
            )
        }
        _ => {}
    }

    let t = Transfer {
        id: o.xfer_id.clone(),
        friend_id: friend.id.clone(),
        name: sanitize_rel(&o.name),
        size: o.size,
        sha256: Some(o.sha256.clone()),
        state: "offered".into(),
        done: 0,
        ts: now_ts(),
        local_path: None,
        direction: "in".into(),
    };
    crate::llog!(
        "INFO",
        "[lanlink] 收到 offer：{}（{} 字节）来自 {}",
        t.name,
        t.size,
        friend.name
    );
    if let Err(e) = state.db.add_transfer(&t) {
        return cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &OfferResp { ok: false, error: Some(format!("记录失败：{e}")), reason: None },
        );
    }

    let token = o.token.clone();
    let _ = state.db.set_transfer_token(&t.id, &o.token);
    spawn_pull(&state, friend, t, token);

    cors_json(
        StatusCode::OK,
        &OfferResp { ok: true, error: None, reason: None },
    )
}

/// 起一个拉取任务：并发许可在任务内部排队，offer 立即返回
fn spawn_pull(state: &NetState, friend: Friend, t: Transfer, token: String) {
    let st = state.clone();
    let sem = state.xfer.sem();
    let id = t.id.clone();
    // 续传/重试时把控制位复位成"跑"
    state.xfer.ctl_of(&id).store(CTL_RUN, Ordering::Relaxed);
    tokio::spawn(async move {
        let permit = sem.acquire_owned().await;
        let _permit = match permit {
            Ok(p) => p,
            Err(_) => return,
        };
        if let Err(e) = pull(st.clone(), friend, t.clone(), token).await {
            crate::llog!("INFO", "[lanlink] 传输 {} 失败：{e}", t.name);
            let _ = st.db.update_transfer(&t.id, "failed", 0);
            crate::notify("传输失败", &format!("{}：{e}", t.name));
        }
    });
}

/// 拉取 + 续传 + 校验
async fn pull(state: NetState, friend: Friend, t: Transfer, token: String) -> Result<(), String> {
    let recv_dir = PathBuf::from(&state.cfg.recv_dir);
    let final_path = unique_path(&recv_dir, &t.name);
    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| format!("建目录失败：{e}"))?;
    }
    let part = final_path.with_extension(format!(
        "{}.part",
        final_path.extension().and_then(|e| e.to_str()).unwrap_or("bin")
    ));
    let ctl = state.xfer.ctl_of(&t.id);

    let mut done: u64 = tokio::fs::metadata(&part).await.map(|m| m.len()).unwrap_or(0);
    state.db.update_transfer(&t.id, "downloading", done as i64)?;
    crate::llog!(
        "INFO",
        "[lanlink] 开始接收 {}（{} 字节，已有 {} 字节）",
        t.name,
        t.size,
        done
    );
    // 发起拉取前对一次表
    state.refresh_skew(&friend).await;

    let req_path = format!("/xfer/{token}");
    let mut attempts = 0;
    while done < t.size as u64 {
        // 排队期间可能已经被暂停/取消
        match ctl.load(Ordering::Relaxed) {
            CTL_PAUSE => {
                state.db.update_transfer(&t.id, "paused", done as i64)?;
                crate::llog!("INFO", "[lanlink] 已暂停：{}（{done} 字节）", t.name);
                return Ok(());
            }
            CTL_CANCEL => {
                let _ = tokio::fs::remove_file(&part).await;
                state.db.update_transfer(&t.id, "canceled", 0)?;
                state.xfer.forget_ctl(&t.id);
                crate::llog!("INFO", "[lanlink] 已取消：{}", t.name);
                return Ok(());
            }
            _ => {}
        }
        attempts += 1;
        if attempts > 5 {
            return Err("连续失败 5 次".into());
        }
        let done_before = done;
        let ts = state.signed_ts();
        let sig = auth::sign(&friend.secret, "GET", &req_path, &auth::body_digest(b""), ts);
        let url = format!("http://{}:{}{}", friend.ip, friend.port, req_path);
        let resp = state
            .http_xfer
            .get(&url)
            .header("X-LL-Auth", format!("{}:{}:{}", state.cfg.device_id, ts, sig))
            .header("Range", format!("bytes={done}-"))
            .send()
            .await
            .map_err(|e| format!("请求失败：{e}"))?;

        let code = resp.status().as_u16();
        if code != 200 && code != 206 {
            let body = resp.text().await.unwrap_or_default();
            return Err(format!("对端返回 {code}：{body}"));
        }

        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&part)
            .await
            .map_err(|e| format!("打开 .part 失败：{e}"))?;

        let mut stream = resp.bytes_stream();
        let mut since_save = 0u64;
        while let Some(chunk) = futures_util::StreamExt::next(&mut stream).await {
            // 每块检查一次控制位：暂停最多丢一个块的进度（≤8MB），.part 保留
            match ctl.load(Ordering::Relaxed) {
                CTL_PAUSE => {
                    file.flush().await.ok();
                    state.db.update_transfer(&t.id, "paused", done as i64)?;
                    crate::llog!("INFO", "[lanlink] 已暂停：{}（{done} 字节）", t.name);
                    notify_peer_abort(&state, &friend, &t.id, &token, "paused").await;
                    return Ok(());
                }
                CTL_CANCEL => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&part).await;
                    state.db.update_transfer(&t.id, "canceled", 0)?;
                    state.xfer.forget_ctl(&t.id);
                    crate::llog!("INFO", "[lanlink] 已取消：{}", t.name);
                    notify_peer_abort(&state, &friend, &t.id, &token, "canceled").await;
                    return Ok(());
                }
                _ => {}
            }
            let chunk = chunk.map_err(|e| format!("读取流失败：{e}"))?;
            file.write_all(&chunk).await.map_err(|e| format!("写盘失败：{e}"))?;
            done += chunk.len() as u64;
            since_save += chunk.len() as u64;
            if since_save >= 8 * 1024 * 1024 {
                state.db.update_transfer(&t.id, "downloading", done as i64)?;
                since_save = 0;
            }
            // 限速：全局预约。所有并发任务按字节预约时间片，总吞吐才等于设定值
            let rate = state.rate_limit.load(Ordering::Relaxed);
            if rate > 0 {
                let wait = {
                    let mut g = state.xfer.pace.lock().unwrap();
                    let now = std::time::Instant::now();
                    let start = match *g {
                        Some(t) if t > now => t,
                        _ => now,
                    };
                    let slice =
                        std::time::Duration::from_secs_f64(chunk.len() as f64 / rate as f64);
                    *g = Some(start + slice);
                    start.saturating_duration_since(now)
                };
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
        }
        file.flush().await.ok();
        state.db.update_transfer(&t.id, "downloading", done as i64)?;
        // 这一轮但凡拉了字节，就不算「连续失败」——大文件断几次也能接着续
        if done > done_before {
            attempts = 0;
        }
    }

    // 校验：不一致就保留 .part 供下次续传，状态标 failed
    state.db.update_transfer(&t.id, "verifying", done as i64)?;
    let actual = sha256_file(&part).await?;
    if let Some(want) = &t.sha256 {
        if !want.eq_ignore_ascii_case(&actual) {
            return Err(format!("sha256 不一致：期望 {want}，实际 {actual}"));
        }
    }
    tokio::fs::rename(&part, &final_path)
        .await
        .map_err(|e| format!("改名失败：{e}"))?;
    state.db.update_transfer(&t.id, "done", done as i64)?;
    let _ = state.db.set_transfer_path(&t.id, &final_path.display().to_string());
    crate::llog!("INFO", "[lanlink] 接收完成：{}（{done} 字节）→ {}", t.name, final_path.display());
    crate::notify(
        "文件已接收",
        &format!("{}（{}）", t.name, fmt_bytes(done)),
    );
    state.xfer.forget_ctl(&t.id);

    // 通知发送方：收妥且校验通过。不做这一步，对方永远停在"等待对方接收"。
    let path = "/api/xfer/complete";
    let payload = serde_json::json!({ "xfer_id": t.id, "token": token });
    let raw = serde_json::to_vec(&payload).unwrap_or_default();
    let ts = state.signed_ts();
    let sig = auth::sign(&friend.secret, "POST", path, &auth::body_digest(&raw), ts);
    let url = format!("http://{}:{}{}", friend.ip, friend.port, path);
    let notify = state
        .http_xfer
        .post(url)
        .header("content-type", "application/json")
        .header("X-LL-Auth", format!("{}:{}:{}", state.cfg.device_id, ts, sig))
        .body(raw)
        .send()
        .await;
    match notify {
        Ok(r) if r.status().is_success() => crate::llog!("INFO", "[lanlink] 已通知对端传输完成"),
        Ok(r) => crate::llog!("INFO", "[lanlink] 通知对端完成失败：HTTP {}", r.status()),
        Err(e) => crate::llog!("INFO", "[lanlink] 通知对端完成失败：{e}"),
    }
    Ok(())
}

// ---------------- 发送方 ----------------

#[derive(Deserialize)]
pub struct Complete {
    pub xfer_id: String,
    pub token: String,
}

/// 接收方校验通过后回调，发送方清理内存里的 share
pub async fn complete(State(state): State<NetState>, headers: HeaderMap, body: Bytes) -> Response {
    let path = "/api/xfer/complete";
    if let Err(r) = super::check_auth(&state, &headers, "POST", path, &body) {
        return r;
    }
    if let Ok(c) = serde_json::from_slice::<Complete>(&body) {
        state.xfer.remove(&c.token);
        let _ = state.db.mark_transfer_done(&c.xfer_id);
    }
    cors_json(StatusCode::OK, &serde_json::json!({"ok": true}))
}

/// 接收方暂停/取消时告诉发送方，否则发送方那条记录会永远停在「传输中」
async fn notify_peer_abort(state: &NetState, friend: &Friend, xfer_id: &str, token: &str, reason: &str) {
    let path = "/api/xfer/abort";
    let raw = serde_json::to_vec(&serde_json::json!({
        "xfer_id": xfer_id,
        "token": token,
        "reason": reason,
    }))
    .unwrap_or_default();
    let ts = state.signed_ts();
    let sig = auth::sign(&friend.secret, "POST", path, &auth::body_digest(&raw), ts);
    let url = format!("http://{}:{}{}", friend.ip, friend.port, path);
    match state
        .http_xfer
        .post(url)
        .header("content-type", "application/json")
        .header("X-LL-Auth", format!("{}:{}:{}", state.cfg.device_id, ts, sig))
        .body(raw)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {}
        Ok(r) => crate::llog!("INFO", "[lanlink] 通知对端中断失败：HTTP {}", r.status()),
        Err(e) => crate::llog!("INFO", "[lanlink] 通知对端中断失败：{e}"),
    }
}

/// 发送方收到「对方暂停/取消了」：把本地记录改成对应状态
pub async fn abort(State(state): State<NetState>, headers: HeaderMap, body: Bytes) -> Response {
    let path = "/api/xfer/abort";
    if let Err(r) = super::check_auth(&state, &headers, "POST", path, &body) {
        return r;
    }
    #[derive(Deserialize)]
    struct Abort {
        xfer_id: String,
        token: String,
        reason: String,
    }
    let Ok(a) = serde_json::from_slice::<Abort>(&body) else {
        return cors_json(StatusCode::BAD_REQUEST, &serde_json::json!({"error":"格式错误"}));
    };
    let st = match a.reason.as_str() {
        "paused" => "paused",
        _ => "canceled",
    };
    let _ = state.db.update_transfer(&a.xfer_id, st, 0);
    if st == "canceled" {
        state.xfer.remove(&a.token);
    }
    cors_json(StatusCode::OK, &serde_json::json!({ "ok": true }))
}

/// 接收方按 token 拉字节；支持 Range 续传
pub async fn serve(
    State(state): State<NetState>,
    AxPath(token): AxPath<String>,
    headers: HeaderMap,
) -> Response {
    let path = format!("/xfer/{token}");
    let _friend = match super::check_auth(&state, &headers, "GET", &path, b"") {
        Ok(f) => f,
        Err(r) => return r,
    };
    let Some(share) = state.xfer.get(&token) else {
        return cors_json(StatusCode::NOT_FOUND, &serde_json::json!({"error":"token 不存在或已过期"}));
    };
    let total = share.size;

    // 解析 Range: bytes=START-  （只支持这一种，够续传用）
    let start = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("bytes=").map(|r| r.trim_end_matches('-')))
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    if start >= total && total > 0 {
        return cors_json(
            StatusCode::RANGE_NOT_SATISFIABLE,
            &serde_json::json!({"error":"起点超出文件大小"}),
        );
    }

    let file = match tokio::fs::File::open(&share.path).await {
        Ok(f) => f,
        Err(e) => {
            return cors_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({"error": format!("打开文件失败：{e}")}),
            )
        }
    };
    let mut file = file;
    if start > 0 {
        use tokio::io::AsyncSeekExt;
        if let Err(e) = file.seek(std::io::SeekFrom::Start(start)).await {
            return cors_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({"error": format!("seek 失败：{e}")}),
            );
        }
    }

    let body = Body::from_stream({
        // 边发边记账：发送方自己的进度条靠这里更新（否则只有 0% 和 100% 两个状态）
        let db = state.db.clone();
        let xid = share.xfer_id.clone();
        let mut sent = start;
        futures_util::StreamExt::map(ReaderStream::new(file), move |item| {
            if let Ok(ref b) = item {
                let before = sent;
                sent += b.len() as u64;
                if before / STEP != sent / STEP {
                    let _ = db.update_transfer(&xid, "downloading", sent as i64);
                }
            }
            item
        })
    });
    let len = total - start;
    let status = if start > 0 { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
    let mut resp = (status, body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from_str(&len.to_string()).unwrap());
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if start > 0 {
        h.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {start}-{}/{total}", total - 1)).unwrap(),
        );
    }
    for (k, v) in super::cors_header_pairs() {
        h.insert(k, v);
    }
    resp
}

// ---------------- admin（本机 UI） ----------------

#[derive(Deserialize)]
pub struct SendBody {
    pub friend_id: String,
    pub path: String,
}

pub async fn admin_send(State(state): State<NetState>, Json(body): Json<SendBody>) -> Response {
    match send_file(&state, &body.friend_id, Path::new(&body.path)).await {
        Ok((xfer_id, size)) => cors_json(
            StatusCode::OK,
            &serde_json::json!({"ok": true, "xfer_id": xfer_id, "size": size}),
        ),
        Err(e) => cors_json(StatusCode::BAD_GATEWAY, &serde_json::json!({"error": e})),
    }
}

/// 发送一个文件给好友：算 sha256 → 登记 share → 发 offer（真正的字节由对方来拉）
pub async fn send_file(
    state: &NetState,
    friend_id: &str,
    path: &Path,
) -> Result<(String, u64), String> {
    send_file_named(state, friend_id, path, None).await
}

/// 发一个文件；name_override 用于文件夹传输（保留相对路径）
pub async fn send_file_named(
    state: &NetState,
    friend_id: &str,
    path: &Path,
    name_override: Option<&str>,
) -> Result<(String, u64), String> {
    let friend = match state.db.get_friend(friend_id) {
        Ok(Some(f)) => f,
        _ => return Err("好友不存在".into()),
    };
    let path = path.to_path_buf();
    let meta = match tokio::fs::metadata(&path).await {
        Ok(m) if m.is_file() => m,
        _ => return Err("不是可读的普通文件".into()),
    };
    let size = meta.len();
    let name = match name_override {
        Some(n) => n.to_string(),
        None => path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string(),
    };

    // 签名前先跟对端对一次表（重启后 skew 归零，不对表会报「时间戳超出 60s 窗口」）
    state.refresh_skew(&friend).await;

    crate::llog!(
        "INFO",
        "[lanlink] 登记发送 {}（{size} 字节）→ {} ({}:{})",
        name,
        friend.name,
        friend.ip,
        friend.port
    );
    let sha = sha256_file(&path).await?;

    let xfer_id = uuid::Uuid::new_v4().to_string();
    let token = uuid::Uuid::new_v4().to_string();
    state.xfer.insert(
        &token,
        Share {
            path: path.clone(),
            size,
            sha256: sha.clone(),
            name: name.clone(),
            to: friend.id.clone(),
            xfer_id: xfer_id.clone(),
        },
    );

    let t = Transfer {
        id: xfer_id.clone(),
        friend_id: friend.id.clone(),
        name: name.clone(),
        size: size as i64,
        sha256: Some(sha.clone()),
        state: "offered".into(),
        done: 0,
        ts: now_ts(),
        local_path: Some(path.display().to_string()),
        direction: "out".into(),
    };
    let _ = state.db.add_transfer(&t);

    let ts = state.signed_ts();
    let path_sign = "/api/xfer/offer";
    let payload = serde_json::json!({
        "xfer_id": xfer_id,
        "token": token,
        "name": name,
        "size": size,
        "sha256": sha,
    });
    let raw = serde_json::to_vec(&payload).unwrap_or_default();
    let sig = auth::sign(&friend.secret, "POST", path_sign, &auth::body_digest(&raw), ts);
    let url = format!("http://{}:{}{}", friend.ip, friend.port, path_sign);

    let resp = state
        .http_xfer
        .post(url)
        .header("content-type", "application/json")
        .header("X-LL-Auth", format!("{}:{}:{}", state.cfg.device_id, ts, sig))
        .body(raw)
        .send()
        .await;

    match resp {
        Ok(r) if r.status().is_success() => Ok((xfer_id, size)),
        Ok(r) => {
            let txt = r.text().await.unwrap_or_default();
            let _ = state.db.update_transfer(&xfer_id, "failed", 0);
            Err(format!("对端拒绝：{txt}"))
        }
        Err(e) => {
            let _ = state.db.update_transfer(&xfer_id, "failed", 0);
            Err(format!("发送 offer 失败：{e}"))
        }
    }
}

pub async fn admin_transfers(State(state): State<NetState>) -> Response {
    match state.db.list_transfers(50) {
        Ok(v) => cors_json(StatusCode::OK, &v),
        Err(e) => cors_json(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"error": e})),
    }
}

/// admin 面：发整个文件夹
#[derive(Deserialize)]
pub struct FolderBody {
    pub friend_id: String,
    pub path: String,
}

pub async fn admin_send_folder(State(state): State<NetState>, Json(b): Json<FolderBody>) -> Response {
    match send_folder(&state, &b.friend_id, Path::new(&b.path)).await {
        Ok(v) => cors_json(StatusCode::OK, &v),
        Err(e) => cors_json(StatusCode::BAD_REQUEST, &serde_json::json!({ "error": e })),
    }
}

/// 发整个文件夹：递归收集，逐个 offer，名字带相对路径（接收方会建目录）
pub async fn send_folder(
    state: &NetState,
    friend_id: &str,
    dir: &Path,
) -> Result<serde_json::Value, String> {
    if !dir.is_dir() {
        return Err("不是文件夹".into());
    }
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    collect_files(dir, dir, &mut files, 0)?;
    if files.is_empty() {
        return Err("文件夹里没有文件".into());
    }
    if files.len() > 2000 {
        return Err(format!("文件太多（{} 个），上限 2000", files.len()));
    }
    let root_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("folder")
        .to_string();

    let mut sent = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for (p, rel) in files {
        let name = format!("{root_name}/{rel}");
        match send_file_named(state, friend_id, &p, Some(&name)).await {
            Ok(_) => sent += 1,
            Err(e) => failed.push(format!("{rel}：{e}")),
        }
    }
    Ok(serde_json::json!({ "sent": sent, "failed": failed }))
}

fn collect_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(PathBuf, String)>,
    depth: usize,
) -> Result<(), String> {
    if depth > 16 {
        return Ok(());
    }
    let rd = std::fs::read_dir(cur).map_err(|e| format!("读目录失败：{e}"))?;
    for entry in rd {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        if p.is_dir() {
            collect_files(root, &p, out, depth + 1)?;
        } else if p.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((p, rel));
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct IdBody {
    pub id: String,
}

fn fmt_bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KiB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", n as f64 / 1048576.0)
    } else {
        format!("{:.2} GiB", n as f64 / 1073741824.0)
    }
}

/// 设置接收限速：bytes_per_sec = 0 表示不限
#[derive(Deserialize)]
pub struct RateBody {
    pub bytes_per_sec: u64,
}

pub async fn admin_rate(State(state): State<NetState>, Json(b): Json<RateBody>) -> Response {
    let v = if b.bytes_per_sec == 0 {
        0
    } else {
        b.bytes_per_sec.clamp(64 * 1024, 2 * 1024 * 1024 * 1024)
    };
    state.rate_limit.store(v, Ordering::Relaxed);
    cors_json(StatusCode::OK, &serde_json::json!({ "ok": true, "bytes_per_sec": v }))
}

/// 暂停接收（保住 .part，之后可续传）
pub async fn admin_pause(State(state): State<NetState>, Json(b): Json<IdBody>) -> Response {
    state.xfer.ctl_of(&b.id).store(CTL_PAUSE, Ordering::Relaxed);
    cors_json(StatusCode::OK, &serde_json::json!({ "ok": true }))
}

/// 取消接收（删掉 .part）
pub async fn admin_cancel(State(state): State<NetState>, Json(b): Json<IdBody>) -> Response {
    state.xfer.ctl_of(&b.id).store(CTL_CANCEL, Ordering::Relaxed);
    cors_json(StatusCode::OK, &serde_json::json!({ "ok": true }))
}

/// 续传：从 .part 已下载的位置接着拉
pub async fn admin_resume(State(state): State<NetState>, Json(b): Json<IdBody>) -> Response {
    let t = match state.db.get_transfer(&b.id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return cors_json(
                StatusCode::NOT_FOUND,
                &serde_json::json!({ "error": "没有这条传输记录" }),
            )
        }
        Err(e) => {
            return cors_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &serde_json::json!({ "error": e }),
            )
        }
    };
    if t.direction != "in" {
        return cors_json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "只有接收中的传输能续传" }),
        );
    }
    let Some(token) = state.db.transfer_token(&t.id) else {
        return cors_json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({ "error": "缺 token，无法续传（请让对方重新发一次）" }),
        );
    };
    let friend = match state.db.get_friend(&t.friend_id) {
        Ok(Some(f)) => f,
        _ => {
            return cors_json(
                StatusCode::NOT_FOUND,
                &serde_json::json!({ "error": "好友不存在" }),
            )
        }
    };
    spawn_pull(&state, friend, t, token);
    cors_json(StatusCode::OK, &serde_json::json!({ "ok": true }))
}

#[derive(Deserialize)]
pub struct ClearBody {
    /// in / out / all
    pub dir: String,
}

/// 删一条传输记录（只删记录，磁盘上的文件不动）
pub async fn admin_delete_transfer(State(state): State<NetState>, Json(body): Json<IdBody>) -> Response {
    match state.db.delete_transfer(&body.id) {
        Ok(_) => cors_json(StatusCode::OK, &serde_json::json!({ "ok": true })),
        Err(e) => cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "error": format!("删除失败：{e}") }),
        ),
    }
}

/// 清空传输记录
pub async fn admin_clear_transfers(State(state): State<NetState>, Json(body): Json<ClearBody>) -> Response {
    let dir = match body.dir.as_str() {
        "in" | "out" | "all" => body.dir.as_str(),
        _ => "all",
    };
    match state.db.clear_transfers(dir) {
        Ok(n) => cors_json(StatusCode::OK, &serde_json::json!({ "ok": true, "deleted": n })),
        Err(e) => cors_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &serde_json::json!({ "error": format!("清空失败：{e}") }),
        ),
    }
}

// ---------------- 工具 ----------------

/// Windows 保留名 + 非法字符 + 结尾点/空格，全部处理掉；不接受任何路径分隔符
fn sanitize_segment(seg: &str) -> String {
    let mut s: String = seg
        .chars()
        .map(|c| if matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') || (c as u32) < 32 { '_' } else { c })
        .collect();
    s = s.trim().trim_end_matches(['.', ' ']).to_string();
    if s.is_empty() {
        s = "file.bin".into();
    }
    let stem_upper = s.split('.').next().unwrap_or("").to_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5",
                    "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
                    "LPT6", "LPT7", "LPT8", "LPT9"];
    if reserved.contains(&stem_upper.as_str()) {
        s = format!("_{s}");
    }
    if s.chars().count() > 180 {
        s = s.chars().take(180).collect();
    }
    s
}

pub fn sanitize_name(raw: &str) -> String {
    sanitize_segment(raw.rsplit(['/', '\\']).next().unwrap_or("file.bin"))
}

/// 发整个文件夹时用：保留相对路径（用 / 分隔），每段单独净化，丢掉 `..`
pub fn sanitize_rel(raw: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        parts.push(sanitize_segment(seg));
    }
    if parts.is_empty() {
        return "file.bin".into();
    }
    // 最多 16 层，防止变态深目录把路径撑爆
    if parts.len() > 16 {
        parts = parts.split_off(parts.len() - 16);
    }
    parts.join("/")
}

fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let path = Path::new(name);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    for i in 2..1000 {
        let cand = if ext.is_empty() {
            dir.join(format!("{stem} ({i})"))
        } else {
            dir.join(format!("{stem} ({i}).{ext}"))
        };
        if !cand.exists() {
            return cand;
        }
    }
    dir.join(format!("{stem}-{}.{ext}", now_ts()))
}

pub async fn sha256_file(path: &Path) -> Result<String, String> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<String, String> {
        use std::io::Read;
        let mut f = std::fs::File::open(&p).map_err(|e| format!("打开失败：{e}"))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let n = f.read(&mut buf).map_err(|e| format!("读取失败：{e}"))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>())
    })
    .await
    .map_err(|e| format!("任务失败：{e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_paths_and_reserved_names() {
        assert_eq!(sanitize_name("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_name("C:\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_name("CON"), "_CON");
        assert_eq!(sanitize_name("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_name("a<b>c:d\"e|f?g*h.txt"), "a_b_c_d_e_f_g_h.txt");
        assert_eq!(sanitize_name("trailing. "), "trailing");
        assert_eq!(sanitize_name(""), "file.bin");
        assert_eq!(sanitize_name(".."), "file.bin");
    }

    #[test]
    fn sanitize_keeps_chinese_names() {
        assert_eq!(sanitize_name("苏州遛娃攻略.pdf"), "苏州遛娃攻略.pdf");
    }

    #[test]
    fn unique_path_avoids_overwrite() {
        let dir = std::env::temp_dir().join(format!("ll-unique-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let first = unique_path(&dir, "a.txt");
        assert_eq!(first.file_name().unwrap(), "a.txt");
        std::fs::write(&first, b"x").unwrap();
        let second = unique_path(&dir, "a.txt");
        assert_eq!(second.file_name().unwrap(), "a (2).txt");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn share_registry_roundtrip() {
        let xs = XferState::default();
        xs.insert("t1", Share {
            path: PathBuf::from("C:\\x.bin"),
            size: 10,
            sha256: "abc".into(),
            name: "x.bin".into(),
            to: "friend".into(),
            xfer_id: "xid".into(),
        });
        assert_eq!(xs.get("t1").unwrap().size, 10);
        xs.remove("t1");
        assert!(xs.get("t1").is_none());
    }
}
