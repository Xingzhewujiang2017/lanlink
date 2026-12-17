//! 双监听器：admin 只绑 127.0.0.1（本机 UI 用，带一次性 token），
//! 对等面绑 0.0.0.0（局域网可见，配对后走 HMAC 鉴权）。
//! 方案 v2 第 2 节：一个端口同时当 admin 是漏洞，局域网里任何人都能改配置。
//!
//! 端口选择：Windows 上 Hyper-V/WSL2/Docker 的 winnat 会整块保留端口
//! （本机实测 41890–45985 全部 bind 失败，错误 10048，而 netstat 里没有任何进程），
//! 所以候选端口必须跨块扫描，且跳过 admin 端口。

pub mod auth;
pub mod firewall;
pub mod mobile;
pub mod msg;
pub mod pair;
pub mod xfer;

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Serialize;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;

use crate::db::{now_ts, Db};
use crate::identity::{self, Config};

/// admin 端口首选值（只绑回环，不对外）
pub const ADMIN_PORT_PREFERRED: u16 = 46001;
/// 对等端口首选值（仅作为首选，实际会跨保留块扫描）
pub const PEER_PORT_PREFERRED: u16 = 46000;

#[derive(Clone)]
pub struct NetState {
    pub cfg: Arc<Config>,
    pub admin_token: String,
    pub db: Arc<Db>,
    pub rate: Arc<pair::RateLimiter>,
    pub replay: Arc<auth::ReplayGuard>,
    pub xfer: Arc<xfer::XferState>,
    pub http: reqwest::Client,
    /// 传输专用：不能带 8s 超时，否则大文件必然被掐断
    pub http_xfer: reqwest::Client,
    /// 与对端时钟的偏差（秒）：签名时间戳用它校正，两台机器不需要对时
    pub skew: Arc<AtomicI64>,
    /// 接收限速：字节/秒，0 = 不限
    pub rate_limit: Arc<AtomicU64>,
    /// 手机版 PIN（每次启动随机 6 位，显示在桌面上）
    pub mobile_pin: String,
    pub pin_guard: Arc<mobile::PinGuard>,
    peer_port: Arc<RwLock<u16>>,
    admin_port: Arc<RwLock<u16>>,
    listen_error: Arc<RwLock<Option<String>>>,
    firewall: Arc<RwLock<firewall::FirewallStatus>>,
}

#[derive(Serialize, Clone)]
pub struct NetStatus {
    pub peer_port: u16,
    pub peer_listening: bool,
    pub listen_error: Option<String>,
    pub admin_port: u16,
    pub local_ip: Option<String>,
    pub firewall: firewall::FirewallStatus,
    /// 手机版 PIN 与地址，界面上给用户看
    pub mobile_pin: String,
    pub mobile_url: Option<String>,
    pub rate_limit: u64,
}

#[derive(Serialize, serde::Deserialize)]
struct PingResp {
    id: String,
    name: String,
    version: String,
    port: u16,
    ts: u64,
}

#[derive(Serialize)]
struct ApiError {
    error: String,
}

impl NetState {
    pub fn new(cfg: Config, db: Arc<Db>) -> Self {
        // 每次启动换一个 admin token：即使被别的东西猜到端口也进不来
        // （自动化测试可用 LANLINK_ADMIN_TOKEN 固定，正常运行时不存在该环境变量）
        let admin_token = std::env::var("LANLINK_ADMIN_TOKEN")
            .ok()
            .filter(|t| t.len() >= 16)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let port = cfg.port;
        Self {
            cfg: Arc::new(cfg),
            admin_token,
            db,
            rate: Arc::new(pair::RateLimiter::default()),
            replay: Arc::new(auth::ReplayGuard::default()),
            xfer: Arc::new(xfer::XferState::default()),
            skew: Arc::new(AtomicI64::new(0)),
            rate_limit: Arc::new(AtomicU64::new(0)),
            mobile_pin: format!("{:06}", uuid::Uuid::new_v4().as_u128() % 1_000_000),
            pin_guard: Arc::new(mobile::PinGuard::default()),
            // 传输客户端：不设总超时（大文件走慢链路可能几小时），只设
            // 连接超时 + 读空闲超时（120s 没有任何字节才算断）
            http_xfer: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                .read_timeout(std::time::Duration::from_secs(120))
                .build()
                .expect("构建传输客户端"),
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(8))
                .build()
                .expect("构建 HTTP 客户端"),
            peer_port: Arc::new(RwLock::new(port)),
            admin_port: Arc::new(RwLock::new(ADMIN_PORT_PREFERRED)),
            listen_error: Arc::new(RwLock::new(None)),
            firewall: Arc::new(RwLock::new(firewall::FirewallStatus::default())),
        }
    }

    pub fn peer_port(&self) -> u16 {
        *self.peer_port.read().unwrap()
    }

    pub fn admin_port(&self) -> u16 {
        *self.admin_port.read().unwrap()
    }

    /// 外部（一键放行后）刷新防火墙自检结果
    pub fn set_firewall(&self, st: firewall::FirewallStatus) {
        *self.firewall.write().unwrap() = st;
    }

    /// 用与对端的时钟偏差校正后的"现在"。局域网机器时钟差几分钟很常见，
    /// 签名里的时间戳用它，两台机器就不需要对时。
    pub fn signed_ts(&self) -> i64 {
        now_ts() + self.skew.load(Ordering::Relaxed)
    }

    /// 发签名请求前先跟对端对一次表（局域网里 1 毫秒的事）。
    ///
    /// 为什么必须每次都对：`skew` 只存在内存里，程序一重启就归零；
    /// 而两台的时钟可能差几分钟，这时签出去的时间戳会被对方判
    /// 「时间戳超出 60s 窗口（检查两台机器时钟）」。对一次表就永久解决，
    /// 而且换了 Wi-Fi/休眠唤醒导致时钟漂移也能自愈。
    pub async fn refresh_skew(&self, friend: &crate::db::Friend) {
        let url = format!("http://{}:{}/api/ping", friend.ip, friend.port);
        // 用传输客户端（无 8s 总超时）：对端正在校验大文件时 ping 也可能慢
        if let Ok(r) = self.http_xfer.get(&url).send().await {
            if let Ok(v) = r.json::<PingResp>().await {
                // 只认自己那个对端，别被别的设备带偏
                if v.id == friend.id {
                    self.learn_skew(v.ts as i64);
                }
            }
        }
    }

    /// 从对端响应里学到时钟偏差
    pub fn learn_skew(&self, peer_ts: i64) {
        let d = peer_ts - now_ts();
        self.skew.store(d, Ordering::Relaxed);
        if d.abs() > 5 {
            crate::llog!("INFO", "[lanlink] 对端时钟差 {d} 秒，已自动校正");
        }
    }

    pub fn status(&self) -> NetStatus {
        let err = self.listen_error.read().unwrap().clone();
        NetStatus {
            peer_port: self.peer_port(),
            peer_listening: err.is_none(),
            listen_error: err,
            admin_port: self.admin_port(),
            local_ip: identity::local_ip().map(|ip| ip.to_string()),
            firewall: self.firewall.read().unwrap().clone(),
            mobile_pin: self.mobile_pin.clone(),
            mobile_url: identity::local_ip().map(|ip| format!("http://{ip}:{}/m", self.peer_port())),
            rate_limit: self.rate_limit(),
        }
    }

    pub fn rate_limit(&self) -> u64 {
        self.rate_limit.load(Ordering::Relaxed)
    }
}

/// 候选端口：先试配置值附近，再**稀疏扫一大片**。
///
/// 为什么必须稀疏扫：Windows 的 Hyper-V/WSL2(winnat) 保留块**每次开机重新随机**——
/// 实测 2026-11-29 是 41890–45985，重启后变成 44620–48715，硬编码"安全端口"必然翻车。
/// 顺序试 45k 个端口要 2 分钟，所以用质数步长稀疏取点，最坏 150 次尝试内必命中。
fn candidates(start: u16, skip: u16) -> Vec<u16> {
    let mut v: Vec<u16> = Vec::new();
    let mut push = |p: u16, v: &mut Vec<u16>| {
        if p != skip && p != 0 && !v.contains(&p) {
            v.push(p);
        }
    };
    // 1) 配置值附近（保留块挪走了就能继续用老端口）
    for p in start..start.saturating_add(40) {
        push(p, &mut v);
    }
    // 2) 稀疏跨块：优先 46000→64000（高位更像常规应用），再兜 20000→46000
    let mut p: u32 = PEER_PORT_PREFERRED as u32;
    while p < 64000 {
        push(p as u16, &mut v);
        p += 367;
    }
    let mut p: u32 = 20000;
    while p < 46000 {
        push(p as u16, &mut v);
        p += 367;
    }
    // 3) 几个惯用高位再兜一次
    for p in [46000u16, 50000, 52000, 55000, 58000, 60000, 62000, 63000] {
        push(p, &mut v);
    }
    v
}

async fn bind_first(addr: Ipv4Addr, ports: &[u16]) -> Option<(TcpListener, u16)> {
    for &p in ports {
        if let Ok(l) = TcpListener::bind((addr, p)).await {
            return Some((l, p));
        }
    }
    None
}

/// admin 面路由（本机 UI 用）。抽成函数是为了能在单测里直接断言 OPTIONS 预检。
fn admin_router(state: NetState) -> Router {
    Router::new()
        .route("/api/status", get(admin_status).options(preflight))
        .route("/api/friends", get(admin_friends))
        .route("/api/pair/pending", get(admin_pending))
        .route("/api/pair/start", post(pair::admin_start).options(preflight))
        .route("/api/pair/accept", post(pair::admin_accept).options(preflight))
        .route("/api/friend/refresh", post(pair::admin_refresh).options(preflight))
        .route("/api/friend/remark", post(pair::admin_set_remark).options(preflight))
        .route("/api/friend/delete", post(pair::admin_delete_friend).options(preflight))
        .route("/api/transfer/delete", post(xfer::admin_delete_transfer).options(preflight))
        .route("/api/transfer/pause", post(xfer::admin_pause).options(preflight))
        .route("/api/transfer/cancel", post(xfer::admin_cancel).options(preflight))
        .route("/api/transfer/resume", post(xfer::admin_resume).options(preflight))
        .route("/api/rate", post(xfer::admin_rate).options(preflight))
        .route("/api/transfers/clear", post(xfer::admin_clear_transfers).options(preflight))
        .route("/api/send", post(xfer::admin_send).options(preflight))
        .route("/api/send_folder", post(xfer::admin_send_folder).options(preflight))
        .route("/api/transfers", get(xfer::admin_transfers))
        .route("/api/msg/send", post(msg::admin_send).options(preflight))
        .route("/api/messages", get(msg::admin_list))
        .with_state(state)
}

/// 对等面路由（局域网）
fn peer_router(state: NetState) -> Router {
    Router::new()
        .route("/api/ping", get(peer_ping).options(preflight))
        .route("/api/echo", get(peer_echo).options(preflight))
        .route("/api/xfer/offer", post(xfer::offer).options(preflight))
        .route("/api/xfer/complete", post(xfer::complete).options(preflight))
        .route("/xfer/{token}", get(xfer::serve).options(preflight))
        .route("/api/friend/request", post(pair::friend_request).options(preflight))
        .route("/api/friend/accept", post(pair::friend_accept).options(preflight))
        .route("/api/msg", post(msg::recv).options(preflight))
        .route("/api/xfer/abort", post(xfer::abort).options(preflight))
        .route("/m", get(mobile::page))
        .route("/m/auth", post(mobile::auth).options(preflight))
        .route("/m/list", get(mobile::list).options(preflight))
        .route("/m/dl/{name}", get(mobile::download).options(preflight))
        .route("/m/up/{name}", post(mobile::upload).options(preflight))
        .with_state(state)
}

/// 启动两个监听器 + 防火墙自检。调用方用 tauri::async_runtime::spawn。
pub async fn serve(state: NetState) {
    // 1) admin 面优先（UI 依赖它），只绑回环
    let admin_candidates = candidates(ADMIN_PORT_PREFERRED, state.cfg.port);
    let Some((admin_listener, admin_port)) = bind_first(Ipv4Addr::LOCALHOST, &admin_candidates).await
    else {
        let msg = "admin 端口全部绑定失败（回环也被占）".to_string();
        crate::llog!("INFO", "[lanlink] {msg}");
        *state.listen_error.write().unwrap() = Some(msg);
        return;
    };
    *state.admin_port.write().unwrap() = admin_port;

    // 2) 对等面：跨保留块扫描，跳过 admin 端口
    let peer_candidates = candidates(state.cfg.port, admin_port);
    let Some((peer_listener, peer_port)) = bind_first(Ipv4Addr::UNSPECIFIED, &peer_candidates).await
    else {
        let msg = format!("对等面端口全部绑定失败（已试 {} 个候选）", peer_candidates.len());
        crate::llog!("INFO", "[lanlink] {msg}");
        *state.listen_error.write().unwrap() = Some(msg);
        return;
    };
    *state.peer_port.write().unwrap() = peer_port;
    crate::llog!("INFO", "[lanlink] 对等面监听 0.0.0.0:{peer_port}（admin 127.0.0.1:{admin_port}）");

    // 配置里的端口在本机不可用时，把实际端口写回配置，保证别人记的地址下次还通
    if peer_port != state.cfg.port {
        let mut cfg = (*state.cfg).clone();
        cfg.port = peer_port;
        match cfg.save() {
            Ok(_) => crate::llog!("INFO", 
                "[lanlink] 配置端口 {} 不可用，已改用 {peer_port} 并写回配置",
                state.cfg.port
            ),
            Err(e) => crate::llog!("INFO", "[lanlink] 端口已改用 {peer_port}，但写回配置失败：{e}"),
        }
    }

    // 3) 防火墙自检（阻塞命令丢到阻塞线程池）
    let fw_state = state.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let st = firewall::check();
        crate::llog!("INFO", "[lanlink] 防火墙自检：{}", st.detail);
        *fw_state.firewall.write().unwrap() = st;
    });

    // 4) admin 服务
    let admin_app = admin_router(state.clone());
    tauri::async_runtime::spawn(async move {
        if let Err(e) = axum::serve(admin_listener, admin_app).await {
            crate::llog!("INFO", "[lanlink] admin 面退出：{e}");
        }
    });

    // 5) 对等面服务
    let peer_app = peer_router(state.clone());
    if let Err(e) = axum::serve(peer_listener, peer_app).await {
        crate::llog!("INFO", "[lanlink] 对等面退出：{e}");
        *state.listen_error.write().unwrap() = Some(format!("对等面退出：{e}"));
    }
}

/// 校验 X-LL-Auth：好友存在 → 时间窗 → 签名 → 防重放。任何一步失败都返回现成的响应。
pub fn check_auth(
    state: &NetState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<crate::db::Friend, Response> {
    let Some(raw) = headers.get("x-ll-auth").and_then(|v| v.to_str().ok()) else {
        return Err(cors_json(
            StatusCode::UNAUTHORIZED,
            &ApiError { error: "缺少 X-LL-Auth".into() },
        ));
    };
    let Some((id, ts, sig)) = auth::parse_auth_header(raw) else {
        return Err(cors_json(
            StatusCode::UNAUTHORIZED,
            &ApiError { error: "X-LL-Auth 格式错误".into() },
        ));
    };
    if !auth::ts_fresh(ts, now_ts()) {
        return Err(cors_json(
            StatusCode::UNAUTHORIZED,
            &ApiError { error: "时间戳超出 60s 窗口（检查两台机器时钟）".into() },
        ));
    }
    let Some(friend) = state.db.get_friend(&id).ok().flatten() else {
        return Err(cors_json(
            StatusCode::FORBIDDEN,
            &ApiError { error: "不是已配对的好友".into() },
        ));
    };
    let sha = auth::body_digest(body);
    if !auth::verify_sig(&friend.secret, method, path, &sha, ts, &sig) {
        return Err(cors_json(
            StatusCode::FORBIDDEN,
            &ApiError { error: "签名校验失败".into() },
        ));
    }
    if !state.replay.check_and_mark(&id, ts, &sig) {
        return Err(cors_json(
            StatusCode::CONFLICT,
            &ApiError { error: "重放请求".into() },
        ));
    }
    let _ = state.db.set_online(&id, true, now_ts());
    Ok(friend)
}

/// 给二进制响应补 CORS（浏览器拉流时也需要）
pub fn cors_header_pairs() -> Vec<(header::HeaderName, HeaderValue)> {
    cors_headers().to_vec()
}

fn cors_headers() -> [(header::HeaderName, HeaderValue); 3] {
    [
        (header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*")),
        (
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("x-ll-admin,x-ll-auth,content-type"),
        ),
        (header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET,POST,OPTIONS")),
    ]
}

/// 带 CORS 的 JSON 响应（浏览器端 UI/手机必须靠它）
pub fn cors_json<T: Serialize>(status: StatusCode, body: &T) -> Response {
    let mut r = (status, Json(body)).into_response();
    for (k, v) in cors_headers() {
        r.headers_mut().insert(k, v);
    }
    r
}

fn unauthorized() -> Response {
    cors_json(
        StatusCode::UNAUTHORIZED,
        &ApiError { error: "缺少或错误的 admin token".into() },
    )
}

fn admin_token_ok(state: &NetState, headers: &HeaderMap) -> bool {
    headers
        .get("x-ll-admin")
        .and_then(|v| v.to_str().ok())
        .map(|t| t == state.admin_token)
        .unwrap_or(false)
}

async fn admin_status(State(state): State<NetState>, headers: HeaderMap) -> Response {
    if !admin_token_ok(&state, &headers) {
        return unauthorized();
    }
    cors_json(StatusCode::OK, &state.status())
}

async fn admin_friends(State(state): State<NetState>, headers: HeaderMap) -> Response {
    if !admin_token_ok(&state, &headers) {
        return unauthorized();
    }
    match state.db.list_friends() {
        Ok(v) => cors_json(StatusCode::OK, &v),
        Err(e) => cors_json(StatusCode::INTERNAL_SERVER_ERROR, &ApiError { error: e }),
    }
}

async fn admin_pending(State(state): State<NetState>, headers: HeaderMap) -> Response {
    if !admin_token_ok(&state, &headers) {
        return unauthorized();
    }
    match state.db.list_pending() {
        Ok(v) => cors_json(StatusCode::OK, &v),
        Err(e) => cors_json(StatusCode::INTERNAL_SERVER_ERROR, &ApiError { error: e }),
    }
}

/// 对等面 ping：无鉴权但只返回公开信息（只用于"加好友前探测"）。
/// 必须带 CORS：手机浏览器和本机 WebView 的页面 origin 都不是这个端口，
/// 不带 CORS 头时浏览器会把响应直接拦掉（实测自测按钮报 Failed to fetch）。
async fn peer_ping(State(state): State<NetState>) -> Response {
    cors_json(
        StatusCode::OK,
        &PingResp {
            id: state.cfg.device_id.clone(),
            name: state.cfg.device_name.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            port: state.peer_port(),
            ts: now_ts() as u64,
        },
    )
}

/// 需要 HMAC 签名的回显接口：证明配对后双方密钥一致、签名与防重放都生效。
/// 请求头 `X-LL-Auth: <device_id>:<ts>:<hex sig>`，签名串 `GET|/api/echo|<sha256("")>|ts`
async fn peer_echo(State(state): State<NetState>, headers: HeaderMap) -> Response {
    let Some(raw) = headers.get("x-ll-auth").and_then(|v| v.to_str().ok()) else {
        return cors_json(StatusCode::UNAUTHORIZED, &ApiError { error: "缺少 X-LL-Auth".into() });
    };
    let Some((id, ts, sig)) = auth::parse_auth_header(raw) else {
        return cors_json(StatusCode::UNAUTHORIZED, &ApiError { error: "X-LL-Auth 格式错误".into() });
    };
    if !auth::ts_fresh(ts, now_ts()) {
        return cors_json(StatusCode::UNAUTHORIZED, &ApiError { error: "时间戳超出 60s 窗口".into() });
    }
    let Some(friend) = state.db.get_friend(&id).ok().flatten() else {
        return cors_json(StatusCode::FORBIDDEN, &ApiError { error: "不是已配对的好友".into() });
    };
    let sha = auth::body_digest(b"");
    if !auth::verify_sig(&friend.secret, "GET", "/api/echo", &sha, ts, &sig) {
        return cors_json(StatusCode::FORBIDDEN, &ApiError { error: "签名校验失败".into() });
    }
    if !state.replay.check_and_mark(&id, ts, &sig) {
        return cors_json(StatusCode::CONFLICT, &ApiError { error: "重放请求".into() });
    }
    let _ = state.db.set_online(&id, true, now_ts());
    cors_json(
        StatusCode::OK,
        &serde_json::json!({ "ok": true, "you": id, "name": friend.name, "ts": now_ts() }),
    )
}

/// 预检请求
async fn preflight() -> Response {
    let mut r = StatusCode::NO_CONTENT.into_response();
    for (k, v) in cors_headers() {
        r.headers_mut().insert(k, v);
    }
    r
}

fn now_ts_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state() -> NetState {
        let db = Arc::new(Db::open_memory().unwrap());
        NetState::new(
            Config {
                device_id: "test-id".into(),
                device_name: "test-box".into(),
                port: PEER_PORT_PREFERRED,
                recv_dir: "C:\\tmp".into(),
            },
            db,
        )
    }

    #[test]
    fn admin_token_is_random_per_start() {
        let a = test_state();
        let b = test_state();
        assert_ne!(a.admin_token, b.admin_token);
        assert_eq!(a.admin_token.len(), 36);
    }

    #[test]
    fn status_starts_without_error() {
        let s = test_state().status();
        assert!(s.peer_listening);
        assert!(s.admin_port > 0);
        assert!(s.listen_error.is_none());
    }

    #[test]
    fn admin_auth_rejects_missing_and_wrong_token() {
        let st = test_state();
        assert!(!admin_token_ok(&st, &HeaderMap::new()));

        let mut wrong = HeaderMap::new();
        wrong.insert("x-ll-admin", HeaderValue::from_static("nope"));
        assert!(!admin_token_ok(&st, &wrong));

        let mut good = HeaderMap::new();
        good.insert("x-ll-admin", HeaderValue::from_str(&st.admin_token).unwrap());
        assert!(admin_token_ok(&st, &good));
    }

    #[test]
    fn candidates_skip_admin_and_avoid_reserved_block() {
        // 起点落在 Windows 保留块内时，候选里必须出现保留块之外的安全端口
        let c = candidates(45888, ADMIN_PORT_PREFERRED);
        assert!(!c.contains(&ADMIN_PORT_PREFERRED), "候选必须跳过 admin 端口");
        assert!(c.contains(&PEER_PORT_PREFERRED), "必须包含 46000 这个惯用端口");
        let uniq: std::collections::HashSet<_> = c.iter().collect();
        assert_eq!(c.len(), uniq.len(), "候选不应重复");
    }

    #[test]
    fn candidates_span_a_wide_range_for_moving_reservations() {
        // 保留块每次开机随机挪动（实测 41890–45985 → 44620–48715），
        // 候选必须覆盖足够宽的区间，否则整块被占时全军覆没
        let c = candidates(46000, ADMIN_PORT_PREFERRED);
        let min = *c.iter().min().unwrap();
        let max = *c.iter().max().unwrap();
        assert!(c.len() >= 100, "候选太少：{}", c.len());
        assert!(max - min >= 40000, "覆盖区间太窄：{min}–{max}");
        // 至少要有 20 个点落在 48000 以上，才能跨过 4.6 万那一带的保留块
        assert!(c.iter().filter(|p| **p >= 48000).count() >= 20);
    }

    #[tokio::test]
    async fn every_post_route_answers_cors_preflight() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        // 这个 BUG 曾经上过线：前端 POST JSON 会先发 OPTIONS 预检，
        // 路由没注册 .options() 就返回 405，浏览器把响应直接拦掉，
        // 界面只显示 "TypeError: Failed to fetch"，curl 却一切正常。
        let st = test_state();
        let app = admin_router(st.clone());
        for path in ["/api/pair/start", "/api/pair/accept", "/api/send", "/api/status"] {
            let resp = app
                .clone()
                .oneshot(Request::builder().method("OPTIONS").uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT, "admin {path} 预检没通过");
            assert_eq!(
                resp.headers().get("access-control-allow-origin").unwrap(),
                "*",
                "admin {path} 缺 CORS 头"
            );
        }

        let peer = peer_router(st);
        for path in [
            "/api/friend/request",
            "/api/friend/accept",
            "/api/xfer/offer",
            "/api/xfer/complete",
            "/xfer/abc",
            "/api/echo",
        ] {
            let resp = peer
                .clone()
                .oneshot(Request::builder().method("OPTIONS").uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::NO_CONTENT, "peer {path} 预检没通过");
        }
    }

    #[test]
    fn skew_is_learned_and_applied() {
        let st = test_state();
        assert_eq!(st.skew.load(Ordering::Relaxed), 0);
        let peer = now_ts() + 120; // 对端快 2 分钟
        st.learn_skew(peer);
        let d = st.skew.load(Ordering::Relaxed);
        assert!((d - 120).abs() <= 1, "偏差应约等于 120 秒，实际 {d}");
        // 签名时间戳要对齐到对端的时钟
        assert!((st.signed_ts() - peer).abs() <= 1);
    }

    #[test]
    fn cors_json_carries_browser_headers() {
        let r = cors_json(StatusCode::OK, &serde_json::json!({"a":1}));
        assert_eq!(r.headers().get("access-control-allow-origin").unwrap(), "*");
        assert!(r.headers().get("access-control-allow-methods").is_some());
    }
}
