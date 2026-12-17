//! 配对（加好友）：6 位配对码 + 双方核对 + HKDF 派生共享密钥。
//!
//! 流程（A 主动，B 确认）：
//! 1. A 输入 B 的 IP 和配对码 → A 拉 B 的 /api/ping 拿到 B 的 id/port
//! 2. A → POST B:/api/friend/request {from_id,from_name,from_ip,code}
//! 3. B 的 UI 弹出"A(192.168.x.x) 请求加好友，配对码 482913"，人工核对
//! 4. B → POST A:/api/friend/accept {from_id:B, from_name, code}
//! 5. 双方 HKDF(码, 两个 id) 得到同一把 32B 密钥，各自落库

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::auth;
use super::{cors_json, NetState};
use crate::db::{now_ts, Friend, PendingPair};

/// 同一 IP 允许的失败次数与封禁时长
const MAX_FAILS: u32 = 3;
const LOCK_FOR: Duration = Duration::from_secs(600);

#[derive(Default)]
pub struct RateLimiter {
    /// ip -> (失败次数, 首次失败时间, 锁定到期时间)
    inner: Mutex<HashMap<IpAddr, (u32, Instant, Option<Instant>)>>,
}

impl RateLimiter {
    pub fn is_locked(&self, ip: IpAddr) -> bool {
        let m = self.inner.lock().unwrap();
        matches!(m.get(&ip).and_then(|v| v.2), Some(until) if Instant::now() < until)
    }

    pub fn record_fail(&self, ip: IpAddr) {
        let mut m = self.inner.lock().unwrap();
        let e = m.entry(ip).or_insert((0, Instant::now(), None));
        // 窗口外的计数清零
        if e.1.elapsed() > LOCK_FOR {
            *e = (0, Instant::now(), None);
        }
        e.0 += 1;
        if e.0 >= MAX_FAILS {
            e.2 = Some(Instant::now() + LOCK_FOR);
        }
    }

    pub fn record_ok(&self, ip: IpAddr) {
        self.inner.lock().unwrap().remove(&ip);
    }
}

#[derive(Deserialize)]
pub struct RequestBody {
    pub from_id: String,
    pub from_name: String,
    pub from_ip: Option<String>,
    /// 发起方的对等端口（可能不是默认值：端口会跨保留块扫描）
    #[serde(default)]
    pub from_port: u16,
    pub code: String,
    pub ts: i64,
}

#[derive(Deserialize)]
pub struct AcceptBody {
    pub from_id: String,
    pub from_name: String,
    pub code: String,
}

#[derive(Serialize)]
struct OkResp {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn ok() -> Response {
    cors_json(StatusCode::OK, &OkResp { ok: true, error: None })
}

fn fail(code: StatusCode, msg: &str) -> Response {
    cors_json(code, &OkResp { ok: false, error: Some(msg.to_string()) })
}

fn client_ip(headers: &HeaderMap) -> IpAddr {
    // 局域网直连，用 socket 对端地址更可靠；这里没有 ConnectInfo，退化为头部/本机
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

/// 端口不可知时扫描对端：对每个候选端口发一次 `/api/ping`（纯出站请求）。
/// 只认能返回合法 JSON 的端口，避免把别的服务当成 LanLink；跳过自己（同机多实例时会出现）。
async fn find_peer_port(state: &NetState, host: &str, ports: &[u16]) -> Option<(u16, PeerPing)> {
    use std::time::Duration;
    let cli = reqwest::Client::builder()
        .timeout(Duration::from_millis(700))
        .build()
        .ok()?;

    for chunk in ports.chunks(40) {
        let mut set = tokio::task::JoinSet::new();
        for &p in chunk {
            let h = host.to_string();
            let c = cli.clone();
            set.spawn(async move {
                let url = format!("http://{h}:{p}/api/ping");
                let r = c.get(url).send().await.ok()?;
                if !r.status().is_success() {
                    return None;
                }
                let v: PeerPing = r.json().await.ok()?;
                Some((p, v))
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some((p, v))) = res {
                if v.id != state.cfg.device_id {
                    set.abort_all();
                    if v.ts > 0 {
                        state.learn_skew(v.ts);
                    }
                    return Some((p, v));
                }
            }
        }
    }
    None
}

/// 对端请求加好友：只入队，不自动同意
pub async fn friend_request(
    State(state): State<NetState>,
    headers: HeaderMap,
    Json(body): Json<RequestBody>,
) -> Response {
    let ip = client_ip(&headers);
    if state.rate.is_locked(ip) {
        return fail(StatusCode::TOO_MANY_REQUESTS, "尝试次数过多，请 10 分钟后再试");
    }
    if !auth::ts_fresh(body.ts, now_ts()) {
        state.rate.record_fail(ip);
        return fail(StatusCode::BAD_REQUEST, "时间戳过期（检查两台机器时钟）");
    }
    if body.code.len() != 6 || !body.code.chars().all(|c| c.is_ascii_digit()) {
        state.rate.record_fail(ip);
        return fail(StatusCode::BAD_REQUEST, "配对码必须是 6 位数字");
    }
    if body.from_id == state.cfg.device_id {
        return fail(StatusCode::BAD_REQUEST, "不能加自己为好友");
    }

    let pending = PendingPair {
        id: body.from_id.clone(),
        name: body.from_name.clone(),
        ip: body.from_ip.unwrap_or_else(|| ip.to_string()),
        port: body.from_port,
        code: body.code.clone(),
        created_at: now_ts(),
    };
    if let Err(e) = state.db.add_pending(&pending) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("保存请求失败：{e}"));
    }
    state.rate.record_ok(ip);
    crate::llog!("INFO", "[lanlink] 收到加好友请求：{} ({})", pending.name, pending.ip);
    ok()
}

/// 对端同意：A 收到 B 的回执，双方各自落库
pub async fn friend_accept(
    State(state): State<NetState>,
    headers: HeaderMap,
    Json(body): Json<AcceptBody>,
) -> Response {
    let ip = client_ip(&headers);
    if state.rate.is_locked(ip) {
        return fail(StatusCode::TOO_MANY_REQUESTS, "尝试次数过多，请 10 分钟后再试");
    }
    // A 侧：必须是自己发出去过的请求，且配对码一致
    let Some(out) = state
        .db
        .take_outgoing(&body.from_id)
        .ok()
        .flatten()
    else {
        state.rate.record_fail(ip);
        return fail(StatusCode::FORBIDDEN, "没有对应的待确认请求");
    };
    if out.code != body.code {
        state.rate.record_fail(ip);
        return fail(StatusCode::FORBIDDEN, "配对码不一致");
    }

    let secret = auth::derive_secret(&body.code, &state.cfg.device_id, &body.from_id);
    // 保留用户自己起过的备注名，别被重新配对清掉
    let remark = state
        .db
        .get_friend(&body.from_id)
        .ok()
        .flatten()
        .map(|f| f.remark)
        .unwrap_or_default();
    let f = Friend {
        id: body.from_id.clone(),
        name: body.from_name.clone(),
        remark,
        ip: out.ip.clone(),
        port: out.port,
        secret: secret.to_vec(),
        last_seen: now_ts(),
        online: true,
    };
    if let Err(e) = state.db.upsert_friend(&f) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("保存好友失败：{e}"));
    }
    state.rate.record_ok(ip);
    crate::llog!("INFO", "[lanlink] 好友已建立：{} ({})", f.name, f.ip);
    ok()
}

// ---------- admin 侧（本机 UI 调用，token 校验在 mod.rs 中间件里） ----------

#[derive(Serialize)]
pub struct StartReq {
    pub ip: String,
    pub port: u16,
    pub code: String,
}

#[derive(Deserialize)]
pub struct StartBody {
    pub ip: String,
    pub code: String,
}

#[derive(Deserialize)]
struct PeerPing {
    id: String,
    name: String,
    port: u16,
    #[serde(default)]
    ts: i64,
}

/// 试一次 /api/ping；任何失败都返回 None（由上层决定扫描还是报错）
async fn try_ping(state: &NetState, host: &str, port: u16) -> Option<PeerPing> {
    let url = format!("http://{host}:{port}/api/ping");
    match state.http.get(url).send().await {
        Ok(r) if r.status().is_success() => {
            let v: PeerPing = r.json().await.ok()?;
            if v.ts > 0 {
                state.learn_skew(v.ts);
            }
            Some(v)
        }
        _ => None,
    }
}

/// A 侧发起：探测对端 → 发请求 → 记下自己的配对码等待回执
pub async fn admin_start(State(state): State<NetState>, Json(body): Json<StartBody>) -> Response {
    if body.code.len() != 6 || !body.code.chars().all(|c| c.is_ascii_digit()) {
        return fail(StatusCode::BAD_REQUEST, "配对码必须是 6 位数字");
    }
    // 允许传 "192.168.1.9" 或 "192.168.1.9:46000"；端口缺省用首选值
    let (host, given_port) = match body.ip.rsplit_once(':') {
        Some((h, p)) => (h.trim().to_string(), p.trim().parse::<u16>().ok()),
        None => (body.ip.trim().to_string(), None),
    };
    if host.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "地址不能为空");
    }
    // 先按用户给的端口试；没给端口、或给了但试不通，就扫一遍候选端口。
    // 扫描是纯出站 TCP connect，对方不需要开入站权限——这正是"无管理员权限"场景的活路。
    let mut ping: Option<PeerPing> = None;
    if let Some(p) = given_port {
        ping = try_ping(&state, &host, p).await;
        if ping.is_none() {
            crate::llog!("INFO", "[lanlink] {host}:{p} 没有应答，开始扫描候选端口");
        }
    }
    if ping.is_none() {
        let cands = super::candidates(super::PEER_PORT_PREFERRED, 0);
        match find_peer_port(&state, &host, &cands).await {
            Some((p, v)) => {
                crate::llog!("INFO", "[lanlink] 扫描到对端在 {host}:{p}");
                ping = Some(v);
            }
            None => {
                return fail(
                    StatusCode::BAD_GATEWAY,
                    &format!(
                        "在 {host} 上没找到 LanLink（扫了 {} 个端口）。确认对方已启动、两台机器同网段，且对方允许了入站（防火墙）",
                        cands.len()
                    ),
                )
            }
        }
    }
    let Some(ping) = ping else {
        return fail(StatusCode::BAD_GATEWAY, "对端端口有应答但不是 LanLink");
    };

    if ping.id == state.cfg.device_id {
        return fail(
            StatusCode::BAD_REQUEST,
            "对方设备 ID 与本机完全相同：多半是把绿色版整个文件夹（含 config.json）拷到了另一台机器，两台共用了一个身份。删掉对方的 config.json 和 lanlink.db 再启动，让它重新生成",
        );
    }

    let payload = RequestBody {
        from_id: state.cfg.device_id.clone(),
        from_name: state.cfg.device_name.clone(),
        from_ip: crate::identity::local_ip().map(|i| i.to_string()),
        from_port: state.peer_port(),
        code: body.code.clone(),
        ts: state.signed_ts(),
    };
    let url = format!("http://{host}:{}/api/friend/request", ping.port);
    let sent = state
        .http
        .post(url)
        .json(&serde_json::json!({
            "from_id": payload.from_id,
            "from_name": payload.from_name,
            "from_ip": payload.from_ip,
            "from_port": payload.from_port,
            "code": payload.code,
            "ts": payload.ts,
        }))
        .send()
        .await;

    match sent {
        Ok(r) if r.status().is_success() => {
            let rec = crate::db::OutgoingPair {
                id: ping.id.clone(),
                name: ping.name.clone(),
                ip: host.clone(),
                port: ping.port,
                code: body.code.clone(),
                created_at: now_ts(),
            };
            if let Err(e) = state.db.add_outgoing(&rec) {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("记录请求失败：{e}"));
            }
            cors_json(
                StatusCode::OK,
                &serde_json::json!({
                    "ok": true,
                    "peer": { "id": ping.id, "name": ping.name, "port": ping.port },
                    "note": "请求已送达，等对方在界面上核对配对码并同意"
                }),
            )
        }
        Ok(r) => {
            let code = r.status();
            let body = r.text().await.unwrap_or_default();
            fail(
                StatusCode::BAD_GATEWAY,
                &format!("对端拒绝 {code}：{body}"),
            )
        }
        Err(e) => fail(StatusCode::BAD_GATEWAY, &format!("发送失败：{e}")),
    }
}

#[derive(Deserialize)]
pub struct AcceptAdminBody {
    pub id: String,
}

#[derive(Deserialize)]
pub struct RefreshBody {
    pub id: String,
}

/// 好友地址失效（对方重启后端口变了）时重新探测并更新
pub async fn admin_refresh(State(state): State<NetState>, Json(body): Json<RefreshBody>) -> Response {
    let Some(f) = state.db.get_friend(&body.id).ok().flatten() else {
        return fail(StatusCode::NOT_FOUND, "好友不存在");
    };
    // 先试老端口，不行再扫
    let mut found = match try_ping(&state, &f.ip, f.port).await {
        Some(_) => Some(f.port),
        None => find_peer_port(&state, &f.ip, &super::candidates(super::PEER_PORT_PREFERRED, 0))
            .await
            .map(|(p, _)| p),
    };
    if let Some(p) = found {
        if try_ping(&state, &f.ip, p).await.is_none() {
            found = None;
        }
    }
    match found {
        Some(p) => {
            let mut nf = f.clone();
            nf.port = p;
            if let Err(e) = state.db.upsert_friend(&nf) {
                return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("更新失败：{e}"));
            }
            crate::llog!("INFO", "[lanlink] 好友 {} 端口更新为 {p}", f.name);
            cors_json(StatusCode::OK, &serde_json::json!({"ok": true, "port": p}))
        }
        None => fail(
            StatusCode::BAD_GATEWAY,
            &format!("没在 {} 上找到对方（可能未启动）", f.ip),
        ),
    }
}

#[derive(Deserialize)]
pub struct RemarkBody {
    pub id: String,
    pub remark: String,
}

#[derive(Deserialize)]
pub struct IdBody {
    pub id: String,
}

/// 删除好友（只删本机记录，不通知对方）
pub async fn admin_delete_friend(State(state): State<NetState>, Json(body): Json<IdBody>) -> Response {
    match state.db.delete_friend(&body.id) {
        Ok(_) => {
            crate::llog!("INFO", "[lanlink] 已删除好友 {}", body.id);
            cors_json(StatusCode::OK, &serde_json::json!({ "ok": true }))
        }
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("删除失败：{e}")),
    }
}

/// 改好友备注名（只存本地，不同步给对方）
pub async fn admin_set_remark(State(state): State<NetState>, Json(body): Json<RemarkBody>) -> Response {
    if state.db.get_friend(&body.id).ok().flatten().is_none() {
        return fail(StatusCode::NOT_FOUND, "好友不存在");
    }
    match state.db.set_friend_remark(&body.id, body.remark.trim()) {
        Ok(_) => cors_json(StatusCode::OK, &serde_json::json!({ "ok": true })),
        Err(e) => fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("保存失败：{e}")),
    }
}

/// B 侧同意：派生密钥 → 存好友 → 回执给 A
pub async fn admin_accept(State(state): State<NetState>, Json(body): Json<AcceptAdminBody>) -> Response {
    let Some(p) = state.db.take_pending(&body.id).ok().flatten() else {
        return fail(StatusCode::NOT_FOUND, "没有这条待确认请求");
    };
    let secret = auth::derive_secret(&p.code, &state.cfg.device_id, &p.id);
    let remark = state
        .db
        .get_friend(&p.id)
        .ok()
        .flatten()
        .map(|f| f.remark)
        .unwrap_or_default();
    let f = Friend {
        id: p.id.clone(),
        name: p.name.clone(),
        remark,
        ip: p.ip.clone(),
        port: if p.port == 0 { super::PEER_PORT_PREFERRED } else { p.port },
        secret: secret.to_vec(),
        last_seen: now_ts(),
        online: false,
    };
    if let Err(e) = state.db.upsert_friend(&f) {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, &format!("保存好友失败：{e}"));
    }

    let url = format!("http://{}:{}/api/friend/accept", p.ip, f.port);
    let sent = state
        .http
        .post(url)
        .json(&serde_json::json!({
            "from_id": state.cfg.device_id,
            "from_name": state.cfg.device_name,
            "code": p.code,
        }))
        .send()
        .await;
    match sent {
        Ok(r) if r.status().is_success() => cors_json(
            StatusCode::OK,
            &serde_json::json!({ "ok": true, "friend": { "id": f.id, "name": f.name } }),
        ),
        Ok(r) => fail(
            StatusCode::BAD_GATEWAY,
            &format!("已保存好友，但回执失败（{}），对方可能仍显示未添加", r.status()),
        ),
        Err(e) => fail(
            StatusCode::BAD_GATEWAY,
            &format!("已保存好友，但回执发不出去：{e}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn rate_limiter_locks_after_three_failures() {
        let rl = RateLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        assert!(!rl.is_locked(ip));
        rl.record_fail(ip);
        rl.record_fail(ip);
        assert!(!rl.is_locked(ip), "两次失败还不该锁");
        rl.record_fail(ip);
        assert!(rl.is_locked(ip), "三次失败必须锁");
    }

    #[test]
    fn success_clears_failures() {
        let rl = RateLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9));
        rl.record_fail(ip);
        rl.record_fail(ip);
        rl.record_ok(ip);
        rl.record_fail(ip);
        rl.record_fail(ip);
        assert!(!rl.is_locked(ip), "成功后计数应清零");
    }
}
