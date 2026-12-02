//! 配对密钥派生 + 请求签名 + 重放防护。
//!
//! 密钥不落地到别处，只存在本地 friends.secret；签名覆盖 方法|路径|body 摘要|时间戳，
//! 所以改任何一个字段都会验签失败。

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::Mutex;

type HmacSha256 = Hmac<Sha256>;

/// 时间戳允许的偏差（秒）：超窗即拒，防重放
pub const TS_WINDOW: i64 = 60;
/// 记住多少个已用过的 (id, ts) 组合
const REPLAY_CAP: usize = 1000;

/// 双方用同一个配对码派生同一把密钥；salt 用两个 id 排序拼接，保证两边算出来一样
pub fn derive_secret(code: &str, id_a: &str, id_b: &str) -> [u8; 32] {
    let (lo, hi) = if id_a <= id_b { (id_a, id_b) } else { (id_b, id_a) };
    let salt = format!("{lo}|{hi}");
    let hk = hkdf::Hkdf::<Sha256>::new(Some(salt.as_bytes()), code.as_bytes());
    let mut out = [0u8; 32];
    hk.expand(b"lanlink-v1", &mut out).expect("32 字节足够");
    out
}

pub fn body_digest(body: &[u8]) -> String {
    hex(&Sha256::digest(body))
}

/// 签名串：method|path|body_sha256|ts
pub fn signing_string(method: &str, path: &str, body_sha: &str, ts: i64) -> String {
    format!("{}|{}|{}|{}", method.to_uppercase(), path, body_sha, ts)
}

pub fn sign(secret: &[u8], method: &str, path: &str, body_sha: &str, ts: i64) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("任意长度密钥");
    mac.update(signing_string(method, path, body_sha, ts).as_bytes());
    hex(&mac.finalize().into_bytes())
}

pub fn verify_sig(secret: &[u8], method: &str, path: &str, body_sha: &str, ts: i64, sig: &str) -> bool {
    let expected = sign(secret, method, path, body_sha, ts);
    // 常数时间比较，避免按字节试探
    if expected.len() != sig.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in expected.as_bytes().iter().zip(sig.as_bytes()) {
        diff |= a ^ b;
    }
    diff == 0
}

pub fn ts_fresh(ts: i64, now: i64) -> bool {
    (now - ts).abs() <= TS_WINDOW
}

/// 解析 `X-LL-Auth: <device_id>:<ts>:<hex sig>`
pub fn parse_auth_header(v: &str) -> Option<(String, i64, String)> {
    let mut it = v.rsplitn(3, ':');
    let sig = it.next()?;
    let ts = it.next()?.parse::<i64>().ok()?;
    let id = it.next()?.to_string();
    if id.is_empty() || sig.is_empty() {
        return None;
    }
    Some((id, ts, sig.to_string()))
}

/// 已用过的 (id,ts) 组合，超出窗口的自动淘汰
#[derive(Default)]
pub struct ReplayGuard {
    seen: Mutex<VecDeque<(String, i64, String)>>,
}

impl ReplayGuard {
    /// 第一次见到返回 true；重放返回 false。
    /// 键是 (设备, 时间戳, 签名)。签名覆盖 method|path|body_sha256|ts，
    /// 所以"同一秒内发 8 个文件"这类不同 body 的请求不会被误判成重放；
    /// 而真正的重放（原样再发一次）签名完全相同，仍会被拒。
    pub fn check_and_mark(&self, id: &str, ts: i64, sig: &str) -> bool {
        let mut q = self.seen.lock().unwrap();
        if q.iter().any(|(i, t, p)| i == id && *t == ts && p == sig) {
            return false;
        }
        q.push_back((id.to_string(), ts, sig.to_string()));
        while q.len() > REPLAY_CAP {
            q.pop_front();
        }
        true
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_derive_same_secret_regardless_of_order() {
        let a = derive_secret("482913", "id-aaa", "id-bbb");
        let b = derive_secret("482913", "id-bbb", "id-aaa");
        assert_eq!(a, b, "salt 排序后两边必须一致");
    }

    #[test]
    fn different_code_gives_different_secret() {
        let a = derive_secret("482913", "x", "y");
        let b = derive_secret("482914", "x", "y");
        assert_ne!(a, b);
    }

    #[test]
    fn signature_detects_tampering_in_every_field() {
        let s = derive_secret("123456", "a", "b");
        let sha = body_digest(b"{\"x\":1}");
        let ts = 1_700_000_000;
        let good = sign(&s, "POST", "/api/msg", &sha, ts);

        assert!(verify_sig(&s, "POST", "/api/msg", &sha, ts, &good));
        assert!(!verify_sig(&s, "GET", "/api/msg", &sha, ts, &good), "方法被改必须失败");
        assert!(!verify_sig(&s, "POST", "/api/xfer", &sha, ts, &good), "路径被改必须失败");
        assert!(!verify_sig(&s, "POST", "/api/msg", &body_digest(b"{\"x\":2}"), ts, &good), "body 被改必须失败");
        assert!(!verify_sig(&s, "POST", "/api/msg", &sha, ts + 1, &good), "时间戳被改必须失败");
    }

    #[test]
    fn wrong_secret_fails() {
        let a = derive_secret("123456", "a", "b");
        let b = derive_secret("654321", "a", "b");
        let sha = body_digest(b"");
        let ts = 1_700_000_000;
        assert!(!verify_sig(&b, "GET", "/api/ping", &sha, ts, &sign(&a, "GET", "/api/ping", &sha, ts)));
    }

    #[test]
    fn timestamp_window_rejects_old_and_future() {
        let now = 1_700_000_000;
        assert!(ts_fresh(now, now));
        assert!(ts_fresh(now - 59, now));
        assert!(!ts_fresh(now - 61, now));
        assert!(!ts_fresh(now + 61, now));
    }

    #[test]
    fn auth_header_parses_and_rejects_garbage() {
        let (id, ts, sig) = parse_auth_header("dev-1:1700000000:abcdef").unwrap();
        assert_eq!(id, "dev-1");
        assert_eq!(ts, 1_700_000_000);
        assert_eq!(sig, "abcdef");
        assert!(parse_auth_header("no-colons").is_none());
        assert!(parse_auth_header(":1:x").is_none());
        assert!(parse_auth_header("id:notanumber:x").is_none());
    }

    #[test]
    fn replay_guard_blocks_second_use() {
        let g = ReplayGuard::default();
        assert!(g.check_and_mark("dev-1", 100, "sig-aaa"));
        assert!(!g.check_and_mark("dev-1", 100, "sig-aaa"), "同一请求第二次必须拒绝");
        assert!(g.check_and_mark("dev-1", 101, "sig-aaa"), "新时间戳应放行");
        assert!(g.check_and_mark("dev-2", 100, "sig-aaa"), "不同设备同一时间戳应放行");
        // 同一秒内多个不同请求（签名不同）不能被误判为重放——多文件发送就靠这个
        for i in 0..8 {
            assert!(
                g.check_and_mark("dev-1", 100, &format!("sig-{i}")),
                "同一秒内第 {i} 个不同请求被误判成重放"
            );
        }
    }
}
