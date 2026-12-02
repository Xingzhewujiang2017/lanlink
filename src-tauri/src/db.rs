//! SQLite 持久化：好友、待确认的配对请求、消息、传输记录。
//! 用 rusqlite(bundled)：不依赖系统 sqlite3，单文件 exe 也能跑。

use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Serialize)]
pub struct Friend {
    pub id: String,
    pub name: String,
    /// 用户自己起的备注名（空则显示 name）
    pub remark: String,
    pub ip: String,
    pub port: u16,
    pub last_seen: i64,
    pub online: bool,
    #[serde(skip)]
    pub secret: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingPair {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub code: String,
    pub created_at: i64,
}

/// A 侧自己发出去的请求：记着配对码，等对端回执时核对
#[derive(Debug, Clone, Serialize)]
pub struct OutgoingPair {
    pub id: String,
    pub name: String,
    pub ip: String,
    pub port: u16,
    pub code: String,
    pub created_at: i64,
}

pub struct Db {
    conn: Mutex<Connection>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建数据库目录失败: {e}"))?;
        }
        let conn = Connection::open(path).map_err(|e| format!("打开数据库失败: {e}"))?;
        Self::init(conn)
    }

    pub fn open_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS friends (
                id        TEXT PRIMARY KEY,
                name      TEXT NOT NULL,
                ip        TEXT NOT NULL,
                port      INTEGER NOT NULL,
                secret    BLOB NOT NULL,
                last_seen INTEGER NOT NULL DEFAULT 0,
                online    INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                remark    TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS pending_pairs (
                id         TEXT PRIMARY KEY,
                name       TEXT NOT NULL,
                ip         TEXT NOT NULL,
                port       INTEGER NOT NULL,
                code       TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS outgoing_pairs (
                id         TEXT PRIMARY KEY,
                name       TEXT NOT NULL,
                ip         TEXT NOT NULL,
                port       INTEGER NOT NULL,
                code       TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                friend_id TEXT NOT NULL,
                dir       TEXT NOT NULL,
                body      TEXT NOT NULL,
                ts        INTEGER NOT NULL,
                state     TEXT NOT NULL DEFAULT 'ok'
            );
            CREATE INDEX IF NOT EXISTS idx_msg_friend ON messages(friend_id, ts);
            CREATE TABLE IF NOT EXISTS transfers (
                id        TEXT PRIMARY KEY,
                friend_id TEXT NOT NULL,
                name      TEXT NOT NULL,
                size      INTEGER NOT NULL,
                sha256    TEXT,
                state     TEXT NOT NULL,
                done      INTEGER NOT NULL DEFAULT 0,
                ts        INTEGER NOT NULL,
                local_path TEXT
            );
            "#,
        )
        .map_err(|e| format!("建表失败: {e}"))?;
        // 老库补列：local_path 是后加的，忽略"已存在"错误
        let _ = conn.execute("ALTER TABLE transfers ADD COLUMN local_path TEXT", []);
        // direction: in=接收 / out=发送；remark=好友备注名
        let _ = conn.execute("ALTER TABLE transfers ADD COLUMN direction TEXT NOT NULL DEFAULT 'in'", []);
        // token: 接收方续传要用它再拉一次（share 还在发送方内存里）
        let _ = conn.execute("ALTER TABLE transfers ADD COLUMN token TEXT", []);
        let _ = conn.execute("ALTER TABLE friends ADD COLUMN remark TEXT NOT NULL DEFAULT ''", []);
        Ok(Self { conn: Mutex::new(conn) })
    }

    pub fn upsert_friend(&self, f: &Friend) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO friends (id,name,ip,port,secret,last_seen,online,created_at,remark)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)
             ON CONFLICT(id) DO UPDATE SET name=?2, ip=?3, port=?4, secret=?5, last_seen=?6, online=?7, remark=?9",
            params![f.id, f.name, f.ip, f.port, f.secret, f.last_seen, f.online as i32, now_ts(), f.remark],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_friend_remark(&self, id: &str, remark: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE friends SET remark=?2 WHERE id=?1", params![id, remark])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 删除好友（同时清掉他发来的待确认请求）
    pub fn delete_friend(&self, id: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute("DELETE FROM friends WHERE id=?1", params![id])
            .map_err(|e| e.to_string())?;
        let _ = c.execute("DELETE FROM pending_pairs WHERE id=?1", params![id]);
        let _ = c.execute("DELETE FROM outgoing_pairs WHERE id=?1", params![id]);
        Ok(())
    }

    pub fn list_friends(&self) -> Result<Vec<Friend>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT id,name,ip,port,secret,last_seen,online,remark FROM friends ORDER BY name")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(Friend {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    ip: r.get(2)?,
                    port: r.get::<_, i64>(3)? as u16,
                    secret: r.get(4)?,
                    last_seen: r.get(5)?,
                    online: r.get::<_, i32>(6)? != 0,
                    remark: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn get_friend(&self, id: &str) -> Result<Option<Friend>, String> {
        Ok(self.list_friends()?.into_iter().find(|f| f.id == id))
    }

    pub fn set_online(&self, id: &str, online: bool, last_seen: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE friends SET online=?2, last_seen=?3 WHERE id=?1",
            params![id, online as i32, last_seen],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn add_pending(&self, p: &PendingPair) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO pending_pairs (id,name,ip,port,code,created_at) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(id) DO UPDATE SET name=?2, ip=?3, port=?4, code=?5, created_at=?6",
            params![p.id, p.name, p.ip, p.port, p.code, p.created_at],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_pending(&self) -> Result<Vec<PendingPair>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT id,name,ip,port,code,created_at FROM pending_pairs ORDER BY created_at DESC")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(PendingPair {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    ip: r.get(2)?,
                    port: r.get::<_, i64>(3)? as u16,
                    code: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn take_pending(&self, id: &str) -> Result<Option<PendingPair>, String> {
        let p = self.list_pending()?.into_iter().find(|x| x.id == id);
        if p.is_some() {
            let c = self.conn.lock().unwrap();
            c.execute("DELETE FROM pending_pairs WHERE id=?1", params![id])
                .map_err(|e| e.to_string())?;
        }
        Ok(p)
    }

    pub fn add_outgoing(&self, p: &OutgoingPair) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO outgoing_pairs (id,name,ip,port,code,created_at) VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(id) DO UPDATE SET name=?2, ip=?3, port=?4, code=?5, created_at=?6",
            params![p.id, p.name, p.ip, p.port, p.code, p.created_at],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_outgoing(&self) -> Result<Vec<OutgoingPair>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT id,name,ip,port,code,created_at FROM outgoing_pairs ORDER BY created_at DESC")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(OutgoingPair {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    ip: r.get(2)?,
                    port: r.get::<_, i64>(3)? as u16,
                    code: r.get(4)?,
                    created_at: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    pub fn take_outgoing(&self, id: &str) -> Result<Option<OutgoingPair>, String> {
        let p = self.list_outgoing()?.into_iter().find(|x| x.id == id);
        if p.is_some() {
            let c = self.conn.lock().unwrap();
            c.execute("DELETE FROM outgoing_pairs WHERE id=?1", params![id])
                .map_err(|e| e.to_string())?;
        }
        Ok(p)
    }
    pub fn add_transfer(&self, t: &Transfer) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO transfers (id,friend_id,name,size,sha256,state,done,ts,local_path,direction)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
             ON CONFLICT(id) DO UPDATE SET state=?6, done=?7, local_path=?9",
            params![t.id, t.friend_id, t.name, t.size, t.sha256, t.state, t.done, t.ts, t.local_path, t.direction],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 接收方确认收妥后调用：状态置 done，进度补满（不要清 0，否则进度条回退）
    pub fn mark_transfer_done(&self, id: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE transfers SET state='done', done=size WHERE id=?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_transfer_path(&self, id: &str, path: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE transfers SET local_path=?2 WHERE id=?1",
            params![id, path],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 删一条传输记录（只删记录，不删磁盘上的文件）
    pub fn delete_transfer(&self, id: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute("DELETE FROM transfers WHERE id=?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 清空传输记录：dir = "in" / "out" / "all"
    pub fn clear_transfers(&self, dir: &str) -> Result<usize, String> {
        let c = self.conn.lock().unwrap();
        let n = if dir == "all" {
            c.execute("DELETE FROM transfers", [])
        } else {
            c.execute("DELETE FROM transfers WHERE direction=?1", params![dir])
        }
        .map_err(|e| e.to_string())?;
        Ok(n)
    }

    pub fn update_transfer(&self, id: &str, state: &str, done: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE transfers SET state=?2, done=?3 WHERE id=?1",
            params![id, state, done],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 记下续传用的 token（接收侧）
    pub fn set_transfer_token(&self, id: &str, token: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE transfers SET token=?2 WHERE id=?1", params![id, token])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// 取一条传输（续传时要重新拉起 pull）
    pub fn get_transfer(&self, id: &str) -> Result<Option<Transfer>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT id,friend_id,name,size,sha256,state,done,ts,local_path,direction FROM transfers WHERE id=?1")
            .map_err(|e| e.to_string())?;
        let mut rows = st.query_map(params![id], |r| {
            Ok(Transfer {
                id: r.get(0)?,
                friend_id: r.get(1)?,
                name: r.get(2)?,
                size: r.get::<_, i64>(3)?,
                sha256: r.get(4)?,
                state: r.get(5)?,
                done: r.get(6)?,
                ts: r.get(7)?,
                local_path: r.get(8)?,
                direction: r.get(9)?,
            })
        })
        .map_err(|e| e.to_string())?;
        match rows.next() {
            Some(Ok(t)) => Ok(Some(t)),
            Some(Err(e)) => Err(e.to_string()),
            None => Ok(None),
        }
    }

    /// 续传用的 token
    pub fn transfer_token(&self, id: &str) -> Option<String> {
        let c = self.conn.lock().unwrap();
        c.query_row("SELECT token FROM transfers WHERE id=?1", params![id], |r| {
            r.get::<_, Option<String>>(0)
        })
        .ok()
        .flatten()
    }

    // ---------------- 文本消息 ----------------

    pub fn add_message(&self, friend_id: &str, dir: &str, body: &str) -> Result<i64, String> {
        let c = self.conn.lock().unwrap();
        let ts = now_ts();
        // 对方发来的标 new（未读），自己发出去的标 ok
        let state = if dir == "in" { "new" } else { "ok" };
        c.execute(
            "INSERT INTO messages (friend_id, dir, body, ts, state) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![friend_id, dir, body, ts, state],
        )
        .map_err(|e| e.to_string())?;
        Ok(ts)
    }

    /// 最近 N 条（按时间正序返回，方便直接渲染）。before_id 用于"加载更早"。
    pub fn list_messages(
        &self,
        friend_id: &str,
        limit: i64,
        before_id: Option<i64>,
    ) -> Result<Vec<Message>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT id,friend_id,dir,body,ts,state FROM (
                   SELECT * FROM messages
                   WHERE friend_id=?1 AND (?3 IS NULL OR id < ?3)
                   ORDER BY id DESC LIMIT ?2
                 ) ORDER BY id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![friend_id, limit, before_id], |r| {
                Ok(Message {
                    id: r.get(0)?,
                    friend_id: r.get(1)?,
                    dir: r.get(2)?,
                    body: r.get(3)?,
                    ts: r.get(4)?,
                    state: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }

    /// 每个好友的未读数（对方发来还没看的）
    pub fn unread_counts(&self) -> Vec<(String, i64)> {
        let c = self.conn.lock().unwrap();
        let Ok(mut st) = c.prepare(
            "SELECT friend_id, COUNT(*) FROM messages WHERE dir='in' AND state='new' GROUP BY friend_id",
        ) else {
            return Vec::new();
        };
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)));
        match rows {
            Ok(it) => it.filter_map(|x| x.ok()).collect(),
            Err(_) => Vec::new(),
        }
    }

    /// 启动时把上次没传完的清理成「已中断」，避免界面一直显示「传输中」
    pub fn mark_stale_transfers(&self) -> usize {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE transfers SET state='interrupted'
             WHERE state IN ('downloading','verifying','offered')",
            [],
        )
        .unwrap_or(0)
    }

    /// 未读计数：对方发来但本机还没看的（简单起见：dir=in 且 state='new'）
    pub fn mark_messages_read(&self, friend_id: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE messages SET state='read' WHERE friend_id=?1 AND dir='in'",
            params![friend_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_transfers(&self, limit: i64) -> Result<Vec<Transfer>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT id,friend_id,name,size,sha256,state,done,ts,local_path,direction FROM transfers ORDER BY ts DESC LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![limit], |r| {
                Ok(Transfer {
                    id: r.get(0)?,
                    friend_id: r.get(1)?,
                    name: r.get(2)?,
                    size: r.get::<_, i64>(3)?,
                    sha256: r.get(4)?,
                    state: r.get(5)?,
                    done: r.get(6)?,
                    ts: r.get(7)?,
                    local_path: r.get(8)?,
                    direction: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())
    }
}

/// 一条传输记录
#[derive(Debug, Clone, Serialize)]
pub struct Transfer {
    pub id: String,
    pub friend_id: String,
    pub name: String,
    pub size: i64,
    pub sha256: Option<String>,
    /// offered / downloading / done / failed / canceled
    pub state: String,
    pub done: i64,
    pub ts: i64,
    /// 接收方落盘的绝对路径（接收）／源文件路径（发送）
    pub local_path: Option<String>,
    /// in=接收 out=发送
    pub direction: String,
}

pub fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 一条文本消息
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Message {
    pub id: i64,
    pub friend_id: String,
    /// in=收到 out=发出
    pub dir: String,
    pub body: String,
    pub ts: i64,
    /// new / read
    pub state: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn friend(id: &str, name: &str) -> Friend {
        Friend {
            id: id.into(),
            name: name.into(),
            remark: String::new(),
            ip: "192.168.1.9".into(),
            port: 46000,
            secret: vec![7u8; 32],
            last_seen: 0,
            online: false,
        }
    }

    #[test]
    fn friend_upsert_updates_not_duplicates() {
        let db = Db::open_memory().unwrap();
        db.upsert_friend(&friend("a", "旧名字")).unwrap();
        db.upsert_friend(&friend("a", "新名字")).unwrap();
        let all = db.list_friends().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "新名字");
        assert_eq!(all[0].secret.len(), 32);
    }

    #[test]
    fn pending_pair_is_taken_once() {
        let db = Db::open_memory().unwrap();
        let p = PendingPair {
            id: "x".into(),
            name: "同事".into(),
            ip: "192.168.1.20".into(),
            port: 46000,
            code: "123456".into(),
            created_at: now_ts(),
        };
        db.add_pending(&p).unwrap();
        assert_eq!(db.list_pending().unwrap().len(), 1);
        let taken = db.take_pending("x").unwrap();
        assert!(taken.is_some());
        assert!(db.take_pending("x").unwrap().is_none(), "第二次必须取不到");
        assert!(db.list_pending().unwrap().is_empty());
    }
}
