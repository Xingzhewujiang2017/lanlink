//! 设备身份：device_id 是真正的身份，IP 只是路由地址（见方案 v2 第 4 节）。

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// 首次启动生成，永不变更
    pub device_id: String,
    pub device_name: String,
    /// 对等 API 端口
    pub port: u16,
    /// 接收文件落盘目录
    pub recv_dir: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub device_name: String,
    pub port: u16,
    pub local_ip: Option<String>,
    pub recv_dir: String,
    pub config_path: String,
    pub app_version: String,
}

impl Config {
    /// 配置文件放在 %APPDATA%\LanLink\config.json（与 Tauri identifier 解耦，方便用户手动编辑）
    /// 绿色版：exe 同目录有 `portable.flag`，或设置了 `LANLINK_DATA` 环境变量 → 数据跟着 exe 走
    pub fn dir() -> PathBuf {
        if let Some(d) = portable_dir() {
            return d;
        }
        let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(base).join("LanLink")
    }

    pub fn path() -> PathBuf {
        Self::dir().join("config.json")
    }

    /// 读不到/读坏了就新建一份；device_id 一旦生成绝不覆盖
    pub fn load_or_create() -> Result<Self, String> {
        Self::load_or_create_in(&Self::dir())
    }

    /// 可指定目录的版本：单测用它隔离，避免改动进程级环境变量（并行测试会互相污染）
    pub fn load_or_create_in(dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(dir).map_err(|e| format!("创建配置目录失败 {}: {e}", dir.display()))?;
        let path = dir.join("config.json");

        if let Ok(text) = fs::read_to_string(&path) {
            match serde_json::from_str::<Config>(&text) {
                Ok(cfg) => return Ok(cfg),
                Err(e) => {
                    // 坏文件不静默丢弃：改名留档，避免用户身份莫名变化
                    let bak = path.with_extension(format!("bad-{}.json", now_ts()));
                    let _ = fs::rename(&path, &bak);
                    crate::llog!("INFO", "config.json 解析失败({e})，已备份到 {}", bak.display());
                }
            }
        }

        let cfg = Config {
            device_id: uuid::Uuid::new_v4().to_string(),
            device_name: hostname(),
            port: 46000,
            recv_dir: default_recv_dir(),
        };
        cfg.save_in(dir)?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<(), String> {
        self.save_in(&Self::dir())
    }

    pub fn save_in(&self, dir: &Path) -> Result<(), String> {
        let path = dir.join("config.json");
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&path, &text).map_err(|e| format!("写入 {} 失败: {e}", path.display()))
    }

    pub fn info(&self) -> DeviceInfo {
        DeviceInfo {
            device_id: self.device_id.clone(),
            device_name: self.device_name.clone(),
            port: self.port,
            local_ip: local_ip().map(|ip| ip.to_string()),
            recv_dir: self.recv_dir.clone(),
            config_path: Self::path().display().to_string(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// 绿色版判定：exe 同目录有 portable.flag，或环境变量 LANLINK_DATA 指向某个目录
fn portable_dir() -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("LANLINK_DATA") {
        if !dir.trim().is_empty() {
            return Some(PathBuf::from(dir));
        }
    }
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    if dir.join("portable.flag").exists() {
        return Some(dir.to_path_buf());
    }
    None
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

fn now_ts() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "LanLink".to_string())
}

fn default_recv_dir() -> String {
    let home = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home)
        .join("Documents")
        .join("LanLink")
        .display()
        .to_string()
}

/// 取本机出口网卡 IP：UDP connect 不发包，只让系统选路。
/// 没有默认路由时（纯内网）退化为返回 None，前端显示"未知"。
pub fn local_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    sock.local_addr().ok().map(|a| a.ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("lanlink-test-{tag}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn config_roundtrip_keeps_device_id() {
        let dir = tmpdir("roundtrip");

        let a = Config::load_or_create_in(&dir).unwrap();
        let b = Config::load_or_create_in(&dir).unwrap();

        assert_eq!(a.device_id, b.device_id, "device_id 必须稳定");
        assert!(!a.device_id.is_empty());
        assert_eq!(a.port, 46000);
        assert!(dir.join("config.json").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_config_is_backed_up_not_crashed() {
        let dir = tmpdir("bad");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.json"), "{ not json").unwrap();

        let cfg = Config::load_or_create_in(&dir).unwrap();
        assert!(!cfg.device_id.is_empty());

        let backups = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains("bad-"))
            .count();
        assert_eq!(backups, 1, "坏配置应被备份保留");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hand_edited_config_is_respected() {
        let dir = tmpdir("edited");
        fs::create_dir_all(&dir).unwrap();
        let edited = Config {
            device_id: "fixed-id-for-test".into(),
            device_name: "客厅台式机".into(),
            port: 45900,
            recv_dir: "D:\\收件".into(),
        };
        edited.save_in(&dir).unwrap();

        let loaded = Config::load_or_create_in(&dir).unwrap();
        assert_eq!(loaded.device_id, "fixed-id-for-test");
        assert_eq!(loaded.device_name, "客厅台式机");
        assert_eq!(loaded.port, 45900);

        let _ = fs::remove_dir_all(&dir);
    }
}
