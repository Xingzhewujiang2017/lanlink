//! 运行日志：写文件（config 目录下的 lanlink.log）+ 同时打一份到控制台。
//!
//! 为什么要有：GUI 版是 windows_subsystem="windows"，没有控制台，
//! eprintln 的内容用户根本看不到——出问题只能靠猜。写文件后用户把
//! lanlink.log 发过来就能定位。
//!
//! 超 4MB 自动轮转成 lanlink.log.old（只留一份旧的，不占地方）。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_BYTES: u64 = 4 * 1024 * 1024;

struct Sink {
    path: PathBuf,
    file: File,
    size: u64,
}

static SINK: OnceLock<Mutex<Sink>> = OnceLock::new();

/// 日志文件路径（UI 上展示、以及「打开日志」按钮用）
pub fn path_of(dir: &Path) -> PathBuf {
    dir.join("lanlink.log")
}

pub fn init(dir: &Path) {
    let path = path_of(dir);
    let _ = fs::create_dir_all(dir);
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let file = match OpenOptions::new().create(true).append(true).open(&path) {
        Ok(f) => f,
        Err(_) => return, // 打不开日志也不能让程序起不来
    };
    let _ = SINK.set(Mutex::new(Sink { path, file, size }));
    line("INFO", "─".repeat(20).as_str());
    line(
        "INFO",
        &format!(
            "LanLink {} 启动 · {} · 日志文件 {}",
            env!("CARGO_PKG_VERSION"),
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            path_of(dir).display()
        ),
    );
}

/// 写一行日志。任何错误都静默吞掉——日志不能反过来把程序搞挂。
pub fn line(level: &str, msg: &str) {
    let ts = chrono::Local::now().format("%m-%d %H:%M:%S%.3f");
    let text = format!("{ts} [{level}] {msg}");
    eprintln!("{text}");
    if let Some(m) = SINK.get() {
        if let Ok(mut s) = m.lock() {
            // 轮转：超过上限就把当前文件挪成 .old，重新开一个
            if s.size > MAX_BYTES {
                let old = s.path.with_extension("log.old");
                let _ = fs::rename(&s.path, &old);
                if let Ok(f) = OpenOptions::new().create(true).append(true).open(&s.path) {
                    s.file = f;
                    s.size = 0;
                }
            }
            let _ = writeln!(s.file, "{text}");
            let _ = s.file.flush();
            s.size += text.len() as u64 + 1;
        }
    }
}

/// 安装 panic 钩子：崩了也要在日志里留下遗言
pub fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        line("PANIC", &format!("{info}"));
        prev(info);
    }));
}
