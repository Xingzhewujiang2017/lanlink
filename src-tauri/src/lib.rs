mod db;
mod identity;
mod logging;
mod net;

use db::Db;
use identity::{Config, DeviceInfo};
use net::{NetState, NetStatus};
use std::sync::{Arc, OnceLock};
use tauri::Manager;

/// 写一行运行日志（同时落文件 + 控制台）
#[macro_export]
macro_rules! llog {
    ($lvl:expr, $($arg:tt)*) => {{
        crate::logging::line($lvl, &format!($($arg)*));
    }};
}

/// 全局 AppHandle：网络线程里要发系统通知
static APP: OnceLock<tauri::AppHandle> = OnceLock::new();

#[tauri::command]
fn get_messages(
    state: tauri::State<'_, Arc<Db>>,
    friend_id: String,
    mark_read: Option<bool>,
    before_id: Option<i64>,
) -> Result<Vec<db::Message>, String> {
    if mark_read.unwrap_or(false) {
        let _ = state.mark_messages_read(&friend_id);
    }
    state.list_messages(&friend_id, 200, before_id)
}

/// 每个好友的未读数，界面用来点小红点
#[tauri::command]
fn get_unread(state: tauri::State<'_, Arc<Db>>) -> Vec<(String, i64)> {
    state.unread_counts()
}

/// 开机自启开关（写 HKCU 的 Run 项，不需要管理员）
#[tauri::command]
fn get_autostart(app: tauri::AppHandle) -> bool {
    use tauri_plugin_autostart::ManagerExt;
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn set_autostart(app: tauri::AppHandle, enabled: bool) -> Result<bool, String> {
    use tauri_plugin_autostart::ManagerExt;
    let m = app.autolaunch();
    if enabled {
        m.enable().map_err(|e| format!("开启失败：{e}"))?;
    } else {
        m.disable().map_err(|e| format!("关闭失败：{e}"))?;
    }
    Ok(m.is_enabled().unwrap_or(false))
}

/// 选文件夹（发送整个目录）
#[tauri::command]
async fn pick_folder(app: tauri::AppHandle) -> Option<String> {
    use tauri_plugin_dialog::DialogExt;
    app.dialog()
        .file()
        .blocking_pick_folder()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string())
}

/// 发整个文件夹（保留相对目录结构）
#[tauri::command]
async fn send_folder(
    state: tauri::State<'_, NetState>,
    friend_id: String,
    path: String,
) -> Result<serde_json::Value, String> {
    net::xfer::send_folder(&state, &friend_id, std::path::Path::new(&path)).await
}

/// 限速：bytes_per_sec，0 = 不限
#[tauri::command]
fn get_rate(state: tauri::State<'_, NetState>) -> u64 {
    state.rate_limit()
}

#[tauri::command]
fn set_rate(state: tauri::State<'_, NetState>, bytes_per_sec: u64) -> u64 {
    use std::sync::atomic::Ordering;
    let v = if bytes_per_sec == 0 {
        0
    } else {
        bytes_per_sec.clamp(64 * 1024, 2 * 1024 * 1024 * 1024)
    };
    state.rate_limit.store(v, Ordering::Relaxed);
    v
}

#[tauri::command]
async fn send_message(
    state: tauri::State<'_, NetState>,
    friend_id: String,
    body: String,
) -> Result<serde_json::Value, String> {
    match net::msg::send_to(&state, &friend_id, &body).await {
        Ok(ts) => Ok(serde_json::json!({ "ok": true, "ts": ts })),
        Err((_code, msg)) => Err(msg),
    }
}

/// 日志文件路径（界面展示 + 「打开日志」按钮用）
#[tauri::command]
fn get_log_path() -> String {
    logging::path_of(&Config::dir()).display().to_string()
}

/// 前端写日志：界面上的报错（Toast / 异常）也进文件，省得用户截图说不清
#[tauri::command]
fn ui_log(level: Option<String>, msg: String) {
    logging::line(&level.unwrap_or_else(|| "UI".into()), &msg);
}

#[tauri::command]
fn get_device_info(state: tauri::State<'_, Config>) -> DeviceInfo {
    state.info()
}

/// 本机 UI 拿 admin token（只走 Tauri IPC，局域网拿不到）
#[tauri::command]
fn get_admin_token(state: tauri::State<'_, NetState>) -> String {
    state.admin_token.clone()
}

#[tauri::command]
fn get_net_status(state: tauri::State<'_, NetState>) -> NetStatus {
    state.status()
}

#[tauri::command]
fn get_friends(state: tauri::State<'_, Arc<Db>>) -> Result<Vec<db::Friend>, String> {
    state.list_friends()
}

#[tauri::command]
fn get_pending_pairs(state: tauri::State<'_, Arc<Db>>) -> Result<Vec<db::PendingPair>, String> {
    state.list_pending()
}

#[tauri::command]
fn get_transfers(state: tauri::State<'_, Arc<Db>>) -> Result<Vec<db::Transfer>, String> {
    state.list_transfers(50)
}

/// 发送文件给好友（真正的字节由对方来拉）
#[tauri::command]
async fn send_file(
    state: tauri::State<'_, NetState>,
    friend_id: String,
    path: String,
) -> Result<serde_json::Value, String> {
    let (id, size) = net::xfer::send_file(&state, &friend_id, std::path::Path::new(&path)).await?;
    Ok(serde_json::json!({ "xfer_id": id, "size": size }))
}

/// 打开系统选文件对话框，返回绝对路径（Tauri 的 File 对象拿不到真实路径，必须走 Rust）
#[tauri::command]
async fn pick_file(app: tauri::AppHandle) -> Option<String> {
    use tauri_plugin_dialog::DialogExt;
    app.dialog()
        .file()
        .blocking_pick_file()
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string())
}

/// 一键放行：弹一次 UAC 让 netsh 以管理员身份加规则，然后重新自检
#[tauri::command]
async fn fix_firewall(state: tauri::State<'_, NetState>) -> Result<String, String> {
    net::firewall::fix_elevated()?;
    // 给 UAC 弹窗 + netsh 执行留时间，再重新检测
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    let st = net::firewall::check();
    let detail = st.detail.clone();
    state.set_firewall(st);
    Ok(detail)
}

/// 打开系统选文件对话框（多选），返回绝对路径列表
#[tauri::command]
async fn pick_files(app: tauri::AppHandle) -> Vec<String> {
    use tauri_plugin_dialog::DialogExt;
    app.dialog()
        .file()
        .blocking_pick_files()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| p.into_path().ok())
        .map(|p| p.display().to_string())
        .collect()
}

/// 一次发多个文件：逐个算 sha256 + 发 offer，接收方那边最多 3 条并发拉取
#[tauri::command]
async fn send_files(
    state: tauri::State<'_, NetState>,
    friend_id: String,
    paths: Vec<String>,
) -> Result<serde_json::Value, String> {
    let mut sent = 0usize;
    let mut failed: Vec<String> = Vec::new();
    for p in paths {
        match net::xfer::send_file(&state, &friend_id, std::path::Path::new(&p)).await {
            Ok(_) => sent += 1,
            Err(e) => failed.push(format!("{}：{e}", p)),
        }
    }
    Ok(serde_json::json!({ "sent": sent, "failed": failed }))
}

/// 打开文件所在文件夹（收完文件后想马上看到它）
#[tauri::command]
fn open_path(app: tauri::AppHandle, path: String) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    // 路径可能是 "D:/a\\b.txt" 这种混用分隔符，先规范化；文件不存在也要能打开父目录
    let p = std::path::PathBuf::from(path.trim().replace('/', "\\"));
    let dir = if p.is_dir() {
        p.clone()
    } else {
        p.parent().map(|d| d.to_path_buf()).unwrap_or(p.clone())
    };
    if !dir.exists() {
        return Err(format!("目录不存在：{}", dir.display()));
    }
    app.opener()
        .open_path(dir.display().to_string(), None::<&str>)
        .map_err(|e| format!("{}（目录：{}）", e, dir.display()))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
/// 整个应用入口只在非测试构建里编译（单测不需要，能少链一堆东西）。
/// 注意：这不能解决 comctl32 v6 的问题——那个要靠 scripts/test.ps1 给测试二进制嵌入清单。
#[cfg(not(test))]
pub fn run() {
    // 日志最先起来：后面任何一步出错都能留下记录
    logging::init(&Config::dir());
    logging::install_panic_hook();

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec!["--minimized"]),
        ))
        .setup(|app| {
            let cfg = Config::load_or_create().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
            crate::llog!("INFO", 
                "[lanlink] device_id={} name={} port={} recv_dir={}",
                cfg.device_id, cfg.device_name, cfg.port, cfg.recv_dir
            );
            let db_path = Config::dir().join("lanlink.db");
            let db = Arc::new(Db::open(&db_path).map_err(|e| -> Box<dyn std::error::Error> { e.into() })?);
            // 上次没传完的（崩溃/关机）标记成「已中断」，否则界面会一直显示传输中
            let stale = db.mark_stale_transfers();
            if stale > 0 {
                crate::llog!("INFO", "[lanlink] {stale} 条未完成传输已标记为「已中断」");
            }
            let net_state = NetState::new(cfg.clone(), db.clone());
            app.manage(cfg);
            app.manage(db);
            app.manage(net_state.clone());
            tauri::async_runtime::spawn(async move { net::serve(net_state).await });

            // 全局 AppHandle：网络线程里发通知要用
            let _ = APP.set(app.handle().clone());
            setup_tray(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // 点 × 只隐藏到托盘：程序要继续在后台收文件/收消息
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
                crate::notify_once_hint();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_device_info,
            get_log_path,
            ui_log,
            get_admin_token,
            get_net_status,
            get_friends,
            get_pending_pairs,
            get_transfers,
            get_messages,
            get_unread,
            send_message,
            pick_folder,
            send_folder,
            get_autostart,
            set_autostart,
            get_rate,
            set_rate,
            send_file,
            pick_file,
            pick_files,
            send_files,
            open_path,
            fix_firewall
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// 托盘：左键显示窗口，右键菜单（显示/退出）
fn setup_tray(app: &tauri::App) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::menu::{Menu, MenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    let show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "退出 LanLink", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &quit])?;

    let mut builder = TrayIconBuilder::with_id("main")
        .tooltip("LanLink — 局域网互传")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }
    builder.build(app)?;
    Ok(())
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
    }
}

/// 系统通知（Windows 右下角气泡）；失败只打日志，绝不影响传输
pub fn notify(title: &str, body: &str) {
    use tauri_plugin_notification::NotificationExt;
    let Some(app) = APP.get() else {
        crate::llog!("INFO", "[lanlink] 通知（无窗口）：{title} — {body}");
        return;
    };
    // 窗口就在前台时不弹：用户正看着界面，弹气泡是噪音
    if let Some(w) = app.get_webview_window("main") {
        if w.is_visible().unwrap_or(false) && w.is_focused().unwrap_or(false) {
            return;
        }
    }
    if let Err(e) = app.notification().builder().title(title).body(body).show() {
        crate::llog!("INFO", "[lanlink] 通知发送失败：{e}");
    }
}

/// 第一次隐藏到托盘时提示一次，避免用户以为程序退出了
fn notify_once_hint() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        notify(
            "LanLink 仍在后台运行",
            "关闭窗口不会退出，仍能接收文件和消息。要从托盘图标退出请右键选择「退出 LanLink」。",
        );
    });
}
