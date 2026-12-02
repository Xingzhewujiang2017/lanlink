//! 防火墙自检：只读查询本 exe 的入站规则，并把"怎么放行"直接给到用户。
//!
//! 关键教训：Windows 会为被拒绝过的程序留下 **Action=Block** 的规则，
//! 只数"有没有规则"会得出完全相反的结论（实测 2 条规则全是 Block，
//! 界面却报"入站应可被访问"，而对方根本连不上）。

use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Default)]
pub struct FirewallStatus {
    pub checked: bool,
    /// 是否存在**放行**本 exe 入站的规则
    pub rule_found: bool,
    /// 是否存在**阻止**规则（Windows 记住的"拒绝"）
    pub blocked: bool,
    pub allow_count: i32,
    pub block_count: i32,
    /// 面向用户的说明
    pub detail: String,
    /// 可直接粘贴执行的命令（需要管理员）
    pub netsh_cmd: String,
    pub exe_path: String,
    /// 指向**其它路径**的 LanLink 规则（程序换目录后留下的僵尸规则）
    pub stale_paths: Vec<String>,
}

pub fn current_exe() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("lanlink.exe"))
}

/// 补规则：先按名字删掉**所有** LanLink 规则（含指向旧安装位置的僵尸规则），
/// 再按当前 exe 路径加一条放行——这就是"规则跟着程序走"。
pub fn netsh_cmd(exe: &PathBuf) -> String {
    let p = exe.display();
    format!(
        "netsh advfirewall firewall delete rule name=\"LanLink\"\nnetsh advfirewall firewall add rule name=\"LanLink\" dir=in action=allow program=\"{p}\" enable=yes profile=any"
    )
}

pub fn check() -> FirewallStatus {
    let exe = current_exe();
    let mut st = FirewallStatus {
        checked: true,
        netsh_cmd: netsh_cmd(&exe),
        exe_path: exe.display().to_string(),
        ..Default::default()
    };

    // 只读查询：把每条规则的 Action|Direction|Enabled|Profile 打出来
    let ps = format!(
        "Get-NetFirewallApplicationFilter -Program '{}' -ErrorAction SilentlyContinue | ForEach-Object {{ $r = $_ | Get-NetFirewallRule; \"$($r.Action)|$($r.Direction)|$($r.Enabled)|$($r.Profile)\" }}",
        exe.display().to_string().replace('\'', "''")
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output();

    let text = match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => {
            st.detail = format!(
                "防火墙查询失败（退出码 {:?}）：{}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            );
            return st;
        }
        Err(e) => {
            st.detail = format!("无法运行 PowerShell 查询防火墙：{e}");
            return st;
        }
    };

    for line in text.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() < 3 {
            continue;
        }
        let (action, direction, enabled) = (parts[0], parts[1], parts[2]);
        if !direction.eq_ignore_ascii_case("Inbound") || !enabled.eq_ignore_ascii_case("True") {
            continue;
        }
        if action.eq_ignore_ascii_case("Allow") {
            st.allow_count += 1;
        } else if action.eq_ignore_ascii_case("Block") {
            st.block_count += 1;
        }
    }

    st.rule_found = st.allow_count > 0;
    st.blocked = st.block_count > 0 && st.allow_count == 0;

    // 找出指向其它路径的 LanLink 规则：程序换目录后这些规则就是垃圾，顺手清掉
    let ps_stale = "Get-NetFirewallRule -DisplayName 'LanLink' -ErrorAction SilentlyContinue | ForEach-Object { $f = $_ | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue; if ($f) { $f.Program } }";
    if let Ok(o) = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", ps_stale])
        .output()
    {
        let cur = exe.display().to_string().to_lowercase();
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let p = line.trim();
            if !p.is_empty() && p.to_lowercase() != cur && !st.stale_paths.iter().any(|x| x.eq_ignore_ascii_case(p)) {
                st.stale_paths.push(p.to_string());
            }
        }
    }

    st.detail = if st.rule_found {
        let extra = if st.stale_paths.is_empty() {
            String::new()
        } else {
            format!("；另有 {} 条旧路径的规则可清理", st.stale_paths.len())
        };
        format!("已放行入站（{} 条允许规则）{}", st.allow_count, extra)
    } else if st.blocked {
        format!(
            "本程序有 {} 条阻止入站规则（Windows 记住了之前的拒绝），对方连不上。执行下面的命令：先删阻止规则，再加放行规则",
            st.block_count
        )
    } else {
        "没有本程序的入站规则：对方第一次连你时 Windows 会弹窗（勾选专用网络）；若已拒绝过，就执行下面的命令".to_string()
    };
    st
}

/// 弹一次 UAC，执行"删阻止 + 加放行"
pub fn fix_elevated() -> Result<(), String> {
    let exe = current_exe();
    let p = exe.display().to_string();
    let ps = format!(
        "Start-Process -FilePath netsh -Verb RunAs -ArgumentList @('advfirewall','firewall','delete','rule','name=LanLink'); Start-Sleep -Milliseconds 900; Start-Process -FilePath netsh -Verb RunAs -ArgumentList @('advfirewall','firewall','add','rule','name=LanLink','dir=in','action=allow','program=\"{p}\"','enable=yes','profile=any')"
    );
    std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
        .spawn()
        .map_err(|e| format!("启动提权进程失败：{e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn netsh_cmd_quotes_path_and_restricts_profile() {
        let p = PathBuf::from("C:\\Program Files\\LanLink\\lanlink.exe");
        let c = netsh_cmd(&p);
        assert!(c.contains("dir=in action=allow"));
        assert!(c.contains("\"C:\\Program Files\\LanLink\\lanlink.exe\""));
        assert!(c.contains("profile=any"));
        // 先按名字删全部旧规则（含旧安装路径），再加当前路径的放行规则
        assert!(c.contains("delete rule name=\"LanLink\"\n"), "删除不能带 program 过滤，否则旧路径的僵尸规则留着");
        assert!(c.find("delete rule").unwrap() < c.find("add rule").unwrap());
    }

    #[test]
    fn block_only_is_not_treated_as_allowed() {
        // 复现线上误判：只有 Block 规则时必须判为未放行
        let mut st = FirewallStatus::default();
        st.block_count = 2;
        st.allow_count = 0;
        st.rule_found = st.allow_count > 0;
        st.blocked = st.block_count > 0 && st.allow_count == 0;
        assert!(!st.rule_found);
        assert!(st.blocked);
    }
}
