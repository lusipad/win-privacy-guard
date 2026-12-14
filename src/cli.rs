use crate::core;
use std::io::{self, Write};
use std::path::PathBuf;

pub fn print_help() {
    println!(
        r#"Win Privacy Guard v{} — Windows 本机防泄漏体检/加固、在线出口实测与 Claude 安全清理工具

用法:
  win-privacy-guard.exe                      无参数双击启动图形界面 (GUI)
  win-privacy-guard.exe audit [--online] [--json] [--export <file.md>]
                                             执行全量只读体检（加 --online 附带在线出口实测）
  win-privacy-guard.exe online-check [--json]
                                             执行在线出口 IP / IPv6 / ASN / 时区一致性实测
  win-privacy-guard.exe fix [--only <id>...] 一键加固网络与隐私防泄漏项（系统级项需管理员）
  win-privacy-guard.exe rollback             恢复系统默认网络与策略设置（需管理员）
  win-privacy-guard.exe claude-audit [--scope cache] [--scope account]
                                             只读审计 Claude 本机缓存与账号字段
  win-privacy-guard.exe claude-clean [--scope cache] [--scope account] [--apply] [--yes]
                                             先 SHA-256 备份校验再执行定向清理
  win-privacy-guard.exe --help | --version   显示帮助或版本信息

可用 fix --only 项 ID:
  ipv6_leak, dns_smhnr, lan_llmnr_mdns, browser_policies, netbios_tcpip,
  delivery_opt, win_location, wininet_wpad, claude_telemetry_env, wsl_config"#,
        env!("CARGO_PKG_VERSION")
    );
}

pub fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        print_help();
        return 0;
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            0
        }
        "-V" | "--version" => {
            println!("win-privacy-guard {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "audit" => cmd_audit(rest),
        "online-check" => cmd_online_check(rest),
        "fix" => cmd_fix(rest),
        "rollback" => cmd_rollback(),
        "claude-audit" => cmd_claude_audit(rest),
        "claude-clean" => cmd_claude_clean(rest),
        other => {
            eprintln!("未知子命令: {other}\n");
            print_help();
            2
        }
    }
}

fn print_online_report(o: &core::OnlineCheckReport) {
    println!("\n=== 在线出口与一致性实测 ({}) ===", o.checked_at);
    println!(
        "主出口 IP     : {} ({})",
        o.exit_ip.as_deref().unwrap_or("获取失败"),
        o.exit_ip_type.as_deref().unwrap_or("-")
    );
    println!("纯 IPv4 出口  : {}", o.ipv4_exit.as_deref().unwrap_or("-"));
    println!(
        "本机直连 IPv6 : {}",
        o.local_ipv6_egress
            .as_deref()
            .unwrap_or("无直连 IPv6（安全）")
    );
    println!(
        "出口归属地    : {} / {} / {}",
        o.country.as_deref().unwrap_or("-"),
        o.region.as_deref().unwrap_or("-"),
        o.city.as_deref().unwrap_or("-")
    );
    println!(
        "ASN / 运营商  : {} {}（机房特征: {}）",
        o.asn.as_deref().unwrap_or("-"),
        o.org.as_deref().unwrap_or("-"),
        if o.datacenter_hint { "是" } else { "否" }
    );
    println!(
        "时区比对      : 本机 {} ({}) vs 出口 {} ({}) -> {}",
        o.local_utc_offset,
        o.local_timezone,
        o.exit_utc_offset.as_deref().unwrap_or("-"),
        o.exit_timezone.as_deref().unwrap_or("-"),
        match o.timezone_match {
            Some(true) => "一致",
            Some(false) => "不一致",
            None => "未知",
        }
    );
    for n in &o.notes {
        println!("  * {n}");
    }
}

fn cmd_online_check(args: &[String]) -> i32 {
    let mut as_json = false;
    for a in args {
        match a.as_str() {
            "--json" => as_json = true,
            other => {
                eprintln!("未知参数: {other}");
                return 2;
            }
        }
    }
    let rep = core::run_online_check(|m| {
        if !as_json {
            println!("{m}");
        }
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap());
    } else {
        print_online_report(&rep);
    }
    0
}

fn cmd_audit(args: &[String]) -> i32 {
    let mut as_json = false;
    let mut with_online = false;
    let mut export_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => as_json = true,
            "--online" => with_online = true,
            "--export" if i + 1 < args.len() => {
                export_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            other => {
                eprintln!("未知参数: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let home = core::user_home();
    let net = core::audit_network_and_privacy(&home);
    let online = if with_online {
        Some(core::run_online_check(|m| {
            if !as_json {
                println!("{m}");
            }
        }))
    } else {
        None
    };
    let scopes = vec!["cache".to_string(), "account".to_string()];
    let claude = match core::audit_claude(&home, &scopes) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Claude 审计失败: {e}");
            return 1;
        }
    };

    if as_json {
        let payload = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "is_admin": core::is_admin(),
            "network": net,
            "online": online,
            "claude": claude,
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
    } else {
        println!("=== 一、Windows 本地网络与隐私防泄漏体检 ===");
        println!("管理员权限: {}", if core::is_admin() { "是" } else { "否" });
        for r in &net {
            println!("[{:<4}] ({}) {}", r.status, r.category, r.title);
            println!("       {}", r.detail);
            if r.status == "WARN" && !r.recommendation.is_empty() {
                println!("       建议: {}", r.recommendation);
            }
        }
        if let Some(ref o) = online {
            print_online_report(o);
        }
        println!("\n=== Claude 本机只读审计 (cache + account) ===");
        println!(
            "运行中进程: {}",
            if claude.running_processes.is_empty() {
                "无".to_string()
            } else {
                claude.running_processes.join(", ")
            }
        );
        println!("待移出项 ({}):", claude.move_candidates.len());
        for m in &claude.move_candidates {
            println!("  - {m}");
        }
        println!("含旧账号字段 JSON ({}):", claude.edit_candidates.len());
        for e in &claude.edit_candidates {
            println!("  - {} -> {:?}", e.path, e.keys);
        }
    }

    if let Some(p) = export_path {
        if let Err(e) = core::export_markdown_report(&net, online.as_ref(), Some(&claude), &p) {
            eprintln!("导出报告失败: {e}");
            return 1;
        }
        println!("\n已导出 Markdown 报告: {}", p.display());
    }
    0
}

fn cmd_fix(args: &[String]) -> i32 {
    let mut only = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--only" if i + 1 < args.len() => {
                only.push(args[i + 1].clone());
                i += 1;
            }
            other => {
                eprintln!("未知参数: {other}");
                return 2;
            }
        }
        i += 1;
    }

    let home = core::user_home();
    let sel = if only.is_empty() {
        None
    } else {
        Some(only.as_slice())
    };
    let outcomes = core::apply_network_fixes(sel, &home, |m| println!("{m}"));
    let ok_cnt = outcomes.iter().filter(|o| o.ok).count();
    let fail_cnt = outcomes.len() - ok_cnt;
    println!("\n完成：成功 {ok_cnt} 项，失败/跳过 {fail_cnt} 项。");
    if fail_cnt > 0 { 1 } else { 0 }
}

fn cmd_rollback() -> i32 {
    let outcomes = core::rollback_network_fixes(|m| println!("{m}"));
    if outcomes.iter().all(|o| o.ok) { 0 } else { 1 }
}

fn parse_scopes(args: &[String], default_all: bool) -> Result<(Vec<String>, bool, bool), String> {
    let mut scopes = Vec::new();
    let mut apply = false;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--scope" if i + 1 < args.len() => {
                let s = args[i + 1].as_str();
                if s != "cache" && s != "account" {
                    return Err(format!("无效 scope: {s}（仅支持 cache / account）"));
                }
                scopes.push(s.to_string());
                i += 1;
            }
            "--apply" => apply = true,
            "--yes" => yes = true,
            other => return Err(format!("未知参数: {other}")),
        }
        i += 1;
    }
    if scopes.is_empty() {
        if default_all {
            scopes = vec!["cache".into(), "account".into()];
        } else {
            scopes = vec!["cache".into()];
        }
    }
    Ok((scopes, apply, yes))
}

fn cmd_claude_audit(args: &[String]) -> i32 {
    let (scopes, _, _) = match parse_scopes(args, true) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let home = core::user_home();
    match core::audit_claude(&home, &scopes) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            0
        }
        Err(e) => {
            eprintln!("审计失败: {e}");
            1
        }
    }
}

fn cmd_claude_clean(args: &[String]) -> i32 {
    let (scopes, apply, yes) = match parse_scopes(args, false) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let home = core::user_home();
    let audit = match core::audit_claude(&home, &scopes) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("审计失败: {e}");
            return 1;
        }
    };
    println!("{}", serde_json::to_string_pretty(&audit).unwrap());
    if !apply {
        println!("\n提示：当前为只读预览，如需真正备份并清理请添加 --apply 参数。");
        return 0;
    }
    if audit.move_candidates.is_empty() && audit.edit_candidates.is_empty() {
        println!("\n未发现可清理项。");
        return 0;
    }
    if !yes {
        print!("按上述清单先备份校验再执行清理，请输入 CONFIRM：");
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_err() || line.trim() != "CONFIRM" {
            println!("已取消，未修改任何文件。");
            return 0;
        }
    }
    match core::apply_claude_cleanup(&home, &scopes, core::get_running_claude_processes, |m| {
        println!("{m}")
    }) {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap());
            0
        }
        Err(e) => {
            eprintln!("停止: {e}");
            1
        }
    }
}
