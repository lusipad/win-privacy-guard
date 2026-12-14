use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const ACCOUNT_KEYS: &[&str] = &[
    "oauthAccount",
    "accountUuid",
    "oauth:tokenCache",
    "oauth:tokenCacheV2",
    "lastKnownAccountUuid",
];

const VIRTUAL_ADAPTER_HINTS: &[&str] = &[
    "singbox",
    "wintun",
    "vethernet",
    "hyper-v",
    "wsl",
    "loopback",
    "bluetooth",
    "蓝牙",
    "tailscale",
    "wireguard",
    "zerotier",
    "clash",
    "mihomo",
    "tap-windows",
    "vmware",
    "virtualbox",
];

const BROWSER_POLICIES: &[(&str, &str)] = &[
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub category: String,
    pub title: String,
    pub status: String, // PASS | WARN | INFO | ERROR
    pub detail: String,
    pub fixable: bool,
    pub requires_admin: bool,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixOutcome {
    pub id: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhysicalAdapter {
    #[serde(rename = "Name")]
    pub name: String,
    #[serde(rename = "InterfaceDescription")]
    pub interface_description: String,
    #[serde(rename = "InterfaceIndex")]
    pub interface_index: u32,
    #[serde(rename = "IPv6Enabled")]
    pub ipv6_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Ipv6Route {
    #[serde(rename = "InterfaceAlias")]
    pub interface_alias: String,
    #[serde(rename = "NextHop")]
    pub next_hop: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetBiosNic {
    #[serde(rename = "InterfaceIndex")]
    pub interface_index: u32,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "TcpipNetbiosOptions")]
    pub tcpip_netbios_options: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeEditCandidate {
    pub path: String,
    pub keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeAuditReport {
    pub running_processes: Vec<String>,
    pub scopes: Vec<String>,
    pub move_candidates: Vec<String>,
    pub edit_candidates: Vec<ClaudeEditCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeCleanupReport {
    pub status: String,
    pub backup: Option<String>,
    pub removed_quarantine: Option<String>,
    pub scopes: Vec<String>,
    pub moved: Vec<String>,
    pub edited: Vec<ClaudeEditCandidate>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileEntry {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

pub fn user_home() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Users\Default"))
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let op = to_wide_null(OsStr::new("runas"));
    let file = to_wide_null(exe.as_os_str());
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    } as isize;
    if ret <= 32 {
        return Err(format!("UAC 提权请求被取消或失败 (code={ret})"));
    }
    Ok(())
}

pub fn open_folder_in_explorer(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("创建目录失败: {e}"))?;
    Command::new("explorer")
        .arg(dir)
        .spawn()
        .map_err(|e| format!("打开资源管理器失败: {e}"))?;
    Ok(())
}

pub fn run_powershell(script: &str) -> (i32, String, String) {
    let wrapped = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; {}",
        script
    );
    match Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &wrapped])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            (code, stdout, stderr)
        }
        Err(e) => (-1, String::new(), e.to_string()),
    }
}

fn read_hklm_u32(subkey: &str, name: &str) -> Option<u32> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<u32, _>(name).ok()
}

fn read_hklm_string(subkey: &str, name: &str) -> Option<String> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm.open_subkey_with_flags(subkey, KEY_READ).ok()?;
    key.get_value::<String, _>(name).ok()
}

fn write_hklm_u32(subkey: &str, name: &str, val: u32) -> io::Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey(subkey)?;
    key.set_value(name, &val)
}

fn write_hklm_string(subkey: &str, name: &str, val: &str) -> io::Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm.create_subkey(subkey)?;
    key.set_value(name, &val)
}

fn delete_hklm_value(subkey: &str, name: &str) {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(key) = hklm.open_subkey_with_flags(subkey, KEY_SET_VALUE) {
        let _ = key.delete_value(name);
    }
}

fn parse_json_array<T: for<'de> Deserialize<'de>>(raw: &str) -> Vec<T> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    if let Ok(vec) = serde_json::from_str::<Vec<T>>(raw) {
        return vec;
    }
    if let Ok(one) = serde_json::from_str::<T>(raw) {
        return vec![one];
    }
    Vec::new()
}

pub fn get_active_physical_adapters() -> Vec<PhysicalAdapter> {
    let ps = r#"
$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    $ipv6 = Get-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Name = $_.Name
        InterfaceDescription = $_.InterfaceDescription
        InterfaceIndex = [uint32]$_.ifIndex
        IPv6Enabled = if ($ipv6) { [bool]$ipv6.Enabled } else { $false }
    }
}
$adapters | ConvertTo-Json -Compress
"#;
    let (rc, out, _) = run_powershell(ps);
    if rc != 0 || out.is_empty() {
        return Vec::new();
    }
    parse_json_array::<PhysicalAdapter>(&out)
        .into_iter()
        .filter(|a| {
            let combined = format!("{} {}", a.name, a.interface_description).to_lowercase();
            !VIRTUAL_ADAPTER_HINTS.iter().any(|h| combined.contains(h))
        })
        .collect()
}

fn get_active_ipv6_default_routes() -> Vec<Ipv6Route> {
    let ps = r#"
$r = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.DestinationPrefix -eq '::/0' } |
    Select-Object InterfaceAlias, NextHop
$r | ConvertTo-Json -Compress
"#;
    let (rc, out, _) = run_powershell(ps);
    if rc != 0 || out.is_empty() {
        return Vec::new();
    }
    parse_json_array::<Ipv6Route>(&out)
}

fn get_netbios_on_physical_adapters(phys: &[PhysicalAdapter]) -> Vec<NetBiosNic> {
    let ps = r#"
$nics = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue |
    Select-Object InterfaceIndex, Description, TcpipNetbiosOptions
$nics | ConvertTo-Json -Compress
"#;
    let (rc, out, _) = run_powershell(ps);
    if rc != 0 || out.is_empty() {
        return Vec::new();
    }
    let indices: BTreeSet<u32> = phys.iter().map(|p| p.interface_index).collect();
    parse_json_array::<NetBiosNic>(&out)
        .into_iter()
        .filter(|n| indices.contains(&n.interface_index))
        .collect()
}

pub fn parse_wslconfig(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    let mut in_wsl2 = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_wsl2 = line[1..line.len() - 1].trim().eq_ignore_ascii_case("wsl2");
            continue;
        }
        if in_wsl2 {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.trim().to_lowercase(), v.trim().to_lowercase());
            }
        }
    }
    map
}

pub fn merge_wslconfig(path: &Path) -> io::Result<()> {
    let desired: [(&str, &str); 3] = [
        ("networkingMode", "mirrored"),
        ("dnsTunneling", "true"),
        ("autoProxy", "true"),
    ];
    let existing = fs::read_to_string(path).unwrap_or_default();
    let mut out_lines: Vec<String> = Vec::new();
    let mut in_wsl2 = false;
    let mut found_wsl2 = false;
    let mut written: BTreeSet<String> = BTreeSet::new();

    for raw in existing.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_wsl2 {
                for (k, v) in desired {
                    if !written.contains(&k.to_lowercase()) {
                        out_lines.push(format!("{k}={v}"));
                        written.insert(k.to_lowercase());
                    }
                }
            }
            in_wsl2 = trimmed[1..trimmed.len() - 1].trim().eq_ignore_ascii_case("wsl2");
            if in_wsl2 {
                found_wsl2 = true;
            }
            out_lines.push(raw.to_string());
            continue;
        }
        if in_wsl2 {
            if let Some((k, _)) = trimmed.split_once('=') {
                let kl = k.trim().to_lowercase();
                if let Some((dk, dv)) = desired.iter().find(|(dk, _)| dk.to_lowercase() == kl) {
                    if !written.contains(&kl) {
                        out_lines.push(format!("{dk}={dv}"));
                        written.insert(kl);
                    }
                    continue;
                }
            }
        }
        out_lines.push(raw.to_string());
    }

    if in_wsl2 {
        for (k, v) in desired {
            if !written.contains(&k.to_lowercase()) {
                out_lines.push(format!("{k}={v}"));
            }
        }
    } else if !found_wsl2 {
        if !out_lines.is_empty() && !out_lines.last().unwrap().is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push("[wsl2]".to_string());
        for (k, v) in desired {
            out_lines.push(format!("{k}={v}"));
        }
    }

    let content = out_lines.join("\n") + "\n";
    write_bytes_atomic(path, content.as_bytes())
}

fn write_bytes_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp_name = format!(
        ".guard-tmp-{}-{}.tmp",
        std::process::id(),
        Local::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn audit_network_and_privacy(home: &Path) -> Vec<CheckResult> {
    let mut results = Vec::new();

    // 1. IPv6 leak
    let phys = get_active_physical_adapters();
    let ipv6_names: Vec<String> = phys
        .iter()
        .filter(|a| a.ipv6_enabled)
        .map(|a| a.name.clone())
        .collect();
    let routes = get_active_ipv6_default_routes();
    let non_tun_routes: Vec<&Ipv6Route> = routes
        .iter()
        .filter(|r| {
            let low = r.interface_alias.to_lowercase();
            !["tun", "singbox", "wintun", "clash", "wireguard"]
                .iter()
                .any(|h| low.contains(h))
        })
        .collect();

    if !ipv6_names.is_empty() || !non_tun_routes.is_empty() {
        results.push(CheckResult {
            id: "ipv6_leak".into(),
            category: "网络路由".into(),
            title: "物理网卡 IPv6 绕过风险".into(),
            status: "WARN".into(),
            detail: format!(
                "开启 IPv6 的物理网卡: {}；非 TUN IPv6 默认路由: {} 条",
                if ipv6_names.is_empty() {
                    "无".to_string()
                } else {
                    ipv6_names.join(", ")
                },
                non_tun_routes.len()
            ),
            fixable: true,
            requires_admin: true,
            recommendation: "禁用活动物理网卡上的 IPv6 绑定（或在代理 TUN 中接管 IPv6）".into(),
        });
    } else {
        let all_names: Vec<String> = phys.iter().map(|a| a.name.clone()).collect();
        results.push(CheckResult {
            id: "ipv6_leak".into(),
            category: "网络路由".into(),
            title: "物理网卡 IPv6 绕过风险".into(),
            status: "PASS".into(),
            detail: format!(
                "物理网卡 [{}] 均已禁用 IPv6，无非 TUN IPv6 默认路由",
                if all_names.is_empty() {
                    "无活动物理网卡".to_string()
                } else {
                    all_names.join(", ")
                }
            ),
            fixable: true,
            requires_admin: true,
            recommendation: String::new(),
        });
    }

    // 2. SMHNR
    let smhnr = read_hklm_u32(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "DisableSmartNameResolution",
    );
    let smhnr_ok = smhnr == Some(1);
    results.push(CheckResult {
        id: "dns_smhnr".into(),
        category: "DNS 防泄漏".into(),
        title: "Windows 智能多宿主名称解析 (SMHNR)".into(),
        status: if smhnr_ok { "PASS" } else { "WARN" }.into(),
        detail: if smhnr_ok {
            "已禁用 SMHNR (DisableSmartNameResolution=1)".into()
        } else {
            "未禁用 SMHNR，多网卡并发查询可能导致 DNS 泄漏".into()
        },
        fixable: true,
        requires_admin: true,
        recommendation: if smhnr_ok {
            String::new()
        } else {
            "写入 DisableSmartNameResolution = 1".into()
        },
    });

    // 3. LLMNR & mDNS
    let llmnr_off = read_hklm_u32(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    ) == Some(0);
    let mdns_off = read_hklm_u32(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableMDNS",
    ) == Some(0);
    results.push(CheckResult {
        id: "lan_llmnr_mdns".into(),
        category: "局域网广播".into(),
        title: "LLMNR 与系统 mDNS 广播".into(),
        status: if llmnr_off && mdns_off { "PASS" } else { "WARN" }.into(),
        detail: format!(
            "LLMNR={}，系统 mDNS={}",
            if llmnr_off { "已禁用" } else { "开启" },
            if mdns_off { "已禁用" } else { "开启" }
        ),
        fixable: true,
        requires_admin: true,
        recommendation: if llmnr_off && mdns_off {
            String::new()
        } else {
            "写入 EnableMulticast=0 与 EnableMDNS=0".into()
        },
    });

    // 4. Chrome & Edge policies
    let mut browser_issues = Vec::new();
    for (label, subkey) in BROWSER_POLICIES {
        let webrtc = read_hklm_string(subkey, "WebRtcIPHandling");
        let quic = read_hklm_u32(subkey, "QuicAllowed");
        let doh = read_hklm_string(subkey, "DnsOverHttpsMode");
        let mut missing = Vec::new();
        if webrtc.as_deref() != Some("disable_non_proxied_udp") {
            missing.push("WebRTC");
        }
        if quic != Some(0) {
            missing.push("QUIC");
        }
        if doh.as_deref() != Some("off") {
            missing.push("DoH");
        }
        if !missing.is_empty() {
            browser_issues.push(format!("{label} 未锁定: {}", missing.join(",")));
        }
    }
    results.push(CheckResult {
        id: "browser_policies".into(),
        category: "浏览器策略".into(),
        title: "Chrome / Edge WebRTC + QUIC + DoH 策略".into(),
        status: if browser_issues.is_empty() { "PASS" } else { "WARN" }.into(),
        detail: if browser_issues.is_empty() {
            "Chrome 与 Edge 策略已全部锁定（重启或重载策略后生效）".into()
        } else {
            browser_issues.join("；")
        },
        fixable: true,
        requires_admin: true,
        recommendation: if browser_issues.is_empty() {
            String::new()
        } else {
            "写入 WebRtcIPHandling=disable_non_proxied_udp、QuicAllowed=0、DnsOverHttpsMode=off".into()
        },
    });

    // 5. NetBIOS over TCP/IP
    let nbs = get_netbios_on_physical_adapters(&phys);
    let nb_open: Vec<String> = nbs
        .iter()
        .filter(|n| n.tcpip_netbios_options != Some(2))
        .map(|n| n.description.clone().unwrap_or_else(|| "Unknown".into()))
        .collect();
    results.push(CheckResult {
        id: "netbios_tcpip".into(),
        category: "局域网广播".into(),
        title: "物理网卡 NetBIOS over TCP/IP (UDP 137/138)".into(),
        status: if nb_open.is_empty() { "PASS" } else { "WARN" }.into(),
        detail: if nb_open.is_empty() {
            "物理网卡已禁用 NetBIOS".into()
        } else {
            format!("以下网卡仍启用 NetBIOS: {}", nb_open.join(", "))
        },
        fixable: true,
        requires_admin: true,
        recommendation: if nb_open.is_empty() {
            String::new()
        } else {
            "调用 SetTcpipNetbios(2) 关闭物理网卡 NetBIOS".into()
        },
    });

    // 6. Delivery Optimization P2P
    let do_val = read_hklm_u32(
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "DODownloadMode",
    );
    let do_safe = matches!(do_val, Some(0 | 99 | 100));
    results.push(CheckResult {
        id: "delivery_opt".into(),
        category: "局域网与 P2P".into(),
        title: "Windows 传递优化 P2P (TCP 7680)".into(),
        status: if do_safe { "PASS" } else { "WARN" }.into(),
        detail: if do_safe {
            format!("已禁用 P2P 共享 (DODownloadMode={})", do_val.unwrap_or(0))
        } else {
            "未禁止 Windows 更新 P2P 共享".into()
        },
        fixable: true,
        requires_admin: true,
        recommendation: if do_safe {
            String::new()
        } else {
            "设置 DODownloadMode = 0（仅 HTTP 下载）".into()
        },
    });

    // 7. WSL2 .wslconfig
    let wsl = parse_wslconfig(&home.join(".wslconfig"));
    let wsl_ok = wsl.get("networkingmode").map(String::as_str) == Some("mirrored")
        && wsl.get("dnstunneling").map(String::as_str) == Some("true")
        && wsl.get("autoproxy").map(String::as_str) == Some("true");
    results.push(CheckResult {
        id: "wsl_config".into(),
        category: "虚拟化 / WSL2".into(),
        title: "WSL2 镜像网络与自动代理 (.wslconfig)".into(),
        status: if wsl_ok { "PASS" } else { "WARN" }.into(),
        detail: if wsl_ok {
            "已配置 networkingMode=mirrored / dnsTunneling=true / autoProxy=true".into()
        } else {
            "未配置镜像网络与自动代理，WSL2 默认 NAT 可能绕过代理/DNS".into()
        },
        fixable: true,
        requires_admin: false,
        recommendation: if wsl_ok {
            String::new()
        } else {
            "写入 ~/.wslconfig 并在下次启动 WSL 时生效".into()
        },
    });

    // 8. Proxy & TUN runtime status (read-only)
    let ps_proxy = r#"
$tun = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and ($_.Name -match 'tun|singbox|clash|wireguard|wintun' -or $_.InterfaceDescription -match 'tun|wintun|wireguard') } | Select-Object -ExpandProperty Name
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$lanProxy = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(7890,7897,10808,10809,10810) -and $_.LocalAddress -in @('0.0.0.0','::') } | Select-Object LocalAddress, LocalPort
[PSCustomObject]@{
    TunAdapters = @($tun)
    ProxyEnable = if ($inet) { [int]$inet.ProxyEnable } else { 0 }
    ProxyServer = if ($inet -and $inet.ProxyServer) { [string]$inet.ProxyServer } else { '' }
    LanExposedCount = @($lanProxy).Count
} | ConvertTo-Json -Compress
"#;
    let (rc, out, _) = run_powershell(ps_proxy);
    if rc == 0 && !out.is_empty() {
        if let Ok(v) = serde_json::from_str::<Value>(&out) {
            let tuns: Vec<String> = match v.get("TunAdapters") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect(),
                Some(Value::String(s)) if !s.is_empty() => vec![s.clone()],
                _ => Vec::new(),
            };
            let p_en = v.get("ProxyEnable").and_then(Value::as_i64).unwrap_or(0);
            let p_srv = v
                .get("ProxyServer")
                .and_then(Value::as_str)
                .unwrap_or("");
            let exposed = v
                .get("LanExposedCount")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let proxy_desc = if p_en == 1 {
                format!("开启({p_srv})")
            } else {
                "关闭".to_string()
            };
            let tun_desc = if tuns.is_empty() {
                "未检测到".to_string()
            } else {
                tuns.join(", ")
            };
            if exposed > 0 {
                results.push(CheckResult {
                    id: "proxy_runtime".into(),
                    category: "代理状态".into(),
                    title: "本地代理端口监听与 TUN 状态".into(),
                    status: "WARN".into(),
                    detail: format!(
                        "警告：检测到 {exposed} 个常见代理端口监听在 0.0.0.0/::；TUN=[{tun_desc}]；系统代理={proxy_desc}"
                    ),
                    fixable: false,
                    requires_admin: false,
                    recommendation: "在代理软件中关闭“允许局域网连接 (Allow LAN)”".into(),
                });
            } else {
                results.push(CheckResult {
                    id: "proxy_runtime".into(),
                    category: "代理状态".into(),
                    title: "本地代理端口监听与 TUN 状态".into(),
                    status: if !tuns.is_empty() { "PASS" } else { "INFO" }.into(),
                    detail: format!(
                        "TUN=[{tun_desc}]；系统代理={proxy_desc}；常见代理端口未向局域网暴露"
                    ),
                    fixable: false,
                    requires_admin: false,
                    recommendation: String::new(),
                });
            }
        }
    }

    results
}

pub fn apply_network_fixes<F>(
    selected_ids: Option<&[String]>,
    home: &Path,
    mut log: F,
) -> Vec<FixOutcome>
where
    F: FnMut(&str),
{
    let targets: BTreeSet<String> = match selected_ids {
        Some(list) => list.iter().cloned().collect(),
        None => [
            "ipv6_leak",
            "dns_smhnr",
            "lan_llmnr_mdns",
            "browser_policies",
            "netbios_tcpip",
            "delivery_opt",
            "wsl_config",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
    };

    let admin = is_admin();
    let mut outcomes = Vec::new();

    let check_admin = |id: &str, outcomes: &mut Vec<FixOutcome>, log: &mut F| -> bool {
        if !admin {
            let msg = "需要管理员权限，请以管理员身份运行本程序".to_string();
            log(&format!("[SKIP] {id}: {msg}"));
            outcomes.push(FixOutcome {
                id: id.into(),
                ok: false,
                message: msg,
            });
            false
        } else {
            true
        }
    };

    if targets.contains("ipv6_leak") && check_admin("ipv6_leak", &mut outcomes, &mut log) {
        let phys = get_active_physical_adapters();
        let to_disable: Vec<String> = phys
            .iter()
            .filter(|a| a.ipv6_enabled)
            .map(|a| a.name.clone())
            .collect();
        if to_disable.is_empty() {
            log("[OK] ipv6_leak: 物理网卡均已禁用 IPv6");
            outcomes.push(FixOutcome {
                id: "ipv6_leak".into(),
                ok: true,
                message: "活动物理网卡均已禁用 IPv6，无需修改".into(),
            });
        } else {
            let mut errs = Vec::new();
            for name in &to_disable {
                let safe = name.replace('\'', "''");
                let (rc, _, err) = run_powershell(&format!(
                    "Disable-NetAdapterBinding -Name '{safe}' -ComponentID ms_tcpip6"
                ));
                if rc != 0 {
                    errs.push(format!("{name}: {err}"));
                }
            }
            if errs.is_empty() {
                let msg = format!("已禁用 IPv6: {}", to_disable.join(", "));
                log(&format!("[OK] ipv6_leak: {msg}"));
                outcomes.push(FixOutcome {
                    id: "ipv6_leak".into(),
                    ok: true,
                    message: msg,
                });
            } else {
                let msg = errs.join("; ");
                log(&format!("[FAIL] ipv6_leak: {msg}"));
                outcomes.push(FixOutcome {
                    id: "ipv6_leak".into(),
                    ok: false,
                    message: msg,
                });
            }
        }
    }

    if targets.contains("dns_smhnr") && check_admin("dns_smhnr", &mut outcomes, &mut log) {
        match write_hklm_u32(
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "DisableSmartNameResolution",
            1,
        ) {
            Ok(()) => {
                let _ = run_powershell("ipconfig /flushdns");
                log("[OK] dns_smhnr: 已禁用 SMHNR 并刷新 DNS 缓存");
                outcomes.push(FixOutcome {
                    id: "dns_smhnr".into(),
                    ok: true,
                    message: "已写入 DisableSmartNameResolution=1 并刷新 DNS 缓存".into(),
                });
            }
            Err(e) => {
                log(&format!("[FAIL] dns_smhnr: {e}"));
                outcomes.push(FixOutcome {
                    id: "dns_smhnr".into(),
                    ok: false,
                    message: e.to_string(),
                });
            }
        }
    }

    if targets.contains("lan_llmnr_mdns") && check_admin("lan_llmnr_mdns", &mut outcomes, &mut log)
    {
        let r1 = write_hklm_u32(
            r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
            "EnableMulticast",
            0,
        );
        let r2 = write_hklm_u32(
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
            "EnableMDNS",
            0,
        );
        match (r1, r2) {
            (Ok(()), Ok(())) => {
                log("[OK] lan_llmnr_mdns: 已禁用 LLMNR 与系统 mDNS");
                outcomes.push(FixOutcome {
                    id: "lan_llmnr_mdns".into(),
                    ok: true,
                    message: "已禁用 LLMNR 与系统 mDNS（mDNS 重启电脑后彻底生效）".into(),
                });
            }
            (e1, e2) => {
                let msg = format!("{e1:?} / {e2:?}");
                log(&format!("[FAIL] lan_llmnr_mdns: {msg}"));
                outcomes.push(FixOutcome {
                    id: "lan_llmnr_mdns".into(),
                    ok: false,
                    message: msg,
                });
            }
        }
    }

    if targets.contains("browser_policies")
        && check_admin("browser_policies", &mut outcomes, &mut log)
    {
        let mut errs = Vec::new();
        for (label, subkey) in BROWSER_POLICIES {
            if let Err(e) = write_hklm_string(subkey, "WebRtcIPHandling", "disable_non_proxied_udp")
            {
                errs.push(format!("{label} WebRTC: {e}"));
            }
            if let Err(e) = write_hklm_u32(subkey, "QuicAllowed", 0) {
                errs.push(format!("{label} QUIC: {e}"));
            }
            if let Err(e) = write_hklm_string(subkey, "DnsOverHttpsMode", "off") {
                errs.push(format!("{label} DoH: {e}"));
            }
        }
        if errs.is_empty() {
            log("[OK] browser_policies: Chrome & Edge 策略已锁定");
            outcomes.push(FixOutcome {
                id: "browser_policies".into(),
                ok: true,
                message: "已锁定 Chrome & Edge WebRTC/QUIC/DoH（请重启浏览器或重载 chrome://policy）"
                    .into(),
            });
        } else {
            let msg = errs.join("; ");
            log(&format!("[FAIL] browser_policies: {msg}"));
            outcomes.push(FixOutcome {
                id: "browser_policies".into(),
                ok: false,
                message: msg,
            });
        }
    }

    if targets.contains("netbios_tcpip") && check_admin("netbios_tcpip", &mut outcomes, &mut log) {
        let phys = get_active_physical_adapters();
        let nbs = get_netbios_on_physical_adapters(&phys);
        let to_fix: Vec<String> = nbs
            .iter()
            .filter(|n| n.tcpip_netbios_options != Some(2))
            .map(|n| n.interface_index.to_string())
            .collect();
        if to_fix.is_empty() {
            log("[OK] netbios_tcpip: 物理网卡均已禁用 NetBIOS");
            outcomes.push(FixOutcome {
                id: "netbios_tcpip".into(),
                ok: true,
                message: "物理网卡 NetBIOS 均已禁用".into(),
            });
        } else {
            let ps = format!(
                "$indices = @({}); Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Where-Object {{ $indices -contains $_.InterfaceIndex }} | ForEach-Object {{ $r = Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]2 }}; if ($r.ReturnValue -ne 0) {{ throw \"failed: $($r.ReturnValue)\" }} }}",
                to_fix.join(",")
            );
            let (rc, _, err) = run_powershell(&ps);
            if rc == 0 {
                let msg = format!("已禁用 {} 个物理网卡的 NetBIOS", to_fix.len());
                log(&format!("[OK] netbios_tcpip: {msg}"));
                outcomes.push(FixOutcome {
                    id: "netbios_tcpip".into(),
                    ok: true,
                    message: msg,
                });
            } else {
                log(&format!("[FAIL] netbios_tcpip: {err}"));
                outcomes.push(FixOutcome {
                    id: "netbios_tcpip".into(),
                    ok: false,
                    message: err,
                });
            }
        }
    }

    if targets.contains("delivery_opt") && check_admin("delivery_opt", &mut outcomes, &mut log) {
        match write_hklm_u32(
            r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
            "DODownloadMode",
            0,
        ) {
            Ok(()) => {
                log("[OK] delivery_opt: 已禁用 Windows 传递优化 P2P");
                outcomes.push(FixOutcome {
                    id: "delivery_opt".into(),
                    ok: true,
                    message: "已写入 DODownloadMode=0（禁止 P2P 共享更新）".into(),
                });
            }
            Err(e) => {
                log(&format!("[FAIL] delivery_opt: {e}"));
                outcomes.push(FixOutcome {
                    id: "delivery_opt".into(),
                    ok: false,
                    message: e.to_string(),
                });
            }
        }
    }

    if targets.contains("wsl_config") {
        let cfg = home.join(".wslconfig");
        match merge_wslconfig(&cfg) {
            Ok(()) => {
                let msg = format!("已写入 {}（下次启动 WSL 生效）", cfg.display());
                log(&format!("[OK] wsl_config: {msg}"));
                outcomes.push(FixOutcome {
                    id: "wsl_config".into(),
                    ok: true,
                    message: msg,
                });
            }
            Err(e) => {
                log(&format!("[FAIL] wsl_config: {e}"));
                outcomes.push(FixOutcome {
                    id: "wsl_config".into(),
                    ok: false,
                    message: e.to_string(),
                });
            }
        }
    }

    outcomes
}

pub fn rollback_network_fixes<F>(mut log: F) -> Vec<FixOutcome>
where
    F: FnMut(&str),
{
    if !is_admin() {
        let msg = "恢复系统默认设置需要管理员权限".to_string();
        log(&format!("[FAIL] {msg}"));
        return vec![FixOutcome {
            id: "admin".into(),
            ok: false,
            message: msg,
        }];
    }

    let mut outcomes = Vec::new();
    let phys = get_active_physical_adapters();
    for a in &phys {
        let safe = a.name.replace('\'', "''");
        let (rc, _, err) = run_powershell(&format!(
            "Enable-NetAdapterBinding -Name '{safe}' -ComponentID ms_tcpip6"
        ));
        let ok = rc == 0;
        let msg = if ok {
            format!("已恢复 IPv6 ({})", a.name)
        } else {
            err
        };
        log(&format!("[{}] {msg}", if ok { "OK" } else { "FAIL" }));
        outcomes.push(FixOutcome {
            id: format!("ipv6:{}", a.name),
            ok,
            message: msg,
        });
    }

    let idx_list: Vec<String> = phys.iter().map(|a| a.interface_index.to_string()).collect();
    if !idx_list.is_empty() {
        let ps = format!(
            "$indices = @({}); Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | Where-Object {{ $indices -contains $_.InterfaceIndex }} | ForEach-Object {{ Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]0 }} | Out-Null }}",
            idx_list.join(",")
        );
        let (rc, _, err) = run_powershell(&ps);
        let ok = rc == 0;
        outcomes.push(FixOutcome {
            id: "netbios".into(),
            ok,
            message: if ok { "已恢复 NetBIOS 默认值".into() } else { err },
        });
    }

    delete_hklm_value(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "DisableSmartNameResolution",
    );
    delete_hklm_value(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    );
    delete_hklm_value(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableMDNS",
    );
    delete_hklm_value(
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "DODownloadMode",
    );
    for (_, subkey) in BROWSER_POLICIES {
        delete_hklm_value(subkey, "WebRtcIPHandling");
        delete_hklm_value(subkey, "QuicAllowed");
        delete_hklm_value(subkey, "DnsOverHttpsMode");
    }
    log("[OK] 已清理 DNS / mDNS / 浏览器 / 传递优化策略键（.wslconfig 保留未删）");
    outcomes.push(FixOutcome {
        id: "registry_policies".into(),
        ok: true,
        message: "已清理加固策略注册表项".into(),
    });
    outcomes
}

// ---------------- Claude Windows Safe Audit & Cleanup ----------------

pub fn get_running_claude_processes() -> Vec<String> {
    let (rc, out, _) = run_powershell(
        "Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'claude' } | Select-Object -ExpandProperty ProcessName",
    );
    if rc != 0 || out.is_empty() {
        return Vec::new();
    }
    let set: BTreeSet<String> = out
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    set.into_iter().collect()
}

fn ensure_no_symlink(home: &Path, path: &Path) -> Result<(), String> {
    if !path.starts_with(home) {
        return Err(format!("路径超出用户目录范围: {}", path.display()));
    }
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p == home {
            break;
        }
        if let Ok(meta) = fs::symlink_metadata(p) {
            if meta.file_type().is_symlink() {
                return Err(format!("拒绝符号链接路径: {}", p.display()));
            }
        }
        cur = p.parent();
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<(String, u64), String> {
    let mut f = File::open(path).map_err(|e| format!("无法读取 {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("读取失败 {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let digest = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok((digest, total))
}

fn collect_inventory(root: &Path) -> Result<BTreeMap<String, FileEntry>, String> {
    let mut map = BTreeMap::new();
    fn walk(
        base: &Path,
        cur: &Path,
        out: &mut BTreeMap<String, FileEntry>,
    ) -> Result<(), String> {
        let meta =
            fs::symlink_metadata(cur).map_err(|e| format!("读取元数据失败 {}: {e}", cur.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("拒绝目标中的符号链接: {}", cur.display()));
        }
        let rel = if cur == base {
            ".".to_string()
        } else {
            cur.strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('/', "\\")
        };
        if meta.is_dir() {
            out.insert(
                rel,
                FileEntry {
                    kind: Some("directory".into()),
                    sha256: None,
                    size: None,
                },
            );
            let mut entries: Vec<PathBuf> = fs::read_dir(cur)
                .map_err(|e| format!("读取目录失败 {}: {e}", cur.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .collect();
            entries.sort();
            for e in entries {
                walk(base, &e, out)?;
            }
        } else if meta.is_file() {
            let (hash, size) = sha256_file(cur)?;
            out.insert(
                rel,
                FileEntry {
                    kind: None,
                    sha256: Some(hash),
                    size: Some(size),
                },
            );
        } else {
            return Err(format!("拒绝非普通文件: {}", cur.display()));
        }
        Ok(())
    }
    walk(root, root, &mut map)?;
    Ok(map)
}

fn copy_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() {
        return Err(format!("拒绝复制符号链接: {}", src.display()));
    }
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        if let Some(p) = dst.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        fs::copy(src, dst).map_err(|e| format!("复制失败 {} -> {}: {e}", src.display(), dst.display()))?;
    }
    Ok(())
}

fn move_path(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback: copy + verify + remove
    let snap = collect_inventory(src)?;
    copy_recursive(src, dst)?;
    if collect_inventory(dst)? != snap {
        return Err(format!("跨盘移动校验失败: {}", src.display()));
    }
    if src.is_dir() {
        fs::remove_dir_all(src).map_err(|e| e.to_string())?;
    } else {
        fs::remove_file(src).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn plan_claude_cleanup(
    home: &Path,
    scopes: &[String],
) -> Result<(Vec<PathBuf>, Vec<(PathBuf, Vec<String>)>), String> {
    let scope_set: BTreeSet<&str> = scopes.iter().map(String::as_str).collect();
    let mut move_candidates = Vec::new();
    let mut edits = Vec::new();

    if scope_set.contains("cache") {
        move_candidates.extend([
            home.join(".claude").join("cache"),
            home.join(".claude").join("stats-cache.json"),
            home.join(".claude").join("telemetry"),
            home.join("AppData").join("Local").join("Claude").join("Logs"),
            home.join("AppData")
                .join("Local")
                .join("claude-cli-nodejs")
                .join("Cache"),
        ]);
        let roaming = home.join("AppData").join("Roaming").join("Claude");
        for name in [
            "Cache",
            "Code Cache",
            "GPUCache",
            "DawnGraphiteCache",
            "DawnWebGPUCache",
            "GPUPersistentCache",
            "GraphiteDawnCache",
            "Crashpad",
            "sentry",
            "window-state.json",
            "vm-support-probe.json",
        ] {
            move_candidates.push(roaming.join(name));
        }
    }

    if scope_set.contains("account") {
        move_candidates.extend([
            home.join(".claude").join(".credentials.json"),
            home.join(".claude").join("daemon-auth-status.json"),
            home.join(".claude").join("daemon-auth-cooldown"),
            home.join(".claude").join("daemon"),
            home.join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("config.json.journal"),
        ]);

        let mut json_files = vec![
            home.join(".claude.json"),
            home.join(".claude.json.backup"),
            home.join("AppData")
                .join("Roaming")
                .join("Claude")
                .join("config.json"),
        ];
        let backups = home.join(".claude").join("backups");
        if backups.is_dir() {
            ensure_no_symlink(home, &backups)?;
            let mut bfiles: Vec<PathBuf> = fs::read_dir(&backups)
                .map_err(|e| e.to_string())?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with(".claude.json.backup."))
                        .unwrap_or(false)
                })
                .collect();
            bfiles.sort();
            json_files.extend(bfiles);
        }

        for jf in json_files {
            if !jf.exists() {
                continue;
            }
            ensure_no_symlink(home, &jf)?;
            let raw = fs::read_to_string(&jf)
                .map_err(|e| format!("读取 JSON 失败 {}: {e}", jf.display()))?;
            let val: Value = serde_json::from_str(&raw)
                .map_err(|e| format!("解析 JSON 失败 {}: {e}", jf.display()))?;
            let obj = val
                .as_object()
                .ok_or_else(|| format!("JSON 顶层不是对象: {}", jf.display()))?;
            let matched: Vec<String> = ACCOUNT_KEYS
                .iter()
                .filter(|&&k| obj.contains_key(k))
                .map(|&k| k.to_string())
                .collect();
            if !matched.is_empty() {
                edits.push((jf, matched));
            }
        }
    }

    let mut moves_set = BTreeSet::new();
    for p in move_candidates {
        if fs::symlink_metadata(&p).is_ok() {
            ensure_no_symlink(home, &p)?;
            moves_set.insert(p);
        }
    }
    Ok((moves_set.into_iter().collect(), edits))
}

pub fn audit_claude(home: &Path, scopes: &[String]) -> Result<ClaudeAuditReport, String> {
    let procs = get_running_claude_processes();
    let (moves, edits) = plan_claude_cleanup(home, scopes)?;
    Ok(ClaudeAuditReport {
        running_processes: procs,
        scopes: scopes
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        move_candidates: moves
            .into_iter()
            .map(|p| p.strip_prefix(home).unwrap().to_string_lossy().to_string())
            .collect(),
        edit_candidates: edits
            .into_iter()
            .map(|(p, keys)| ClaudeEditCandidate {
                path: p.strip_prefix(home).unwrap().to_string_lossy().to_string(),
                keys,
            })
            .collect(),
    })
}

pub fn apply_claude_cleanup<G, F>(
    home: &Path,
    scopes: &[String],
    process_guard: G,
    mut log: F,
) -> Result<ClaudeCleanupReport, String>
where
    G: Fn() -> Vec<String>,
    F: FnMut(&str),
{
    let procs = process_guard();
    if !procs.is_empty() {
        return Err(format!(
            "检测到 Claude 相关进程正在运行，请先正常退出: {}",
            procs.join(", ")
        ));
    }

    let (moves, edits) = plan_claude_cleanup(home, scopes)?;
    let mut sources: Vec<PathBuf> = Vec::new();
    for p in moves.iter().chain(edits.iter().map(|(p, _)| p)) {
        if !sources.contains(p) {
            sources.push(p.clone());
        }
    }

    let sorted_scopes: Vec<String> = scopes
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if sources.is_empty() {
        log("[INFO] 未发现需要清理的 Claude 目标");
        return Ok(ClaudeCleanupReport {
            status: "nothing-to-do".into(),
            backup: None,
            removed_quarantine: None,
            scopes: sorted_scopes,
            moved: Vec::new(),
            edited: Vec::new(),
            error: None,
        });
    }

    let mut snapshots: BTreeMap<PathBuf, BTreeMap<String, FileEntry>> = BTreeMap::new();
    for p in &sources {
        snapshots.insert(p.clone(), collect_inventory(p)?);
    }

    let stamp = Local::now().format("%Y%m%d-%H%M%S-%3f").to_string();
    let backup_root = home.join("ClaudeBackups").join(format!("win-guard-{stamp}"));
    let removed_root = home
        .join("ClaudeBackups")
        .join(format!("win-guard-{stamp}-removed"));
    ensure_no_symlink(home, &backup_root)?;
    ensure_no_symlink(home, &removed_root)?;
    fs::create_dir_all(&backup_root).map_err(|e| format!("创建备份目录失败: {e}"))?;

    let mut report = ClaudeCleanupReport {
        status: "backing-up".into(),
        backup: Some(backup_root.to_string_lossy().to_string()),
        removed_quarantine: Some(removed_root.to_string_lossy().to_string()),
        scopes: sorted_scopes,
        moved: Vec::new(),
        edited: Vec::new(),
        error: None,
    };
    let report_path = backup_root.join("report.json");
    let write_report = |rep: &ClaudeCleanupReport| -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(rep).map_err(|e| e.to_string())?;
        write_bytes_atomic(&report_path, &bytes).map_err(|e| e.to_string())
    };
    write_report(&report)?;

    let mut exec = || -> Result<(), String> {
        log(&format!(
            "[1/3] 正在备份到 {} 并逐文件校验 SHA-256 ...",
            backup_root.display()
        ));
        let mut hashes_rel = BTreeMap::new();
        for p in &sources {
            let rel = p.strip_prefix(home).unwrap();
            let dst = backup_root.join(rel);
            copy_recursive(p, &dst)?;
            if collect_inventory(&dst)? != snapshots[p] {
                return Err(format!("备份 SHA-256 校验失败: {}", p.display()));
            }
            hashes_rel.insert(rel.to_string_lossy().to_string(), snapshots[p].clone());
        }
        let hashes_bytes = serde_json::to_vec_pretty(&hashes_rel).map_err(|e| e.to_string())?;
        write_bytes_atomic(&backup_root.join("hashes.json"), &hashes_bytes)
            .map_err(|e| e.to_string())?;

        // Re-check before mutating
        let procs = process_guard();
        if !procs.is_empty() {
            return Err(format!(
                "备份期间检测到 Claude 进程启动，已中止: {}",
                procs.join(", ")
            ));
        }
        for p in &sources {
            if collect_inventory(p)? != snapshots[p] {
                return Err(format!("备份期间源文件发生变化，已中止: {}", p.display()));
            }
        }

        report.status = "applying".into();
        write_report(&report)?;
        fs::create_dir_all(&removed_root).map_err(|e| e.to_string())?;

        log(&format!(
            "[2/3] 正在移出 {} 个缓存/凭据项至隔离目录 ...",
            moves.len()
        ));
        for p in &moves {
            let rel = p.strip_prefix(home).unwrap();
            let dst = removed_root.join(rel);
            move_path(p, &dst)?;
            if collect_inventory(&dst)? != snapshots[p] {
                return Err(format!("隔离副本 SHA-256 校验失败: {}", p.display()));
            }
            report.moved.push(rel.to_string_lossy().to_string());
            write_report(&report)?;
        }

        log(&format!(
            "[3/3] 正在按白名单字段清理 {} 个 JSON 文件 ...",
            edits.len()
        ));
        for (p, keys) in &edits {
            let rel = p.strip_prefix(home).unwrap();
            let raw = fs::read_to_string(p).map_err(|e| e.to_string())?;
            let mut val: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            let obj = val
                .as_object_mut()
                .ok_or_else(|| format!("JSON 顶层不是对象: {}", p.display()))?;
            for k in keys {
                obj.remove(k);
            }
            let mut out_str = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            out_str.push('\n');
            write_bytes_atomic(p, out_str.as_bytes()).map_err(|e| e.to_string())?;

            let reloaded: Value = serde_json::from_str(
                &fs::read_to_string(p).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            if reloaded != val
                || keys
                    .iter()
                    .any(|k| reloaded.as_object().map(|o| o.contains_key(k)).unwrap_or(false))
            {
                return Err(format!("JSON 写入复检失败: {}", p.display()));
            }
            report.edited.push(ClaudeEditCandidate {
                path: rel.to_string_lossy().to_string(),
                keys: keys.clone(),
            });
            write_report(&report)?;
        }

        report.status = "complete".into();
        write_report(&report)?;
        log(&format!("[DONE] 清理完成！报告: {}", report_path.display()));
        Ok(())
    };

    if let Err(err) = exec() {
        report.status = "partial-or-stopped".into();
        report.error = Some(err.clone());
        let _ = write_report(&report);
        log(&format!("[ERROR] {err}"));
        return Err(err);
    }

    Ok(report)
}

pub fn export_markdown_report(
    net_results: &[CheckResult],
    claude_audit: Option<&ClaudeAuditReport>,
    out_path: &Path,
) -> Result<(), String> {
    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut lines = vec![
        "# Windows 本地隐私防泄漏与 Claude 环境体检报告".to_string(),
        String::new(),
        format!("- 生成时间：`{now}`"),
        format!("- 管理员权限：`{}`", if is_admin() { "是" } else { "否" }),
        String::new(),
        "## 一、网络与浏览器防泄漏检查".to_string(),
        String::new(),
        "| 状态 | 类别 | 检查项 | 详情 |".to_string(),
        "| --- | --- | --- | --- |".to_string(),
    ];
    for r in net_results {
        lines.push(format!(
            "| **{}** | {} | {} | {} |",
            r.status, r.category, r.title, r.detail
        ));
    }

    if let Some(ca) = claude_audit {
        lines.push(String::new());
        lines.push("## 二、Claude 本机只读审计".to_string());
        lines.push(String::new());
        lines.push(format!(
            "- 运行中的 Claude 进程：`{}`",
            if ca.running_processes.is_empty() {
                "无".to_string()
            } else {
                ca.running_processes.join(", ")
            }
        ));
        lines.push(format!("- 待移出缓存/凭据项（{} 项）：", ca.move_candidates.len()));
        if ca.move_candidates.is_empty() {
            lines.push("  - （无）".into());
        } else {
            for m in &ca.move_candidates {
                lines.push(format!("  - `{m}`"));
            }
        }
        lines.push(format!("- 含旧账号字段的 JSON（{} 项）：", ca.edit_candidates.len()));
        if ca.edit_candidates.is_empty() {
            lines.push("  - （无）".into());
        } else {
            for e in &ca.edit_candidates {
                lines.push(format!("  - `{}` -> 字段 `{}`", e.path, e.keys.join(", ")));
            }
        }
    }

    let content = lines.join("\n") + "\n";
    write_bytes_atomic(out_path, content.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wpg-test-{tag}-{}-{}",
            std::process::id(),
            Local::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_merge_wslconfig_preserves_existing_settings() {
        let dir = temp_dir("wsl");
        let cfg = dir.join(".wslconfig");
        fs::write(&cfg, "[wsl2]\nmemory=8GB\nnetworkingMode=nat\n").unwrap();
        merge_wslconfig(&cfg).unwrap();
        let parsed = parse_wslconfig(&cfg);
        assert_eq!(parsed.get("memory").map(String::as_str), Some("8gb"));
        assert_eq!(parsed.get("networkingmode").map(String::as_str), Some("mirrored"));
        assert_eq!(parsed.get("dnstunneling").map(String::as_str), Some("true"));
        assert_eq!(parsed.get("autoproxy").map(String::as_str), Some("true"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_claude_cleanup_sha256_backup_and_preserve() {
        let home = temp_dir("claude");
        let cdir = home.join(".claude");
        fs::create_dir_all(cdir.join("cache")).unwrap();
        fs::write(cdir.join("cache").join("x.bin"), b"cache-bytes").unwrap();
        fs::create_dir_all(cdir.join("projects").join("p1")).unwrap();
        fs::write(cdir.join("projects").join("p1").join("chat.jsonl"), "keep\n").unwrap();
        fs::write(cdir.join(".credentials.json"), r#"{"token":"secret"}"#).unwrap();
        fs::create_dir_all(cdir.join("daemon")).unwrap();
        fs::write(cdir.join("daemon").join("control.key"), b"key").unwrap();
        fs::create_dir_all(cdir.join("backups")).unwrap();

        let main_json = home.join(".claude.json");
        fs::write(
            &main_json,
            r#"{"oauthAccount":{"email":"a@b.c"},"userID":"u1","machineID":"m1","nested":{"k":[1,2]}}"#,
        )
        .unwrap();
        let bkp_json = cdir.join("backups").join(".claude.json.backup.123");
        fs::write(&bkp_json, r#"{"oauthAccount":{"email":"old"},"keep":true}"#).unwrap();

        let scopes = vec!["cache".to_string(), "account".to_string()];
        let rep = apply_claude_cleanup(&home, &scopes, || Vec::new(), |_| {}).unwrap();
        assert_eq!(rep.status, "complete");
        assert!(!cdir.join("cache").exists());
        assert!(!cdir.join(".credentials.json").exists());
        assert!(!cdir.join("daemon").exists());
        assert_eq!(
            fs::read_to_string(cdir.join("projects").join("p1").join("chat.jsonl")).unwrap(),
            "keep\n"
        );

        let after: Value = serde_json::from_str(&fs::read_to_string(&main_json).unwrap()).unwrap();
        assert!(after.get("oauthAccount").is_none());
        assert_eq!(after.get("userID").and_then(Value::as_str), Some("u1"));
        assert_eq!(after.get("machineID").and_then(Value::as_str), Some("m1"));
        assert_eq!(after["nested"]["k"][1], Value::from(2));

        let bkp_root = PathBuf::from(rep.backup.unwrap());
        assert!(bkp_root.join("report.json").exists());
        assert!(bkp_root.join("hashes.json").exists());
        assert!(bkp_root.join(".claude").join(".credentials.json").exists());

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn test_claude_cleanup_aborts_on_running_process() {
        let home = temp_dir("proc");
        fs::create_dir_all(home.join(".claude").join("cache")).unwrap();
        fs::write(home.join(".claude").join("cache").join("a"), b"1").unwrap();
        let scopes = vec!["cache".to_string()];
        let res = apply_claude_cleanup(&home, &scopes, || vec!["claude".into()], |_| {});
        assert!(res.is_err());
        assert!(home.join(".claude").join("cache").join("a").exists());
        let _ = fs::remove_dir_all(&home);
    }
}
