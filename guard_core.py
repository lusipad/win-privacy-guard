#!/usr/bin/env python3
"""
Windows 本地网络防泄漏体检/加固 + Claude 本机安全清理核心引擎
- 仅使用 Python 标准库，无第三方依赖
- 遵循最小修改、先备份后校验、可回滚、不伪造设备标识的安全原则
"""
from __future__ import annotations

import configparser
import ctypes
import dataclasses
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
import winreg

ACCOUNT_KEYS: Tuple[str, ...] = (
    "oauthAccount",
    "accountUuid",
    "oauth:tokenCache",
    "oauth:tokenCacheV2",
    "lastKnownAccountUuid",
)

VIRTUAL_ADAPTER_HINTS = (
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
)

BROWSER_POLICIES = (
    ("Chrome", r"SOFTWARE\Policies\Google\Chrome"),
    ("Edge", r"SOFTWARE\Policies\Microsoft\Edge"),
)


@dataclasses.dataclass
class CheckResult:
    id: str
    category: str
    title: str
    status: str  # PASS | WARN | INFO | ERROR
    detail: str
    fixable: bool = False
    requires_admin: bool = False
    recommendation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_powershell(script: str, timeout: int = 20) -> Tuple[int, str, str]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=creationflags,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def read_reg_value(root: int, subkey: str, name: str) -> Tuple[bool, Any]:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return True, value
    except FileNotFoundError:
        return False, None
    except OSError:
        return False, None


def write_reg_value(root: int, subkey: str, name: str, value: Any, reg_type: int) -> None:
    with winreg.CreateKeyEx(root, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, name, 0, reg_type, value)


def delete_reg_value(root: int, subkey: str, name: str) -> bool:
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, name)
            return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


def get_active_physical_adapters() -> List[Dict[str, Any]]:
    ps = r"""
$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object {
    $ipv6 = Get-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue
    [PSCustomObject]@{
        Name = $_.Name
        InterfaceDescription = $_.InterfaceDescription
        InterfaceIndex = $_.ifIndex
        IPv6Enabled = if ($ipv6) { [bool]$ipv6.Enabled } else { $false }
    }
}
$adapters | ConvertTo-Json -Compress
"""
    rc, out, _ = run_powershell(ps)
    if rc != 0 or not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    result = []
    for item in parsed:
        combined = f"{item.get('Name', '')} {item.get('InterfaceDescription', '')}".lower()
        if any(h in combined for h in VIRTUAL_ADAPTER_HINTS):
            continue
        result.append(item)
    return result


def get_active_ipv6_default_routes() -> List[Dict[str, Any]]:
    ps = r"""
$r = Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue |
    Where-Object { $_.DestinationPrefix -eq '::/0' } |
    Select-Object InterfaceAlias, NextHop, RouteMetric
$r | ConvertTo-Json -Compress
"""
    rc, out, _ = run_powershell(ps)
    if rc != 0 or not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return []
    return [parsed] if isinstance(parsed, dict) else list(parsed)


def get_netbios_status_on_physical_adapters(physical_adapters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ps = r"""
$nics = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
    Select-Object InterfaceIndex, Description, TcpipNetbiosOptions
$nics | ConvertTo-Json -Compress
"""
    rc, out, _ = run_powershell(ps)
    if rc != 0 or not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError:
        return []
    if isinstance(parsed, dict):
        parsed = [parsed]
    phys_indices = {int(a["InterfaceIndex"]) for a in physical_adapters if "InterfaceIndex" in a}
    return [n for n in parsed if int(n.get("InterfaceIndex", -1)) in phys_indices]


def parse_wslconfig(path: Path) -> Dict[str, str]:
    if not path.exists():
        return {}
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read(path, encoding="utf-8")
    except Exception:
        return {}
    if not parser.has_section("wsl2"):
        return {}
    return {k.lower(): v.strip().lower() for k, v in parser.items("wsl2")}


def merge_wslconfig(path: Path, desired: Optional[Dict[str, str]] = None) -> None:
    desired = desired or {
        "networkingMode": "mirrored",
        "dnsTunneling": "true",
        "autoProxy": "true",
    }
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # preserve case
    if path.exists():
        parser.read(path, encoding="utf-8")
    if not parser.has_section("wsl2"):
        parser.add_section("wsl2")
    existing_lower = {k.lower(): k for k in parser.options("wsl2")}
    for k, v in desired.items():
        if k.lower() in existing_lower and existing_lower[k.lower()] != k:
            parser.remove_option("wsl2", existing_lower[k.lower()])
        parser.set("wsl2", k, v)
    tmp_fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".wslconfig-")
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8", newline="\n") as f:
            parser.write(f, space_around_delimiters=False)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def audit_network_and_privacy(home: Optional[Path] = None) -> List[CheckResult]:
    home = (home or Path.home()).resolve()
    results: List[CheckResult] = []

    # 1. IPv6 binding & default route
    phys = get_active_physical_adapters()
    ipv6_enabled_names = [a["Name"] for a in phys if a.get("IPv6Enabled")]
    ipv6_routes = get_active_ipv6_default_routes()
    non_tun_v6_routes = [
        r for r in ipv6_routes
        if not any(h in str(r.get("InterfaceAlias", "")).lower() for h in ("tun", "singbox", "wintun", "clash", "wireguard"))
    ]
    if ipv6_enabled_names or non_tun_v6_routes:
        detail = f"开启 IPv6 的物理网卡: {ipv6_enabled_names or '无'}；非 TUN IPv6 默认路由: {len(non_tun_v6_routes)} 条"
        results.append(CheckResult(
            id="ipv6_leak",
            category="网络路由",
            title="物理网卡 IPv6 绕过风险",
            status="WARN",
            detail=detail,
            fixable=True,
            requires_admin=True,
            recommendation="禁用活动物理网卡上的 IPv6 绑定（或在代理 TUN 中接管 IPv6）",
        ))
    else:
        names = [a["Name"] for a in phys] or ["无活动物理网卡"]
        results.append(CheckResult(
            id="ipv6_leak",
            category="网络路由",
            title="物理网卡 IPv6 绕过风险",
            status="PASS",
            detail=f"物理网卡 {names} 均已禁用 IPv6，无非 TUN IPv6 默认路由",
            fixable=True,
            requires_admin=True,
        ))

    # 2. Windows SMHNR (DNS leak)
    ok, val = read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "DisableSmartNameResolution",
    )
    results.append(CheckResult(
        id="dns_smhnr",
        category="DNS 防泄漏",
        title="Windows 智能多宿主名称解析 (SMHNR)",
        status="PASS" if (ok and val == 1) else "WARN",
        detail="已禁用 SMHNR (DisableSmartNameResolution=1)" if (ok and val == 1) else "未禁用 SMHNR，多网卡并发查询可能导致 DNS 泄漏",
        fixable=True,
        requires_admin=True,
        recommendation="设置 DisableSmartNameResolution = 1",
    ))

    # 3. LLMNR & mDNS
    ok_llmnr, val_llmnr = read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        "EnableMulticast",
    )
    ok_mdns, val_mdns = read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
        "EnableMDNS",
    )
    llmnr_off = ok_llmnr and val_llmnr == 0
    mdns_off = ok_mdns and val_mdns == 0
    results.append(CheckResult(
        id="lan_llmnr_mdns",
        category="局域网广播",
        title="LLMNR 与系统 mDNS 广播",
        status="PASS" if (llmnr_off and mdns_off) else "WARN",
        detail=f"LLMNR={'已禁用' if llmnr_off else '开启'}，系统 mDNS={'已禁用' if mdns_off else '开启'}",
        fixable=True,
        requires_admin=True,
        recommendation="将 EnableMulticast=0 与 EnableMDNS=0 写入注册表",
    ))

    # 4. Chrome & Edge WebRTC / QUIC / DoH policies
    browser_issues = []
    browser_ok = []
    for label, subkey in BROWSER_POLICIES:
        _, webrtc = read_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "WebRtcIPHandling")
        _, quic = read_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "QuicAllowed")
        _, doh = read_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "DnsOverHttpsMode")
        missing = []
        if webrtc != "disable_non_proxied_udp":
            missing.append("WebRTC")
        if quic != 0:
            missing.append("QUIC")
        if doh != "off":
            missing.append("DoH")
        if missing:
            browser_issues.append(f"{label} 未锁定: {','.join(missing)}")
        else:
            browser_ok.append(label)
    results.append(CheckResult(
        id="browser_policies",
        category="浏览器策略",
        title="Chrome / Edge WebRTC + QUIC + DoH 策略",
        status="PASS" if not browser_issues else "WARN",
        detail="Chrome 与 Edge 策略已全部锁定（重启或重载策略后生效）" if not browser_issues else "；".join(browser_issues),
        fixable=True,
        requires_admin=True,
        recommendation="写入 WebRtcIPHandling=disable_non_proxied_udp、QuicAllowed=0、DnsOverHttpsMode=off",
    ))

    # 5. NetBIOS over TCP/IP on physical adapters
    nb_list = get_netbios_status_on_physical_adapters(phys)
    nb_open = [n.get("Description", "Unknown") for n in nb_list if n.get("TcpipNetbiosOptions") != 2]
    results.append(CheckResult(
        id="netbios_tcpip",
        category="局域网广播",
        title="物理网卡 NetBIOS over TCP/IP (UDP 137/138)",
        status="PASS" if not nb_open else "WARN",
        detail="物理网卡已禁用 NetBIOS" if not nb_open else f"以下网卡仍启用 NetBIOS: {', '.join(nb_open)}",
        fixable=True,
        requires_admin=True,
        recommendation="调用 SetTcpipNetbios(2) 关闭物理网卡 NetBIOS",
    ))

    # 6. Windows Delivery Optimization P2P
    ok_do, val_do = read_reg_value(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "DODownloadMode",
    )
    do_safe = ok_do and val_do in (0, 99, 100)
    results.append(CheckResult(
        id="delivery_opt",
        category="局域网与 P2P",
        title="Windows 传递优化 P2P (TCP 7680)",
        status="PASS" if do_safe else "WARN",
        detail=f"已禁用 P2P 共享 (DODownloadMode={val_do})" if do_safe else "未禁止 Windows 更新 P2P 共享",
        fixable=True,
        requires_admin=True,
        recommendation="设置 DODownloadMode = 0（仅 HTTP 下载）",
    ))

    # 7. WSL2 .wslconfig
    wsl_cfg = parse_wslconfig(home / ".wslconfig")
    wsl_ok = (
        wsl_cfg.get("networkingmode") == "mirrored"
        and wsl_cfg.get("dnstunneling") == "true"
        and wsl_cfg.get("autoproxy") == "true"
    )
    results.append(CheckResult(
        id="wsl_config",
        category="虚拟化 / WSL2",
        title="WSL2 镜像网络与自动代理 (.wslconfig)",
        status="PASS" if wsl_ok else "WARN",
        detail="已配置 networkingMode=mirrored / dnsTunneling=true / autoProxy=true" if wsl_ok else "未配置镜像网络与自动代理，WSL2 默认 NAT 可能绕过代理/DNS",
        fixable=True,
        requires_admin=False,
        recommendation="写入 ~/.wslconfig 并在下次启动 WSL 时生效",
    ))

    # 8. Proxy & TUN runtime status (informational)
    ps_proxy = r"""
$tun = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and ($_.Name -match 'tun|singbox|clash|wireguard|wintun' -or $_.InterfaceDescription -match 'tun|wintun|wireguard') } | Select-Object -ExpandProperty Name
$inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
$lanProxy = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(7890,7897,10808,10809,10810) -and $_.LocalAddress -in @('0.0.0.0','::') } | Select-Object LocalAddress, LocalPort
[PSCustomObject]@{
    TunAdapters = @($tun)
    ProxyEnable = if ($inet) { $inet.ProxyEnable } else { 0 }
    ProxyServer = if ($inet) { $inet.ProxyServer } else { '' }
    LanExposedProxyPorts = @($lanProxy)
} | ConvertTo-Json -Compress
"""
    rc, out, _ = run_powershell(ps_proxy)
    if rc == 0 and out:
        try:
            pdata = json.loads(out)
            tuns = pdata.get("TunAdapters") or []
            if isinstance(tuns, str):
                tuns = [tuns]
            exposed = pdata.get("LanExposedProxyPorts") or []
            if isinstance(exposed, dict):
                exposed = [exposed]
            p_en = pdata.get("ProxyEnable")
            p_srv = pdata.get("ProxyServer") or "未设置"
            if exposed:
                results.append(CheckResult(
                    id="proxy_runtime",
                    category="代理状态",
                    title="本地代理端口监听与 TUN 状态",
                    status="WARN",
                    detail=f"警告：代理端口对局域网开放 {exposed}；TUN={tuns}；系统代理={p_en}({p_srv})",
                    fixable=False,
                    recommendation="在代理软件中关闭“允许局域网连接 (Allow LAN)”",
                ))
            else:
                results.append(CheckResult(
                    id="proxy_runtime",
                    category="代理状态",
                    title="本地代理端口监听与 TUN 状态",
                    status="PASS" if tuns else "INFO",
                    detail=f"TUN={tuns or '未检测到'}；系统代理={'开启(' + str(p_srv) + ')' if p_en == 1 else '关闭'}；代理端口未向局域网暴露",
                    fixable=False,
                ))
        except json.JSONDecodeError:
            pass

    return results


def apply_network_fixes(
    selected_ids: Optional[Sequence[str]] = None,
    home: Optional[Path] = None,
    log: Optional[Callable[[str], None]] = None,
) -> List[Tuple[str, bool, str]]:
    home = (home or Path.home()).resolve()
    emit = log or (lambda _msg: None)
    targets = set(selected_ids) if selected_ids is not None else {
        "ipv6_leak",
        "dns_smhnr",
        "lan_llmnr_mdns",
        "browser_policies",
        "netbios_tcpip",
        "delivery_opt",
        "wsl_config",
    }
    admin = is_admin()
    outcomes: List[Tuple[str, bool, str]] = []

    def require_admin(item_id: str) -> bool:
        if not admin:
            msg = "需要管理员权限，请以管理员身份运行本程序"
            outcomes.append((item_id, False, msg))
            emit(f"[SKIP] {item_id}: {msg}")
            return False
        return True

    if "ipv6_leak" in targets and require_admin("ipv6_leak"):
        phys = get_active_physical_adapters()
        to_disable = [a["Name"] for a in phys if a.get("IPv6Enabled")]
        if not to_disable:
            outcomes.append(("ipv6_leak", True, "活动物理网卡均已禁用 IPv6，无需修改"))
            emit("[OK] ipv6_leak: 已处于安全状态")
        else:
            errors = []
            for name in to_disable:
                safe_name = name.replace("'", "''")
                rc, _, err = run_powershell(f"Disable-NetAdapterBinding -Name '{safe_name}' -ComponentID ms_tcpip6")
                if rc != 0:
                    errors.append(f"{name}: {err}")
            if errors:
                outcomes.append(("ipv6_leak", False, "; ".join(errors)))
                emit(f"[FAIL] ipv6_leak: {errors}")
            else:
                outcomes.append(("ipv6_leak", True, f"已禁用 IPv6: {', '.join(to_disable)}"))
                emit(f"[OK] ipv6_leak: 已禁用 {', '.join(to_disable)}")

    if "dns_smhnr" in targets and require_admin("dns_smhnr"):
        try:
            write_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "DisableSmartNameResolution",
                1,
                winreg.REG_DWORD,
            )
            run_powershell("ipconfig /flushdns")
            outcomes.append(("dns_smhnr", True, "已写入 DisableSmartNameResolution=1 并刷新 DNS 缓存"))
            emit("[OK] dns_smhnr: 已禁用 SMHNR")
        except Exception as exc:
            outcomes.append(("dns_smhnr", False, str(exc)))
            emit(f"[FAIL] dns_smhnr: {exc}")

    if "lan_llmnr_mdns" in targets and require_admin("lan_llmnr_mdns"):
        try:
            write_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
                "EnableMulticast",
                0,
                winreg.REG_DWORD,
            )
            write_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters",
                "EnableMDNS",
                0,
                winreg.REG_DWORD,
            )
            outcomes.append(("lan_llmnr_mdns", True, "已禁用 LLMNR 与系统 mDNS（mDNS 重启电脑后彻底释放监听）"))
            emit("[OK] lan_llmnr_mdns: 已禁用 LLMNR 和 mDNS")
        except Exception as exc:
            outcomes.append(("lan_llmnr_mdns", False, str(exc)))
            emit(f"[FAIL] lan_llmnr_mdns: {exc}")

    if "browser_policies" in targets and require_admin("browser_policies"):
        try:
            for _label, subkey in BROWSER_POLICIES:
                write_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "WebRtcIPHandling", "disable_non_proxied_udp", winreg.REG_SZ)
                write_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "QuicAllowed", 0, winreg.REG_DWORD)
                write_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, "DnsOverHttpsMode", "off", winreg.REG_SZ)
            outcomes.append(("browser_policies", True, "已写入 Chrome & Edge 策略（请重启浏览器或在 chrome://policy 重载）"))
            emit("[OK] browser_policies: Chrome & Edge 策略已锁定")
        except Exception as exc:
            outcomes.append(("browser_policies", False, str(exc)))
            emit(f"[FAIL] browser_policies: {exc}")

    if "netbios_tcpip" in targets and require_admin("netbios_tcpip"):
        phys = get_active_physical_adapters()
        nb_list = get_netbios_status_on_physical_adapters(phys)
        to_fix = [n["InterfaceIndex"] for n in nb_list if n.get("TcpipNetbiosOptions") != 2]
        if not to_fix:
            outcomes.append(("netbios_tcpip", True, "物理网卡 NetBIOS 均已禁用"))
            emit("[OK] netbios_tcpip: 已处于禁用状态")
        else:
            idx_csv = ",".join(str(int(i)) for i in to_fix)
            ps = f"""
$indices = @({idx_csv})
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
    Where-Object {{ $indices -contains $_.InterfaceIndex }} |
    ForEach-Object {{
        $r = Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]2 }}
        if ($r.ReturnValue -ne 0) {{ throw "SetTcpipNetbios failed with $($r.ReturnValue)" }}
    }}
"""
            rc, _, err = run_powershell(ps)
            if rc == 0:
                outcomes.append(("netbios_tcpip", True, f"已禁用 {len(to_fix)} 个物理网卡的 NetBIOS"))
                emit("[OK] netbios_tcpip: 已禁用 NetBIOS")
            else:
                outcomes.append(("netbios_tcpip", False, err))
                emit(f"[FAIL] netbios_tcpip: {err}")

    if "delivery_opt" in targets and require_admin("delivery_opt"):
        try:
            write_reg_value(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                "DODownloadMode",
                0,
                winreg.REG_DWORD,
            )
            outcomes.append(("delivery_opt", True, "已设置 DODownloadMode=0（禁止 P2P 共享更新）"))
            emit("[OK] delivery_opt: 已禁用传递优化 P2P")
        except Exception as exc:
            outcomes.append(("delivery_opt", False, str(exc)))
            emit(f"[FAIL] delivery_opt: {exc}")

    if "wsl_config" in targets:
        try:
            merge_wslconfig(home / ".wslconfig")
            outcomes.append(("wsl_config", True, f"已更新 {home / '.wslconfig'}（下次启动 WSL 生效）"))
            emit("[OK] wsl_config: 已写入 ~/.wslconfig")
        except Exception as exc:
            outcomes.append(("wsl_config", False, str(exc)))
            emit(f"[FAIL] wsl_config: {exc}")

    return outcomes


def rollback_network_fixes(log: Optional[Callable[[str], None]] = None) -> List[Tuple[str, bool, str]]:
    emit = log or (lambda _msg: None)
    if not is_admin():
        msg = "恢复系统默认设置需要管理员权限"
        emit(f"[FAIL] {msg}")
        return [("admin", False, msg)]

    outcomes: List[Tuple[str, bool, str]] = []
    # Re-enable IPv6 on active physical adapters
    phys = get_active_physical_adapters()
    for a in phys:
        safe_name = a["Name"].replace("'", "''")
        rc, _, err = run_powershell(f"Enable-NetAdapterBinding -Name '{safe_name}' -ComponentID ms_tcpip6")
        outcomes.append((f"ipv6:{a['Name']}", rc == 0, "已恢复 IPv6" if rc == 0 else err))
        emit(f"[{'OK' if rc == 0 else 'FAIL'}] 恢复 IPv6 ({a['Name']})")

    # Restore NetBIOS to default (0)
    idx_list = [str(int(a["InterfaceIndex"])) for a in phys if "InterfaceIndex" in a]
    if idx_list:
        ps = f"""
$indices = @({",".join(idx_list)})
Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" |
    Where-Object {{ $indices -contains $_.InterfaceIndex }} |
    ForEach-Object {{ Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios -Arguments @{{ TcpipNetbiosOptions = [uint32]0 }} | Out-Null }}
"""
        rc, _, err = run_powershell(ps)
        outcomes.append(("netbios", rc == 0, "已恢复 NetBIOS 默认值" if rc == 0 else err))

    # Remove policy registry entries
    for root, subkey, name in (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast"),
        (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters", "EnableMDNS"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode"),
    ):
        delete_reg_value(root, subkey, name)
    for _label, subkey in BROWSER_POLICIES:
        for name in ("WebRtcIPHandling", "QuicAllowed", "DnsOverHttpsMode"):
            delete_reg_value(winreg.HKEY_LOCAL_MACHINE, subkey, name)
    outcomes.append(("registry_policies", True, "已清理 DNS / mDNS / 浏览器 / 传递优化策略键"))
    emit("[OK] 已清理注册表加固策略键（.wslconfig 保留未删）")
    return outcomes


# ---------------- Claude Windows Safe Audit & Cleanup ---------------- #


def get_running_claude_processes() -> List[str]:
    rc, out, _ = run_powershell(
        "Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'claude' } | Select-Object -ExpandProperty ProcessName"
    )
    if rc != 0 or not out:
        return []
    return sorted({line.strip() for line in out.splitlines() if line.strip()})


def ensure_no_symlink(home: Path, path: Path) -> Path:
    path.relative_to(home)
    for part in [path, *path.parents]:
        if part == home:
            break
        if part.is_symlink():
            raise RuntimeError(f"拒绝符号链接路径: {path}")
    return path


def file_inventory(path: Path) -> Dict[str, Dict[str, Any]]:
    def _entry(p: Path) -> Dict[str, Any]:
        if p.is_symlink():
            raise RuntimeError(f"拒绝目标中的符号链接: {p}")
        if p.is_dir():
            return {"type": "directory"}
        if not p.is_file():
            raise RuntimeError(f"拒绝非普通文件: {p}")
        h = hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return {"sha256": h.hexdigest(), "size": p.stat().st_size}

    result = {".": _entry(path)}
    if path.is_dir():
        for p in sorted(path.rglob("*")):
            result[str(p.relative_to(path))] = _entry(p)
    return result


def write_json_atomic(path: Path, data: Any) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=".guard-tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


def plan_claude_cleanup(home: Path, scopes: Sequence[str]) -> Tuple[List[Path], List[Tuple[Path, List[str]]]]:
    home = home.resolve()
    scope_set = set(scopes)
    move_candidates: List[Path] = []
    edits: List[Tuple[Path, List[str]]] = []

    if "cache" in scope_set:
        move_candidates.extend([
            home / ".claude" / "cache",
            home / ".claude" / "stats-cache.json",
            home / ".claude" / "telemetry",
            home / "AppData" / "Local" / "Claude" / "Logs",
            home / "AppData" / "Local" / "claude-cli-nodejs" / "Cache",
        ])
        roaming_claude = home / "AppData" / "Roaming" / "Claude"
        for name in (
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
        ):
            move_candidates.append(roaming_claude / name)

    if "account" in scope_set:
        move_candidates.extend([
            home / ".claude" / ".credentials.json",
            home / ".claude" / "daemon-auth-status.json",
            home / ".claude" / "daemon-auth-cooldown",
            home / ".claude" / "daemon",
            home / "AppData" / "Roaming" / "Claude" / "config.json.journal",
        ])
        json_files = [
            home / ".claude.json",
            home / ".claude.json.backup",
            home / "AppData" / "Roaming" / "Claude" / "config.json",
        ]
        backups_dir = home / ".claude" / "backups"
        if backups_dir.is_dir():
            ensure_no_symlink(home, backups_dir)
            json_files.extend(sorted(backups_dir.glob(".claude.json.backup.*")))
        for jf in json_files:
            if not jf.exists():
                continue
            ensure_no_symlink(home, jf)
            data = json.loads(jf.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise RuntimeError(f"JSON 顶层不是对象: {jf}")
            matched = [k for k in ACCOUNT_KEYS if k in data]
            if matched:
                edits.append((jf, matched))

    moves = sorted({ensure_no_symlink(home, p) for p in move_candidates if p.exists() or p.is_symlink()})
    return moves, edits


def audit_claude(home: Optional[Path] = None, scopes: Sequence[str] = ("cache", "account")) -> Dict[str, Any]:
    home = (home or Path.home()).resolve()
    procs = get_running_claude_processes()
    moves, edits = plan_claude_cleanup(home, scopes)
    return {
        "running_processes": procs,
        "scopes": sorted(set(scopes)),
        "move_candidates": [str(p.relative_to(home)) for p in moves],
        "edit_candidates": [{"path": str(p.relative_to(home)), "keys": keys} for p, keys in edits],
    }


def apply_claude_cleanup(
    scopes: Sequence[str],
    home: Optional[Path] = None,
    process_guard: Optional[Callable[[], List[str]]] = None,
    log: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    home = (home or Path.home()).resolve()
    emit = log or (lambda _msg: None)
    guard = process_guard or get_running_claude_processes

    procs = guard()
    if procs:
        raise RuntimeError(f"检测到 Claude 相关进程正在运行，请先正常退出: {', '.join(procs)}")

    moves, edits = plan_claude_cleanup(home, scopes)
    sources = list(dict.fromkeys(moves + [p for p, _ in edits]))
    if not sources:
        emit("[INFO] 未发现需要清理的 Claude 目标")
        return {"status": "nothing-to-do", "scopes": sorted(set(scopes)), "moved": [], "edited": []}

    snapshots = {p: file_inventory(p) for p in sources}
    total_size = sum(v.get("size", 0) for tree in snapshots.values() for v in tree.values())
    if shutil.disk_usage(home).free < total_size + 100 * 1024 * 1024:
        raise RuntimeError("磁盘可用空间不足（需至少预留目标体积 + 100MB）")

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    backup_root = ensure_no_symlink(home, home / "ClaudeBackups" / f"win-guard-{stamp}")
    removed_root = ensure_no_symlink(home, home / "ClaudeBackups" / f"win-guard-{stamp}-removed")
    backup_root.mkdir(parents=True, exist_ok=False)

    report: Dict[str, Any] = {
        "status": "backing-up",
        "backup": str(backup_root),
        "removed_quarantine": str(removed_root),
        "scopes": sorted(set(scopes)),
        "moved": [],
        "edited": [],
    }
    report_path = backup_root / "report.json"

    try:
        write_json_atomic(report_path, report)
        emit(f"[1/3] 正在备份到 {backup_root} 并校验 SHA-256 ...")
        for p in sources:
            dst = backup_root / p.relative_to(home)
            dst.parent.mkdir(parents=True, exist_ok=True)
            if p.is_dir():
                shutil.copytree(p, dst)
            else:
                shutil.copy2(p, dst)
            if file_inventory(dst) != snapshots[p]:
                raise RuntimeError(f"备份 SHA-256 校验失败: {p}")

        write_json_atomic(
            backup_root / "hashes.json",
            {str(p.relative_to(home)): tree for p, tree in snapshots.items()},
        )

        # Re-check before mutation
        procs = guard()
        if procs:
            raise RuntimeError(f"备份期间检测到 Claude 进程启动，已停止: {', '.join(procs)}")
        for p in sources:
            if file_inventory(p) != snapshots[p]:
                raise RuntimeError(f"备份期间源文件发生变化，已停止: {p}")

        report["status"] = "applying"
        write_json_atomic(report_path, report)
        removed_root.mkdir(parents=True, exist_ok=False)

        emit(f"[2/3] 正在移出 {len(moves)} 个缓存/凭据项至隔离目录 ...")
        for p in moves:
            dst = removed_root / p.relative_to(home)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(p), str(dst))
            if file_inventory(dst) != snapshots[p]:
                raise RuntimeError(f"隔离副本 SHA-256 校验失败: {p}")
            report["moved"].append(str(p.relative_to(home)))
            write_json_atomic(report_path, report)

        emit(f"[3/3] 正在按白名单字段清理 {len(edits)} 个 JSON 文件 ...")
        for p, keys in edits:
            data = json.loads(p.read_text(encoding="utf-8"))
            for k in keys:
                data.pop(k, None)
            write_json_atomic(p, data)
            reloaded = json.loads(p.read_text(encoding="utf-8"))
            if reloaded != data or any(k in reloaded for k in keys):
                raise RuntimeError(f"JSON 写入复检失败: {p}")
            report["edited"].append({"path": str(p.relative_to(home)), "keys": keys})
            write_json_atomic(report_path, report)

        report["status"] = "complete"
        write_json_atomic(report_path, report)
        emit(f"[DONE] 清理完成！报告: {report_path}")
        return report
    except Exception as exc:
        report["status"] = "partial-or-stopped"
        report["error"] = f"{type(exc).__name__}: {exc}"
        write_json_atomic(report_path, report)
        emit(f"[ERROR] {report['error']}")
        raise


def export_markdown_report(
    net_results: List[CheckResult],
    claude_audit: Dict[str, Any],
    out_path: Path,
) -> Path:
    now = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "# Windows 本地隐私防泄漏与 Claude 环境体检报告",
        "",
        f"- 生成时间：`{now}`",
        f"- 管理员权限：`{'是' if is_admin() else '否'}`",
        "",
        "## 一、网络与浏览器防泄漏检查",
        "",
        "| 状态 | 类别 | 检查项 | 详情 |",
        "| --- | --- | --- | --- |",
    ]
    for r in net_results:
        lines.append(f"| **{r.status}** | {r.category} | {r.title} | {r.detail} |")
    lines.extend([
        "",
        "## 二、Claude 本机只读审计",
        "",
        f"- 运行中的 Claude 进程：`{claude_audit.get('running_processes') or '无'}`",
        f"- 待移出缓存/凭据项（{len(claude_audit.get('move_candidates', []))} 项）：",
    ])
    for m in claude_audit.get("move_candidates", []):
        lines.append(f"  - `{m}`")
    if not claude_audit.get("move_candidates"):
        lines.append("  - （无）")
    lines.append(f"- 含旧账号字段的 JSON（{len(claude_audit.get('edit_candidates', []))} 项）：")
    for e in claude_audit.get("edit_candidates", []):
        lines.append(f"  - `{e['path']}` -> 字段 `{', '.join(e['keys'])}`")
    if not claude_audit.get("edit_candidates"):
        lines.append("  - （无）")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path
