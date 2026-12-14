# Win Privacy Guard

面向 Windows 10/11 的**本机网络防泄漏一键体检/加固** + **Claude 本机安全清理**工具（零第三方依赖，仅需 Python 3 标准库，同时支持图形界面与命令行）。

## 快速使用

- **图形界面（推荐）**：双击 [一键启动_GUI.bat](一键启动_GUI.bat)（或运行 `python gui.py`）
  - 启动后自动执行一次只读体检；
  - 如需一键修复网络与浏览器策略，可点击右上角 **以管理员身份重启** 后点击 **一键修复全部风险项**；
  - 随时可点击 **恢复系统默认设置** 一键回滚。
- **命令行体检**：双击 [一键体检_CLI.bat](一键体检_CLI.bat)，或在终端运行：
  ```powershell
  python cli.py audit
  python cli.py audit --export report.md
  python cli.py fix
  python cli.py rollback
  python cli.py claude-audit --scope cache --scope account
  python cli.py claude-clean --scope cache --scope account --apply
  ```

## 功能清单

### 1. 网络与浏览器防泄漏体检 & 加固
- **IPv6 绕过检测**：检查活动物理网卡是否开启 `ms_tcpip6` 或存在非 TUN 的 `::/0` 路由；支持一键禁用/恢复。
- **DNS 防泄漏 (SMHNR)**：检查并禁用 Windows 智能多宿主名称解析 (`DisableSmartNameResolution=1`)。
- **局域网名称广播**：检查并禁用 LLMNR (`EnableMulticast=0`) 与系统 mDNS (`EnableMDNS=0`)。
- **Chrome & Edge 策略锁定**：统一写入 `WebRtcIPHandling=disable_non_proxied_udp`、`QuicAllowed=0`、`DnsOverHttpsMode=off`。
- **NetBIOS over TCP/IP**：检查并关闭活动物理网卡的 UDP 137/138。
- **Windows 传递优化 P2P**：检查并设置 `DODownloadMode=0`（禁止 P2P 共享）。
- **WSL2 镜像网络**：检查并写入 `~/.wslconfig`（`networkingMode=mirrored`、`dnsTunneling=true`、`autoProxy=true`）。
- **代理与 TUN 观测**：只读检测 TUN 网卡、WinINET 系统代理及本地代理端口是否误暴露在 `0.0.0.0`。

### 2. Claude 本机安全清理（Windows 适配版）
参考 `Pluviobyte/claude-ban-clean` 的安全规范：
- **默认只读审计**，只列出路径与白名单字段名，不展示密钥值。
- **进程守卫**：检测到 Claude 相关进程运行时立即中止，不自动强杀。
- **先备份 + 逐文件 SHA-256 校验**：所有目标先备份至 `~/ClaudeBackups/win-guard-<时间戳>/`，生成 `hashes.json` 和 `report.json`；移出项进入隔离目录而非直接永久删除。
- **严格保留边界**：绝不触碰 `projects`、`sessions`、`history.jsonl`、`file-history`、`skills`、`plugins`、`settings.json`、`CLAUDE.md`、`claude_desktop_config.json`；不修改 `userID`/`machineID`，不伪造设备身份。

## 测试

```powershell
python -m unittest test_guard_core.py -v
```
