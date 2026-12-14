# Win Privacy Guard

基于 **Rust** 编写的 Windows 10/11 **单文件（GUI + CLI 双模式）** 本机防泄漏体检/加固与 Claude 本机安全清理工具。

- **零依赖单文件 `.exe`**：下载即可双击运行，无需安装 Python 或其他运行库。
- **双击开界面 / 命令行可脚本化**：无参数启动中文图形界面，带参数支持自动化 CLI 体检与修复。
- **全流程可回滚、先备份后校验**：网络策略支持一键恢复默认；Claude 清理先完整备份并逐文件校验 SHA-256。

## 直接下载

前往 [Releases](https://github.com/lusipad/win-privacy-guard/releases/latest) 下载 `win-privacy-guard-x86_64-windows.exe`（附 `SHA256SUMS.txt` 校验文件）：

- **图形界面**：直接双击 `win-privacy-guard-x86_64-windows.exe`
  - 打开后自动完成只读体检；
  - 点击右上角 **以管理员身份重启** 后，即可一键修复或一键恢复默认设置。
- **命令行用法**：
  ```powershell
  .\win-privacy-guard-x86_64-windows.exe audit
  .\win-privacy-guard-x86_64-windows.exe audit --export report.md
  .\win-privacy-guard-x86_64-windows.exe fix
  .\win-privacy-guard-x86_64-windows.exe rollback
  .\win-privacy-guard-x86_64-windows.exe claude-audit --scope cache --scope account
  .\win-privacy-guard-x86_64-windows.exe claude-clean --scope cache --scope account --apply
  ```

## 核心功能

### 1. 网络与浏览器防泄漏体检 / 一键加固
| 检查项 | 说明 | 支持自动修复 |
| --- | --- | :---: |
| 物理网卡 IPv6 绕过 | 检测活动物理网卡是否开启 `ms_tcpip6` 或存在非 TUN 的 `::/0` 默认路由 | ✅ |
| Windows SMHNR (DNS 泄漏) | 检测并禁用智能多宿主名称解析 (`DisableSmartNameResolution=1`) | ✅ |
| LLMNR & 系统 mDNS | 检测并禁用局域网名称广播 (`EnableMulticast=0`, `EnableMDNS=0`) | ✅ |
| Chrome / Edge 防旁路策略 | 锁定 `WebRtcIPHandling=disable_non_proxied_udp`、`QuicAllowed=0`、`DnsOverHttpsMode=off` | ✅ |
| NetBIOS over TCP/IP | 检测并禁用活动物理网卡 UDP 137/138 | ✅ |
| Windows 传递优化 P2P | 设置 `DODownloadMode=0` 禁止更新 P2P 共享 | ✅ |
| WSL2 镜像网络与自动代理 | 写入 `~/.wslconfig`（`networkingMode=mirrored`、`dnsTunneling=true`、`autoProxy=true`） | ✅ |
| 本地 TUN 与代理端口观测 | 只读检测 TUN 网卡、WinINET 系统代理及常见代理端口是否暴露于 `0.0.0.0` | 只读 |

### 2. Claude 本机安全清理（Windows 适配版）
参考 `Pluviobyte/claude-ban-clean` 的安全边界：
- **默认只读审计**，只列出路径与白名单字段名，不展示密钥/令牌值。
- **进程运行守卫**：检测到 Claude 进程运行时立即停止，不自动强杀。
- **先备份 + 逐文件 SHA-256 校验**：所有目标先备份至 `~/ClaudeBackups/win-guard-<时间戳>/`，生成 `hashes.json` 与 `report.json`；移出项进入隔离目录，不直接永久删除。
- **严格保留边界**：绝不修改 `projects`、`sessions`、`history.jsonl`、`file-history`、`skills`、`plugins`、`settings.json`、`CLAUDE.md`、`claude_desktop_config.json`；不修改 `userID`/`machineID`，不伪造设备标识。

## 从源码构建

```powershell
cargo test
cargo build --release
# 输出位于 target\release\win-privacy-guard.exe
```

## License

MIT
