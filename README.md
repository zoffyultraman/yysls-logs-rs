# yysls-logs-rs

《燕云十六声》**燕云 Logs（YyslsLogs 0.5.7）** 的纯原生 **Rust + GPUI** 重构客户端，目标 1:1 替代原版 Electron + Node + CPython + Wireshark + PowerShell 多运行时客户端，并 100% 兼容官方站 `yylogs.dreemurr.net` 与既有 `%APPDATA%\YyslsLogs` 数据目录。

## 当前进度：Phase 0 — Windows GPUI 透明穿透悬浮窗 Spike

本次构建用于在真机 Windows 10/11 + DX12《燕云十六声》画面上验证以下核心技术点：

1. **三悬浮窗透明置顶合成**：
   - 主 DPS 悬浮窗（伤害 / 真气双页签、22 武学流派色条、血祭/破核机制虚拟行、`theme.json` 热加载）
   - Buff 提示窗（无阴影、不进任务栏、`SW_SHOWNOACTIVATE` 不抢焦点、内置全部 **12,740 条**真实 Buff 名称中文 IME 检索测试）
   - Boss 血条与真气悬浮窗（固定 54px 高、左右水平调宽、单血条 / **愁铃客 50/50 真假双血条**切换、可拖拽压机制标线、气竭倒计时）
2. **双模式 Win32 鼠标穿透实测**：
   - 全局快捷键 `Ctrl+Shift+F8` 切换穿透，`Ctrl+Shift+F9` 显隐主窗，`Ctrl+Shift+F10` 安全退出
   - 可在界面或托盘实时切换 **模式 A（`WS_EX_TRANSPARENT + WM_NCHITTEST`）** 与 **模式 B（`WS_EX_LAYERED | WS_EX_TRANSPARENT`）**，一次性验证目标系统下 DirectComposition 透明与穿透表现
3. **免 Npcap SDK 动态驱动探测**：
   - 通过 `libloading` 运行时动态加载 `%SystemRoot%\System32\Npcap\wpcap.dll`，检测 `AdminOnly` 注册表项并枚举本机网卡设备
4. **原生托盘与配置校验**：
   - `tray-icon` + `muda` 系统托盘菜单
   - 启动时自动校验 `resources/config/` 原始配置摘要与 `policySha256`

## 云端自动构建（无需本机安装 Rust / VS）

推送至 `main` 分支或在 GitHub Actions 手动触发 `Build Windows Release` 即可产出便携包 `yysls-logs-rs-win-x64.zip`（包含 `yysls-logs.exe`、`yylogs上传器.exe` 轻量转发器与 `resources/`）。

## 许可协议

遵循上游项目许可：`GPL-3.0-or-later`。
