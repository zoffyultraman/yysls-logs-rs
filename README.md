<p align="center">
  <img src="resources/assets/collector.png" width="128" alt="燕云 Logs Logo" />
</p>

# 燕云 Logs (`yysls-logs-rs`)

基于 **Rust + GPUI** 从零重写的《燕云十六声》原生 Windows x64 实时战斗日志采集器、三悬浮窗覆层、本地预解析与官网上传工具，旨在 1:1 替代原版 Electron + Node + CPython + Wireshark/tshark + PowerShell 架构（~716 MB → ~13 MB 便携包，零外部运行时依赖）。

## 核心特性

- **零外部运行时依赖**：彻底移除 Electron、Node.js、CPython、Wireshark/tshark 与 PowerShell 子进程。
- **原生 Win32 + 动态 Npcap (`wpcap.dll`)**：
  - 原生 Win32 进程/TCP/UDP 路由/PPPoE/Loopback 发现 (`yysls-memory`)；
  - 只读受限 `ReadProcessMemory` 读取 Lua 5.3+ / 自定义引擎字典与 `0x410` RC4 密钥状态；
  - 兼容官方 Ed25519 签名远程 `decoder-profiles` 热更新；
  - 单抓包句柄内存环缓冲，实现初始化到实时解码的零丢包无缝交接 (`yysls-capture`)。
- **完整协议与 rDPS 归因引擎**：
  - Rayon 并行 RC4 密钥流回退对齐 + `prost-reflect` 动态 `proto2` 校验 + TCP/KCP (`uu-ipv4`) 重排与断流恢复 (`yysls-proto`)；
  - 7 乘区对数分摊、178 条三值逻辑个人基线、破竹风未归一化通道加权、高清数据表覆写、步乱记录伤害与缺口重建 (`yysls-domain`)；
  - 100% 字节级保留上游 `resources/config/*.json` 与 Protobuf 描述符哈希，确保 `policySha256` 与官网排行口径完全一致。
- **应用内一键热更新 + 语义化版本规范**：
  - 启动自动静默检测 GitHub Releases 新版（也可在配置态顶部栏或托盘菜单手动点击 `检查热更新`），自动下载单层 zip、校验 SHA-256、原地热替换并自动重启，同时保留自定义 `theme.json` 与 `%APPDATA%\YyslsLogs\` 布局/监控配置。
  - **版本规则**：从 **`v1.0.0`** 正式起步；**大版本**第二位 `+1`（如 `1.0.0 → 1.1.0`），**小版本**第三位 `+1`（如 `1.0.0 → 1.0.1`）。
- **单全屏透明穿透画布 + 独立上传工作台 (`yysls-app` + `yylogs上传器.exe`)**：
  - **`Alt + L` 战斗态 / 配置态秒切**：战斗态 `WS_EX_LAYERED | WS_EX_TRANSPARENT` 全屏穿透无遮挡；配置态支持三面板独立拖拽、边缘调宽、4K 自动初始倍率与各自独立 `75%~200%` 缩放，坐标按屏幕百分比持久化。
  - **主 DPS / rDPS 悬浮窗**：流派色条、伤害/真气双页签、团灭/重开自动归档（最近 30 场回看）、挑战竞速/普通竞速精准识别、一键脱敏。
  - **Buff 提示悬浮窗**：12,740 条词库中文/ID 检索、自身 Buff / Boss Debuff 监控、四时无常 30 秒调息估算、多角色身份冲突锁定，持久化兼容 `monitor-targets.json`。
  - **Boss 血条与气竭悬浮窗**：血条居中显示百分比与精确血量、单血条与愁铃客真假双条自动切换、气竭倒计时与延长时间显示、最多 16 个压机制血线标记（临近 `≤ 5%` 琥珀预警），持久化兼容 `boss-hp-markers.json`。
  - **内置 3 步上传工作台**：完全兼容 `YYLOGS1\n` 原始包与 `.parsed.yylogs` 本地预解析包、官网 `yylogs.dreemurr.net` 7 路由断点续传、活跃会话保护自动清理、Win32 `WinVerifyTrust` Npcap 官方安装与独立 Ed25519 自更新。

## 开源许可

本项目遵循上游许可协议 `GPL-3.0-or-later`。
