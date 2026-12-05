---
name: agy-lan
description: Install, configure, operate, update, and troubleshoot agy-lan — the local LAN gateway plugin for accessing the official Antigravity Web UI from phones and tablets on the same Wi-Fi. Use when the user asks to install agy-lan, get the mobile/LAN access URL, generate a pairing code, switch trust/pair mode, manage paired devices, update agy-lan, or diagnose mobile connection issues.
---

# agy-lan — Antigravity 局域网手机访问插件

`agy-lan` 是一个以 Antigravity 原生 Sidecar 形式托管的纯局域网网关插件：启用插件即启动后台服务，关闭插件即停止。手机或平板在同一 Wi-Fi 下直接访问 `http://<电脑局域网IP>:58900`，即可打开电脑上正在运行的官方 Antigravity 界面（自带反重力网页/主屏幕图标、自动兼容 `usage-monitor` / `codex-theme` 宿主汉化、默认内置 SHA-256 校验自动更新）。

## 1. 安装插件

判断用户操作系统并执行对应一键命令（无需本地安装 Go，脚本会自动下载对应平台的预编译二进制并注册插件与本 Skill）：

- **macOS / Linux**：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/CiaoBye/agy-lan/main/install.sh | bash
  ```
- **Windows (PowerShell)**：
  ```powershell
  irm https://raw.githubusercontent.com/CiaoBye/agy-lan/main/install.ps1 | iex
  ```
- **本地源码编译（仅当本机已克隆仓库且安装 Go 1.24+）**：
  ```bash
  git clone https://github.com/CiaoBye/agy-lan.git && cd agy-lan && ./install.sh
  ```

安装完成后：
1. 给出直达链接 `[agy-lan](customization://agy-lan)`，提醒用户在 Antigravity 的 **Customizations（扩展插件）** 中确认已开启（不要手动修改 `~/.gemini/config/config.json`）。
2. 如终端提示 `agy-lan: command not found`，优先使用完整路径 `~/.local/bin/agy-lan`（Windows 为 `%USERPROFILE%\.local\bin\agy-lan.exe`），并提示用户将 `~/.local/bin` 加入 `PATH`。

## 2. 常用操作速查

所有命令仅通过 `127.0.0.1` 回环接口与运行中的 Sidecar 通信（`update` 支持在未运行时离线执行）：

| 用户需求 | 执行命令 | 说明 |
| :--- | :--- | :--- |
| 查看状态 / 获取手机访问地址 | `agy-lan status` | 读取 JSON 中的 `lan_ip`、`port`（拼接为 `http://<lan_ip>:<port>`）、`connected`、`trust_lan`、`i18n_source`、`auto_update` |
| 开启共享 Wi-Fi 配对保护 | `agy-lan mode pair` | 切换为严格配对模式（持久化生效） |
| 生成手机 6 位配对码 | `agy-lan pair` | 5 分钟有效、输错 5 次作废；配对一次记住 90 天 |
| 切回家庭私网免密模式 | `agy-lan mode trust` | 同局域网免密直接打开（默认模式） |
| 查看已配对设备 | `agy-lan devices` | 列出设备 ID 前缀与标识 |
| 踢出指定或全部设备 | `agy-lan revoke <前缀\|all>` | 前缀至少 4 位；注销全部前先向用户确认 |
| 仅检查新版本 | `agy-lan update --check` | 对比 GitHub Releases 最新版本，不改文件 |
| 立即更新到最新版 | `agy-lan update` | 校验 `SHA256SUMS.txt` 后原子替换并由 Sidecar 自动拉起 |
| 查看当前版本 | `agy-lan version` | 输出当前二进制版本号 |

> iOS 手机体验提示：建议用户在 Safari 打开后点击「分享 → 添加到主屏幕」，即可使用官方反重力图标全屏启动。

## 3. 自定义配置

如需修改端口、自动更新策略或汉化来源，编辑 `~/.gemini/config/plugins/agy-lan/sidecars/gateway/sidecar.json` 中的 `env` 字段，改完后在 `[agy-lan](customization://agy-lan)` 关闭再重新开启（或重启 Antigravity）生效：

- `AGY_LAN_PORT`：监听端口，默认 `58900`
- `AGY_LAN_AUTO_UPDATE`：`auto`（默认，空闲时静默校验替换重启）/ `notify`（仅后台检查提醒）/ `off`（关闭）
- `AGY_LAN_I18N_SOURCE`：`auto`（默认，优先 `usage-monitor`，否则 `codex-theme`）/ `usage-monitor` / `codex-theme` / `off`
- `AGY_LAN_TRUST_LAN`：首次启动时的默认免密开关（被 `agy-lan mode` 持久化后以持久化状态为准）

## 4. 故障排查清单

1. **`agy-lan status` 提示未在端口运行**：
   - 引导用户打开 `[agy-lan](customization://agy-lan)` 确认插件处于开启状态；若刚装完尚未加载，请重启或刷新 Antigravity。
2. **`connected` 为 `false`**：
   - 确认电脑上的 Antigravity 桌面应用已启动，网关每 5 秒会自动重连。
3. **手机打不开 `http://<lan_ip>:58900`**：
   - 核对手机与电脑在同一 Wi-Fi，且路由器未开启「AP 隔离 / 访客网络」；
   - 核对系统防火墙放行传入 TCP 端口 `58900`（macOS：系统设置 → 网络 → 防火墙；Windows：专用网络入站规则）；
   - `agy-lan` 硬拦截公网 IP 与反代头（`X-Forwarded-For` 等），不可经公网反代暴露。
4. **浏览器标签页仍显示旧 🎁 图标**：
   - 强制刷新页面（或重新添加到 iOS 主屏幕）以清除浏览器 favicon 缓存。

## 5. 卸载

卸载属于删除本地插件与二进制文件，**执行前务必先向用户确认**：

```bash
curl -fsSL https://raw.githubusercontent.com/CiaoBye/agy-lan/main/uninstall.sh | bash
```
