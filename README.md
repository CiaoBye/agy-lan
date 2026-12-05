# agy-lan

极简、纯局域网的 **Antigravity** 手机远程访问插件。

在家里或办公室同一 Wi-Fi 下，手机 / 平板浏览器直接打开 `http://<电脑局域网IP>:58900`，即可秒开电脑上正在运行的官方 Antigravity 桌面端界面；以 Antigravity 原生 Sidecar 插件形式托管，**打开插件即启动，关闭插件即停止后台服务**。

---

## 核心特性

- **原汁原味官方界面**：自动发现本机正在运行的 Antigravity `language_server`（兼容桌面端与 CLI daemon），自动同步 CSRF Token，无需手动查端口；内嵌官方 Antigravity 网页标签与主屏幕图标（自适应深浅色，完全离线）。
- **专为手机浏览器优化**：
  - **单 WebSocket 流式 RPC 多路复用**：将 `Subscribe* / Watch* / *Stream` 长连接收敛到同一条 WebSocket，彻底解决 iOS Safari 在 HTTP/1.1 下 6 连接上限导致的卡死问题。
  - **静态资源 Gzip 内存缓存 + ETag**：`/main.js` 等大体积前端资源启动预热并按需 304 复用，手机端秒开。
  - **外网字体/遥测快断**：移除阻塞渲染的 Google Fonts 与外网遥测请求，国内弱网环境下不白屏卡顿。
  - **PWA 友好**：支持 iOS Safari「添加到主屏幕」，自带官方 Antigravity 图标，获得近似原生 App 的全屏体验。
- **纯局域网安全边界**：
  - 硬拦截公网来源 IP，并拒绝任何携带反向代理头（`X-Forwarded-For`、`CF-Connecting-IP` 等）的请求，杜绝被意外暴露到公网。
  - 所有写操作与 WebSocket 升级强制同源校验（防局域网跨站 CSRF）。
  - 支持两种访问模式，随时热切换：
    - **家庭私网免密模式**（默认，`trust`）：同局域网打开即用，最省心。
    - **严格配对模式**（`pair`）：适合公司/共享 Wi-Fi，通过 6 位一次性配对码（5 分钟有效、输错 5 次自动作废）完成配对，单次验证记住 90 天，并支持随时查看/踢出已配对设备。
- **自动兼容两套主流宿主汉化（可选、实时热重载）**：
  - **Usage & Speed Monitor（`usage-monitor`）**：自动读取该插件已启用的宿主多语言配置（`state.json` 与 `packs/<locale>.json`，支持简体中文及其他语言包、`light`/`deep` 双档位、精确词条与动态模板），手机端完整复刻无损 DOM 翻译并跳过聊天正文与代码块；在用量监控面板里切换语言、深浅档或更新语言包后刷新手机页面即可实时同步。
  - **`antigravity-codex-theme`**：若本机安装了 `codex-theme` 且未开启 `usage-monitor` 宿主翻译，自动加载其词典及自定义覆盖并随文件变动热更新。
  - **两套都没装也能直接用**：自动降级为官方原版界面，零依赖不报错。
- **内置 SHA-256 校验自动更新**：
  - 默认每 12 小时静默检查 GitHub Releases 最新版本，强制校验 `SHA256SUMS.txt` 并拒绝降级，在无活跃手机连接时原子替换二进制与 `plugin.json` 版本号并由 Sidecar 自动拉起新版（无需重启 Antigravity App）。
  - 支持通过环境变量切换为仅提醒（`notify`）或关闭（`off`），也支持随时执行 `agy-lan update` / `agy-lan update --check`。

---

## 快速安装

> 无需安装 Go 环境，一键脚本会自动从 GitHub Releases 下载对应平台的预编译二进制，并自动注册 Antigravity 插件与内置 `agy-lan` Agent Skill。

### 方式一：直接让 Antigravity / AI Agent 帮你安装与管理

直接把本仓库地址或 [SKILL.md](./plugin/skills/agy-lan/SKILL.md) 发给 Agent，说「帮我安装 `agy-lan`」即可。安装完成后，插件自带 `agy-lan` Skill，后续可直接用自然语言让 Agent 查手机访问地址、生成配对码、切换模式、排障或检查更新。

### 方式二：macOS / Linux 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/CiaoBye/agy-lan/main/install.sh | bash
```

### 方式三：Windows (PowerShell) 一键安装

```powershell
irm https://raw.githubusercontent.com/CiaoBye/agy-lan/main/install.ps1 | iex
```

### 从源码编译安装（需要 Go 1.24+）

```bash
git clone https://github.com/CiaoBye/agy-lan.git
cd agy-lan
./install.sh
```

> 安装脚本检测到当前目录存在源码且本机装有 Go 时，会自动优先本地 `go build`。

---

## 使用方法

### 1. 在 Antigravity 中开启插件

安装完成后，重启或刷新 Antigravity，进入 **Customizations（自定义 / 插件）**，确认 **agy-lan** 已处于开启状态。

### 2. 在手机浏览器打开

在电脑终端运行：

```bash
agy-lan status
```

查看输出中的 `lan_ip` 与 `port`（默认 `58900`），确认手机与电脑处于同一局域网后，在手机浏览器访问：

```text
http://<你的电脑局域网IP>:58900
```

> **iOS 小技巧**：在 Safari 打开后，点击底部「分享 → 添加到主屏幕」，之后点桌面上的 Antigravity 图标就能全屏秒开。

### 3. （可选）共享 Wi-Fi 下开启 6 位配对码保护

默认开启家庭私网免密模式；如果你在公司、学校或合租 Wi-Fi 下使用，建议切换到严格配对模式：

```bash
# 1. 切换为严格配对模式（持久化生效，重启不丢失）
agy-lan mode pair

# 2. 生成 6 位一次性配对码（5 分钟有效）
agy-lan pair
```

手机打开网页后会自动跳转到配对页，输入 6 位配对码即可长期记住登录状态（90 天）。

---

## 命令行速查

所有管理命令仅通过 `127.0.0.1` 回环接口与本机运行中的 `agy-lan` 通信（`update` 在服务未运行时也可离线直连更新）：

| 命令 | 说明 |
| :--- | :--- |
| `agy-lan status` | 查看运行状态、局域网 IP、是否连上 Antigravity、当前模式、汉化与自动更新状态 |
| `agy-lan mode trust` | 切换为家庭私网免密模式（默认） |
| `agy-lan mode pair` | 切换为严格配对模式（仅已配对设备可访问） |
| `agy-lan pair` | 生成一个新的 6 位一次性配对码（5 分钟有效，错 5 次作废） |
| `agy-lan devices` | 列出所有已配对设备的 ID 前缀与标识 |
| `agy-lan revoke <前缀>` | 撤销指定设备的登录状态（至少 4 位 ID 前缀） |
| `agy-lan revoke all` | 一键注销全部已配对设备 |
| `agy-lan update` | 立即检查并校验 SHA-256 更新到最新 Release（更新后自动重启生效） |
| `agy-lan update --check` | 仅检查是否有新版本，不下载替换 |
| `agy-lan version` | 查看当前版本号 |

---

## 自定义配置（环境变量 / 参数）

如需修改默认端口、自动更新模式或目录，可以编辑 `~/.gemini/config/plugins/agy-lan/sidecars/gateway/sidecar.json` 中的 `env` 字段（或在手动运行时传入环境变量）：

| 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `AGY_LAN_PORT` | `58900` | 局域网监听端口（同时影响 CLI 访问端口） |
| `AGY_LAN_AUTO_UPDATE` | `auto` | 自动更新模式：`auto`（空闲时静默校验并替换重启）、`notify`（仅后台检查提醒）、`off`（关闭） |
| `AGY_LAN_TRUST_LAN` | `true` | 首次启动时的默认私网免密开关（被 `agy-lan mode` 持久化后以持久化状态为准） |
| `AGY_LAN_DATA_DIR` | `~/.config/agy-lan` | 配对设备哈希与访问模式状态保存目录 |
| `AGY_LAN_I18N_SOURCE` | `auto` | 宿主汉化来源：`auto`（优先已开启的 `usage-monitor`，否则回退 `codex-theme`）、`usage-monitor`、`codex-theme`、`off` |
| `AGY_LAN_USAGE_MONITOR_DIR` | 自动探测 `~/.gemini/antigravity/sidecar_data/usage-monitor/...` | 自定义 `usage-monitor` 数据或 `host-i18n` 目录 |
| `AGY_LAN_CODEX_DIR` | `~/.gemini/antigravity/codex-theme` | 可选 `codex-theme` 目录路径 |
| `AGY_LAN_DAEMON_DIR` | 自动探测 `~/.gemini/antigravity/daemon` 等 | 自定义 Antigravity daemon 发现目录 |
| `AGY_LAN_PLUGIN_DIR` | `~/.gemini/config/plugins/agy-lan` | 自动更新时同步版本号的插件目录 |
| `AGY_LAN_REPO` | `CiaoBye/agy-lan` | 自动更新使用的 GitHub 仓库（`owner/repo`） |

---

## 常见问题

**Q：手机浏览器一直转圈或无法访问？**
- 确认手机和电脑连的是同一个 Wi-Fi，且路由器未开启「AP 隔离 / 访客网络」。
- 在电脑终端运行 `agy-lan status`：若提示未运行，请确认 Antigravity 中 `agy-lan` 插件已启用；若 `connected` 为 `false`，请确认 Antigravity 桌面端已打开。
- 检查系统防火墙：macOS 可在「系统设置 → 网络 → 防火墙」允许 `agy-lan` 传入连接；Windows 需放行专用网络入站 TCP 端口 `58900`。

**Q：终端提示 `agy-lan: command not found`？**
- 将 `~/.local/bin` 加入你的 `PATH` 环境变量后重启终端：
  ```bash
  echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc && source ~/.zshrc
  ```

**Q：我没有安装 `usage-monitor` 或 `codex-theme` 汉化，可以使用吗？**
- 完全可以。`agy-lan` 检测到本地未启用任何宿主汉化时会自动提供官方原版界面。如果你装了 **Usage & Speed Monitor**，只需在它的设置里开启「宿主界面中文（浅度或深度）」，手机端刷新页面就会自动同步中文（可运行 `agy-lan status` 查看 `i18n_source` 确认）。

---

## 卸载

macOS / Linux：

```bash
curl -fsSL https://raw.githubusercontent.com/CiaoBye/agy-lan/main/uninstall.sh | bash
```

或在仓库目录运行 `./uninstall.sh`，随后重启 Antigravity 即可。

---

## License

[MIT](./LICENSE)
