#!/usr/bin/env bash
set -euo pipefail

REPO="${AGY_LAN_REPO:-CiaoBye/agy-lan}"
VERSION="${AGY_LAN_VERSION:-latest}"
PORT="${AGY_LAN_PORT:-58900}"
BIN_DIR="${HOME}/.local/bin"
BIN_PATH="${BIN_DIR}/agy-lan"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/agy-lan"

detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux)  echo "linux" ;;
    *)
      echo "不支持的操作系统: $(uname -s)（Windows 请使用 install.ps1）" >&2
      exit 1
      ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    arm64|aarch64) echo "arm64" ;;
    x86_64|amd64)  echo "amd64" ;;
    *)
      echo "不支持的 CPU 架构: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

mkdir -p "${BIN_DIR}" "${PLUGIN_DIR}/assets" "${PLUGIN_DIR}/sidecars/gateway" "${PLUGIN_DIR}/skills/agy-lan"

# 1. 安装 agy-lan 二进制（源码目录且已装 Go 时优先本地编译，否则下载 GitHub Release 预编译包）
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

if [ -n "${SCRIPT_DIR}" ] && [ -f "${SCRIPT_DIR}/go.mod" ] && [ -f "${SCRIPT_DIR}/main.go" ] && command -v go >/dev/null 2>&1; then
  echo "==> 检测到本地源码与 Go 环境，正在编译 agy-lan..."
  (cd "${SCRIPT_DIR}" && go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}.tmp" .)
  mv "${BIN_PATH}.tmp" "${BIN_PATH}"
else
  OS="$(detect_os)"
  ARCH="$(detect_arch)"
  ASSET="agy-lan-${OS}-${ARCH}"
  if [ "${VERSION}" = "latest" ]; then
    URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
  else
    URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
  fi
  echo "==> 正在下载预编译二进制: ${URL}"
  curl -fsSL "${URL}" -o "${BIN_PATH}.tmp"
  mv "${BIN_PATH}.tmp" "${BIN_PATH}"
fi

chmod 0755 "${BIN_PATH}"
if [ "$(uname -s)" = "Darwin" ]; then
  xattr -d com.apple.quarantine "${BIN_PATH}" 2>/dev/null || true
fi

# 2. 写入 Antigravity 插件清单、Skill 与 sidecar 配置
cat > "${PLUGIN_DIR}/plugin.json" <<'EOF'
{
  "name": "agy-lan",
  "displayName": "agy-lan",
  "version": "1.2.1",
  "description": "极简纯局域网网关：在手机浏览器秒开官方 Antigravity 界面，自动兼容本地 usage-monitor 与 codex-theme 宿主汉化。关闭插件即停止后台服务。",
  "logo": "assets/logo.svg",
  "homepage": "https://github.com/CiaoBye/agy-lan",
  "repository": "https://github.com/CiaoBye/agy-lan",
  "suggestedPrompts": [
    "查看 agy-lan 状态并把手机局域网访问地址发给我",
    "切换为严格配对模式并生成一个 6 位配对码",
    "检查并更新 agy-lan 到最新版本"
  ]
}
EOF

"${BIN_PATH}" skill -o "${PLUGIN_DIR}/skills/agy-lan/SKILL.md"

cat > "${PLUGIN_DIR}/assets/logo.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#141821"/>
  <rect x="20" y="12" width="24" height="40" rx="5" stroke="#E5E7EB" stroke-width="2.6"/>
  <line x1="29" y1="47" x2="35" y2="47" stroke="#E5E7EB" stroke-width="2.4" stroke-linecap="round"/>
  <path d="M25.5 27.5C29.1 24.1 34.9 24.1 38.5 27.5" stroke="#38BDF8" stroke-width="2.4" stroke-linecap="round"/>
  <path d="M28.2 31.3C30.3 29.4 33.7 29.4 35.8 31.3" stroke="#38BDF8" stroke-width="2.4" stroke-linecap="round"/>
  <circle cx="32" cy="35.2" r="2" fill="#38BDF8"/>
</svg>
EOF

cat > "${PLUGIN_DIR}/sidecars/gateway/sidecar.json" <<EOF
{
  "command": "${BIN_PATH}",
  "args": [],
  "restart_policy": "always",
  "display_name": "agy-lan 局域网网关",
  "description": "在局域网 :${PORT} 暴露官方 Antigravity Web 界面并自动兼容 usage-monitor / codex-theme 宿主汉化；默认家庭私网免密，也支持一次配对长期记住。",
  "env": {
    "AGY_LAN_PORT": "${PORT}"
  }
}
EOF

echo ""
echo "✅ agy-lan 安装完成！"
echo "   二进制路径: ${BIN_PATH}"
echo "   插件路径:   ${PLUGIN_DIR}"
echo ""
echo "下一步："
echo "  1. 重启或刷新 Antigravity，在 Customizations 中确认「agy-lan」插件已开启。"
echo "  2. 终端运行 agy-lan status 查看状态与局域网访问地址（默认端口 :${PORT}）。"
echo "  3. 如在共享 Wi-Fi 下使用，建议运行 agy-lan mode pair 开启 6 位配对码保护。"

if [ -d "${HOME}/.gemini/config/plugins/ag-lan" ]; then
  echo ""
  echo "提示：检测到旧版插件目录 ~/.gemini/config/plugins/ag-lan，如不再需要可手动删除以避免列表重复。"
fi

case ":${PATH}:" in
  *":${BIN_DIR}:"*) ;;
  *)
    echo ""
    echo "提示：${BIN_DIR} 尚未加入 PATH，可执行以下命令后重启终端："
    echo "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && source ~/.zshrc"
    ;;
esac
