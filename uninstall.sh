#!/usr/bin/env bash
set -euo pipefail

BIN_PATH="${HOME}/.local/bin/agy-lan"
PLUGIN_DIR="${HOME}/.gemini/config/plugins/agy-lan"
DATA_DIR="${HOME}/.config/agy-lan"

echo "==> 正在移除 Antigravity 插件与二进制..."
rm -rf "${PLUGIN_DIR}"
rm -f "${BIN_PATH}"

echo "✅ 已卸载 agy-lan 插件与二进制。"
if [ -d "${DATA_DIR}" ]; then
  echo "提示：本地配对状态目录 ${DATA_DIR} 已保留，如需彻底清理请手动执行：rm -rf \"${DATA_DIR}\""
fi
echo "请重启 Antigravity 使插件列表生效。"
