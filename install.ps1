$ErrorActionPreference = "Stop"

$Repo = if ($env:AGY_LAN_REPO) { $env:AGY_LAN_REPO } else { "CiaoBye/agy-lan" }
$Version = if ($env:AGY_LAN_VERSION) { $env:AGY_LAN_VERSION } else { "latest" }
$Port = if ($env:AGY_LAN_PORT) { $env:AGY_LAN_PORT } else { "58900" }

$BinDir = Join-Path $HOME ".local\bin"
$BinPath = Join-Path $BinDir "agy-lan.exe"
$PluginDir = Join-Path $HOME ".gemini\config\plugins\agy-lan"
$AssetsDir = Join-Path $PluginDir "assets"
$SidecarDir = Join-Path $PluginDir "sidecars\gateway"
$SkillDir = Join-Path $PluginDir "skills\agy-lan"

New-Item -ItemType Directory -Force -Path $BinDir, $AssetsDir, $SidecarDir, $SkillDir | Out-Null

# 1. 安装 agy-lan.exe（在源码目录且装有 Go 时优先本地编译，否则下载 Release 预编译包）
$HasLocalSource = (Test-Path ".\go.mod") -and (Test-Path ".\main.go")
$HasGo = $null -ne (Get-Command go -ErrorAction SilentlyContinue)

if ($HasLocalSource -and $HasGo) {
    Write-Host "==> 检测到本地源码与 Go 环境，正在编译 agy-lan.exe..."
    & go build -trimpath -ldflags="-s -w" -o $BinPath .
} else {
    $Asset = "agy-lan-windows-amd64.exe"
    $Url = if ($Version -eq "latest") {
        "https://github.com/$Repo/releases/latest/download/$Asset"
    } else {
        "https://github.com/$Repo/releases/download/$Version/$Asset"
    }
    Write-Host "==> 正在下载预编译二进制: $Url"
    Invoke-WebRequest -Uri $Url -OutFile $BinPath
}

# 2. 写入 Antigravity 插件清单、Skill 与 sidecar 配置
$PluginJson = @{
    name             = "agy-lan"
    displayName      = "agy-lan"
    version          = "1.2.1"
    description      = "极简纯局域网网关：在手机浏览器秒开官方 Antigravity 界面，自动兼容本地 usage-monitor 与 codex-theme 宿主汉化。关闭插件即停止后台服务。"
    logo             = "assets/logo.svg"
    homepage         = "https://github.com/$Repo"
    repository       = "https://github.com/$Repo"
    suggestedPrompts = @(
        "查看 agy-lan 状态并把手机局域网访问地址发给我",
        "切换为严格配对模式并生成一个 6 位配对码",
        "检查并更新 agy-lan 到最新版本"
    )
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $PluginDir "plugin.json"), $PluginJson, [System.Text.UTF8Encoding]::new($false))

& $BinPath skill -o (Join-Path $SkillDir "SKILL.md")

$LogoSvg = @'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" fill="none">
  <rect width="64" height="64" rx="14" fill="#141821"/>
  <rect x="20" y="12" width="24" height="40" rx="5" stroke="#E5E7EB" stroke-width="2.6"/>
  <line x1="29" y1="47" x2="35" y2="47" stroke="#E5E7EB" stroke-width="2.4" stroke-linecap="round"/>
  <path d="M25.5 27.5C29.1 24.1 34.9 24.1 38.5 27.5" stroke="#38BDF8" stroke-width="2.4" stroke-linecap="round"/>
  <path d="M28.2 31.3C30.3 29.4 33.7 29.4 35.8 31.3" stroke="#38BDF8" stroke-width="2.4" stroke-linecap="round"/>
  <circle cx="32" cy="35.2" r="2" fill="#38BDF8"/>
</svg>
'@
[System.IO.File]::WriteAllText((Join-Path $AssetsDir "logo.svg"), $LogoSvg, [System.Text.UTF8Encoding]::new($false))

$SidecarJson = @{
    command        = $BinPath
    args           = @()
    restart_policy = "always"
    display_name   = "agy-lan 局域网网关"
    description    = "在局域网 :$Port 暴露官方 Antigravity Web 界面并自动兼容 usage-monitor / codex-theme 宿主汉化；默认家庭私网免密，也支持一次配对长期记住。"
    env            = @{
        AGY_LAN_PORT = "$Port"
    }
} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $SidecarDir "sidecar.json"), $SidecarJson, [System.Text.UTF8Encoding]::new($false))

Write-Host ""
Write-Host "✅ agy-lan 安装完成！"
Write-Host "   二进制路径: $BinPath"
Write-Host "   插件路径:   $PluginDir"
Write-Host ""
Write-Host "下一步："
Write-Host "  1. 重启或刷新 Antigravity，在 Customizations 中确认「agy-lan」插件已开启。"
Write-Host "  2. 若手机连不上，请在 Windows 防火墙中放行入站 TCP 端口 $Port（仅限专用网络）。"
Write-Host "  3. 如需命令行使用 agy-lan status / pair / update，请将 $BinDir 加入用户 PATH。"
