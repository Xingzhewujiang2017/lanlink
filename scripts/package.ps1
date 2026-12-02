# 打包产物整理：安装包 + 绿色版（exe / zip）
# 用法：npm run build:all   （会先跑 tauri build，再执行本脚本）
#      或单独跑：powershell -NoProfile -ExecutionPolicy Bypass -File scripts/package.ps1

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$confPath = Join-Path $root "src-tauri\tauri.conf.json"
$conf = Get-Content $confPath -Raw | ConvertFrom-Json
$ver = $conf.version
$name = $conf.productName

# 构建产物目录：默认 target；正在运行的旧实例会锁住 exe，可用 LANLINK_TARGET_DIR 指到别的目录
$targetDir = if ($env:LANLINK_TARGET_DIR) { $env:LANLINK_TARGET_DIR } else { Join-Path $root "target" }

$releaseExe = Join-Path $targetDir "release\lanlink.exe"
$setup = Join-Path $targetDir "release\bundle\nsis\${name}_${ver}_x64-setup.exe"
$outDir = Join-Path $root "release-artifacts"

if (-not (Test-Path $releaseExe)) { throw "找不到 $releaseExe，先跑 npm run tauri build" }
if (-not (Test-Path $setup)) { throw "找不到安装包 $setup，先跑 npm run tauri build" }

New-Item -ItemType Directory -Force -Path $outDir | Out-Null

# 1) 安装包：拷一份带版本号的
$setupOut = Join-Path $outDir "${name}_${ver}_x64-setup.exe"
Copy-Item $setup $setupOut -Force

# 2) 绿色版单文件 exe（数据仍按 %APPDATA%，除非同目录有 portable.flag）
$greenExe = Join-Path $outDir "${name}-${ver}-绿色版.exe"
Copy-Item $releaseExe $greenExe -Force

# 3) 绿色版 zip：exe + portable.flag + 说明，解压即用，数据写在同目录
$stage = Join-Path $root "target\green-${ver}"
if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item $releaseExe (Join-Path $stage "${name}.exe") -Force
# 空标记文件：程序看到它就把 config.json / lanlink.db / 接收目录放在 exe 旁边
Set-Content -Path (Join-Path $stage "portable.flag") -Value "portable" -Encoding ASCII

$readme = @"
${name} ${ver} 绿色版
====================

用法：解压后直接双击 ${name}.exe，不需要安装。
数据（config.json / lanlink.db）和接收到的文件都在本目录，拷走整个文件夹即完成迁移。

删除 portable.flag 后，程序会改用 %APPDATA%\LanLink 存配置。

依赖：Windows 10/11 自带的 WebView2 运行时。
Win10 老机器如果双击没反应，先装 MicrosoftEdgeWebView2_x64_offline.exe。

首次运行 Windows 会弹"是否允许访问网络"，请勾选"专用网络"并允许，
否则别人连不上你（界面里会显示入站被拦的提示）。
"@
Set-Content -Path (Join-Path $stage "README.txt") -Value $readme -Encoding UTF8

$zip = Join-Path $outDir "${name}-${ver}-绿色版.zip"
if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip -CompressionLevel Optimal

Write-Output ""
Write-Output "=== 产物 ($outDir) ==="
Get-ChildItem $outDir -File | Where-Object { $_.Name -like "*${ver}*" } | ForEach-Object {
  $mb = [math]::Round($_.Length / 1MB, 2)
  $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0, 16)
  "{0,-46} {1,7} MiB  sha256:{2}…" -f $_.Name, $mb, $hash
}
