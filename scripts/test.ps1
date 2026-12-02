# 跑 Rust 单测（带 Common-Controls 6 清单）
#
# 为什么不能直接 cargo test：
# tauri 默认开 common-controls-v6，rfd（tauri-plugin-dialog）和 tray-icon 会引用
# comctl32 v6 才有的 TaskDialogIndirect / SetWindowSubclass。应用本体的清单由 tauri-build
# 嵌入，但 cargo test 生成的测试可执行文件没有清单，运行时加载到 comctl32 v5
# 直接 0xc0000139 STATUS_ENTRYPOINT_NOT_FOUND 起不来。
# 这里只给测试这一次调用加链接参数，不影响正常打包。
#
# 必须带 --lib：bin 的测试目标已由 tauri-build 嵌入清单，再加一份会 LNK1123。
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$manifest = Join-Path $root "src-tauri\test.manifest"
if (-not (Test-Path $manifest)) { throw "找不到 $manifest" }

$env:RUSTFLAGS = "-C link-arg=/MANIFEST:EMBED -C link-arg=/MANIFESTINPUT:$manifest"
Push-Location (Join-Path $root "src-tauri")
try {
    if ($args.Count -eq 0) {
        cargo test --lib
    } else {
        cargo test --lib @args
    }
    exit $LASTEXITCODE
} finally {
    Pop-Location
    Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
}
