# 把 WireWatch 自适应 claude 函数装到 PowerShell profile
# 装完打开新终端即生效；卸载：手动从 $PROFILE 删那一行 dot-source

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$src = Join-Path $here 'claude-ww.ps1'

if (-not (Test-Path $src)) {
    Write-Host "找不到 $src" -ForegroundColor Red
    exit 1
}

# 确保 profile 文件存在
if (-not (Test-Path $PROFILE)) {
    New-Item -ItemType File -Path $PROFILE -Force | Out-Null
    Write-Host "已创建 profile: $PROFILE"
}

# 避免重复安装
$marker = $src
if (Select-String -Path $PROFILE -SimpleMatch $marker -Quiet) {
    Write-Host "已安装过，无需重复。" -ForegroundColor Yellow
} else {
    Add-Content -Path $PROFILE -Value ". '$src'  # WireWatch 自适应 claude 函数"
    Write-Host "已写入 profile: $PROFILE" -ForegroundColor Green
    Write-Host "  -> $src"
}

Write-Host ""
Write-Host "完成。打开新 PowerShell 终端，敲 claude 即自动生效。" -ForegroundColor Cyan
Write-Host "WireWatch 在跑时自动走代理审计；没跑时正常 claude。" -ForegroundColor Cyan