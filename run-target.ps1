# 跨平台启动辅助：带 WireWatch 代理 + CA 启动一个 Node 编码工具（Windows PowerShell）
# 用法: .\run-target.ps1 <命令> [参数...]
# 例:   .\run-target.ps1 claude
#       .\run-target.ps1 node .\your-tool.js

$ErrorActionPreference = 'Stop'
$HERE = Split-Path -Parent $MyInvocation.MyCommand.Path
$CA = Join-Path $HERE '.mitm-ca\certs\ca.pem'

if (-not (Test-Path $CA)) {
  Write-Host "CA 不存在: $CA" -ForegroundColor Red
  Write-Host "请先启动代理 (npm run dev) 让其生成 CA。"
  exit 1
}

$env:HTTP_PROXY = 'http://localhost:18888'
$env:HTTPS_PROXY = 'http://localhost:18888'
$env:NODE_EXTRA_CA_CERTS = $CA

Write-Host "已设置代理: $env:HTTP_PROXY / $env:HTTPS_PROXY"
Write-Host "NODE_EXTRA_CA_CERTS=$env:NODE_EXTRA_CA_CERTS"
Write-Host "启动: $args"
Write-Host "----------------------------------------"
if ($args.Count -eq 0) {
  Write-Host "未指定要启动的命令" -ForegroundColor Yellow
  exit 1
}
$cmd = $args[0]
$rest = if ($args.Count -gt 1) { $args[1..($args.Count - 1)] } else { @() }
& $cmd @rest