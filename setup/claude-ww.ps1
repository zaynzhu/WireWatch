# 自适应 claude 函数：覆盖终端里的 claude 命令
# 读 ~/.wirewatch/runtime.json 拿端口和 CA，探测端口在跑才注入 env，没跑就正常 claude
# 端口/CA 变了由 WireWatch 写 runtime.json，本函数无需改动
# 安装：在 PowerShell 跑  setup\install-profile.ps1

# runtime.json 固定位置（用户目录，稳定）
$global:WW_RUNTIME = Join-Path $env:USERPROFILE '.wirewatch\runtime.json'

function claude {
    # 找真正的 claude 可执行文件（排除本函数自身），优先 .cmd（Windows npm shim）
    $real = (Get-Command claude.cmd -ErrorAction SilentlyContinue | Select-Object -First 1).Source
    if (-not $real) { $real = (Get-Command claude.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
    if (-not $real) { $real = (Get-Command claude -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source }
    if (-not $real) {
        Write-Host "找不到 claude 可执行文件，请确认 claude 在 PATH 里" -ForegroundColor Red
        return
    }

    # 读运行时配置
    $cfg = $null
    if (Test-Path $global:WW_RUNTIME) {
        try { $cfg = Get-Content $global:WW_RUNTIME -Raw | ConvertFrom-Json } catch { $cfg = $null }
    }

    # 没配置文件 -> WireWatch 从没启动过，正常 claude
    if (-not $cfg) {
        Remove-Item Env:HTTPS_PROXY -ErrorAction SilentlyContinue
        Remove-Item Env:HTTP_PROXY -ErrorAction SilentlyContinue
        Remove-Item Env:NODE_EXTRA_CA_CERTS -ErrorAction SilentlyContinue
        & $real @args
        return
    }

    # 探测 WireWatch 端口是否在跑
    $running = $false
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect('127.0.0.1', [int]$cfg.port, $null, $null)
        $running = $iar.AsyncWaitHandle.WaitOne(300) -and $tcp.Connected
        $tcp.Close()
    } catch { $running = $false }

    if ($running -and (Test-Path $cfg.ca)) {
        $env:HTTPS_PROXY = "http://localhost:$($cfg.port)"
        $env:HTTP_PROXY = "http://localhost:$($cfg.port)"
        $env:NODE_EXTRA_CA_CERTS = $cfg.ca
        Write-Host "↳ WireWatch 审计已启用（走代理 $($cfg.port)）" -ForegroundColor Cyan
    } else {
        Remove-Item Env:HTTPS_PROXY -ErrorAction SilentlyContinue
        Remove-Item Env:HTTP_PROXY -ErrorAction SilentlyContinue
        Remove-Item Env:NODE_EXTRA_CA_CERTS -ErrorAction SilentlyContinue
        if ($running -and -not (Test-Path $cfg.ca)) {
            Write-Host "↳ WireWatch 在跑但 CA 缺失($($cfg.ca))，未启用审计" -ForegroundColor Yellow
        }
    }

    & $real @args
}