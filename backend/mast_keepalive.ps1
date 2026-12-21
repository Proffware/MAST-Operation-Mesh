param(
    [string]$BackendDir = $PSScriptRoot,
    [int]$IntervalSeconds = 8,
    [switch]$Once
)

$ErrorActionPreference = 'SilentlyContinue'

if ([string]::IsNullOrWhiteSpace($BackendDir)) {
    $BackendDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$BackendDir = $BackendDir.TrimEnd('\')
$SentinelPath = Join-Path $BackendDir '.mast_user_stopped'
$LogsDir = Join-Path $BackendDir 'logs'
$KeepAliveLog = Join-Path $LogsDir 'keepalive.log'

function Write-KeepAliveLog {
    param([string]$Message)
    try {
        if (-not (Test-Path $LogsDir)) {
            New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
        }
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -Path $KeepAliveLog -Value "[$ts] $Message" -Encoding UTF8
    } catch { }
}

function Get-NodeConfig {
    $nodeId = $env:COMPUTERNAME
    if ([string]::IsNullOrWhiteSpace($nodeId)) { $nodeId = 'mass-node-01' }
    $nodeRole = 'workstation'

    $cfgPath = Join-Path $BackendDir '.mass_win_config.cmd'
    if (Test-Path $cfgPath) {
        foreach ($line in (Get-Content -Path $cfgPath -ErrorAction SilentlyContinue)) {
            if ($line -match 'SAVED_NODE_ID=([^"]+)') {
                $v = $Matches[1].Trim()
                if (-not [string]::IsNullOrWhiteSpace($v)) { $nodeId = $v }
            }
            if ($line -match 'SAVED_NODE_ROLE=([^"]+)') {
                $v = $Matches[1].Trim()
                if (-not [string]::IsNullOrWhiteSpace($v)) { $nodeRole = $v }
            }
        }
    }
    return @{ NodeId = $nodeId; NodeRole = $nodeRole }
}

function Get-LanIp {
    try {
        $gwIp = (Get-NetIPConfiguration | Where-Object {
            $_.IPv4DefaultGateway -ne $null -and $_.NetAdapter.Status -eq 'Up'
        } | ForEach-Object {
            $_.IPv4Address.IPAddress
        } | Where-Object {
            $_ -notlike '127.*' -and $_ -notlike '169.254.*' -and $_ -notlike '192.168.56.*'
        } | Select-Object -First 1)
        if ($gwIp) { return $gwIp }
        $fallback = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
            $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '192.168.56.*'
        } | Select-Object -First 1 -ExpandProperty IPAddress)
        if ($fallback) { return $fallback }
    } catch { }
    return '127.0.0.1'
}

function Find-Binary {
    param([string]$Name)
    foreach ($rel in @("build\Release\$Name", "build\$Name")) {
        $p = Join-Path $BackendDir $rel
        if (Test-Path $p) { return $p }
    }
    return $null
}

function Ensure-Running {
    if (Test-Path $SentinelPath) { return }

    if (-not (Test-Path $LogsDir)) {
        New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
    }

    $masterBin = Find-Binary -Name 'mass_master.exe'
    $nodeBin = Find-Binary -Name 'mass_node.exe'
    $masterCrt = Join-Path $BackendDir 'certs\master.crt'
    $masterKey = Join-Path $BackendDir 'certs\master.key'
    $caCrt = Join-Path $BackendDir 'certs\ca.crt'
    $nodeCrt = Join-Path $BackendDir 'certs\node.crt'
    $nodeKey = Join-Path $BackendDir 'certs\node.key'

    $masterRunning = @(Get-Process -Name 'mass_master' -ErrorAction SilentlyContinue).Count -gt 0
    if (-not $masterRunning -and $masterBin -and (Test-Path $masterCrt) -and (Test-Path $masterKey) -and (Test-Path $caCrt)) {
        $mArgs = @(
            '--db', 'mass_state.db',
            '--cert', 'certs\master.crt',
            '--key', 'certs\master.key',
            '--ca', 'certs\ca.crt',
            '--webui-dir', 'webui',
            '--enable-discovery',
            '--log-file', 'logs\master.log'
        )
        if (-not [string]::IsNullOrWhiteSpace($env:MASS_REMOTE_URL)) {
            $mArgs += @('--remote-url', $env:MASS_REMOTE_URL)
        }
        Start-Process -FilePath $masterBin -ArgumentList $mArgs -WorkingDirectory $BackendDir -WindowStyle Hidden | Out-Null
        Write-KeepAliveLog "Started mass_master.exe ($masterBin)"
        Start-Sleep -Seconds 2
    }

    $nodeRunning = @(Get-Process -Name 'mass_node' -ErrorAction SilentlyContinue).Count -gt 0
    if (-not $nodeRunning -and $nodeBin -and (Test-Path $nodeCrt) -and (Test-Path $nodeKey) -and (Test-Path $caCrt)) {
        $cfg = Get-NodeConfig
        $lanIp = Get-LanIp
        $nArgs = @(
            '--require-cmd-sig',
            '--node-id', $cfg.NodeId,
            '--role', $cfg.NodeRole,
            '--master-host', '127.0.0.1',
            '--master-port', '8444',
            '--port', '8445',
            '--ip', $lanIp,
            '--cert', 'certs\node.crt',
            '--key', 'certs\node.key',
            '--ca', 'certs\ca.crt',
            '--log-file', 'logs\node.log'
        )
        Start-Process -FilePath $nodeBin -ArgumentList $nArgs -WorkingDirectory $BackendDir -WindowStyle Hidden | Out-Null
        Write-KeepAliveLog "Started mass_node.exe (node=$($cfg.NodeId), role=$($cfg.NodeRole), ip=$lanIp)"
    }
}

$mutex = New-Object System.Threading.Mutex($false, 'Local\MAST_Operation_Mesh_KeepAlive')
$hasHandle = $false
try {
    try {
        $hasHandle = $mutex.WaitOne(0, $false)
    } catch [System.Threading.AbandonedMutexException] {
        $hasHandle = $true
    }
    if (-not $hasHandle) {
        exit 0
    }

    if (-not $Once -and (Test-Path $SentinelPath)) {
        Remove-Item -Path $SentinelPath -Force -ErrorAction SilentlyContinue
        Write-KeepAliveLog "Cleared user-stop sentinel on watchdog startup."
    }

    if ($Once) {
        Ensure-Running
        exit 0
    }

    Write-KeepAliveLog "Keep-alive watchdog started (dir=$BackendDir, interval=${IntervalSeconds}s)."
    while ($true) {
        Ensure-Running
        Start-Sleep -Seconds $IntervalSeconds
    }
} finally {
    if ($hasHandle) {
        try { $mutex.ReleaseMutex() } catch { }
    }
    if ($mutex) {
        try { $mutex.Dispose() } catch { }
    }
}
