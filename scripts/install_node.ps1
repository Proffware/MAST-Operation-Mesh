function Install-MastNode {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JoinUri,
        [string]$NodeId = $env:COMPUTERNAME,
        [string]$ReleaseBaseUrl = 'https://github.com/Proffware/MAST-Operation-Mesh/releases/latest/download',
        [string]$ReleaseTag = '',
        [string]$VerifyPubKey = '',
        [string]$InstallDir = "$env:ProgramFiles\MAST-Operation-Mesh-Node",
        [ValidateSet('auto','direct','tunnel-only')][string]$TransportMode = 'auto',
        [string]$RelayEndpoint = ''
    )

    $ErrorActionPreference = 'Stop'
    if ($ReleaseTag) {
        $ReleaseBaseUrl = "https://github.com/Proffware/MAST-Operation-Mesh/releases/download/$ReleaseTag"
    }
    if ($ReleaseBaseUrl -notmatch '^https://') {
        throw "ReleaseBaseUrl must use https:// (fail-closed)."
    }
    if ($JoinUri -notmatch '^mass-join://[^/]+/[^/]+/[0-9a-fA-F]{64}$') {
        throw "JoinUri must match mass-join://HOST:PORT/TOKEN/<64-hex-ca-sha256> (fail-closed)."
    }

    $asset = 'mass-backend-windows-x64.zip'
    $tmp = Join-Path $env:TEMP ("mast-node-inst-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zipPath = Join-Path $tmp $asset
        $sumsPath = Join-Path $tmp 'SHA256SUMS.txt'
        Write-Host "[MAST Install] Downloading $asset and SHA256SUMS.txt..."
        Invoke-WebRequest -Uri "$ReleaseBaseUrl/$asset" -OutFile $zipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$ReleaseBaseUrl/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

        if ($VerifyPubKey) {
            if (-not (Test-Path -LiteralPath $VerifyPubKey -PathType Leaf)) {
                throw "VerifyPubKey file not found: $VerifyPubKey"
            }
            $sigPath = Join-Path $tmp 'SHA256SUMS.txt.sig'
            Invoke-WebRequest -Uri "$ReleaseBaseUrl/SHA256SUMS.txt.sig" -OutFile $sigPath -UseBasicParsing
            $openssl = Get-Command openssl -ErrorAction Stop
            & $openssl.Source pkeyutl -verify -pubin -inkey $VerifyPubKey -rawin -in $sumsPath -sigfile $sigPath
            if ($LASTEXITCODE -ne 0) {
                throw "Ed25519 signature verification failed for SHA256SUMS.txt (fail-closed)."
            }
            Write-Host "[MAST Install] Verified Ed25519 signature on SHA256SUMS.txt."
        }

        $expected = $null
        foreach ($line in (Get-Content $sumsPath)) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ($Matches[2].Trim() -eq $asset) { $expected = $Matches[1].ToLowerInvariant(); break }
            }
        }
        if (-not $expected) { throw "$asset not found in SHA256SUMS.txt — aborting (fail-closed)." }

        $actual = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "SHA-256 mismatch! Expected $expected, got $actual." }
        Write-Host "[MAST Install] Verified SHA-256: $actual"

        $extract = Join-Path $tmp 'extract'
        Expand-Archive -Path $zipPath -DestinationPath $extract -Force
        $nodeExe = Get-ChildItem -Path $extract -Filter 'mass_node.exe' -Recurse | Select-Object -First 1
        if (-not $nodeExe) { throw "mass_node.exe missing from archive." }

        $binDir = $nodeExe.Directory.FullName
        New-Item -ItemType Directory -Force -Path $InstallDir, (Join-Path $InstallDir 'certs') | Out-Null
        Copy-Item -Path (Join-Path $binDir '*') -Destination $InstallDir -Recurse -Force

        $installedExe = Join-Path $InstallDir 'mass_node.exe'
        $caPath = Join-Path $InstallDir 'certs\ca.crt'
        $crtPath = Join-Path $InstallDir 'certs\node.crt'
        $keyPath = Join-Path $InstallDir 'certs\node.key'

        if ($NodeId -notmatch '^[A-Za-z0-9._-]{1,64}$') {
            throw "Invalid NodeId '$NodeId' (allowed: A-Za-z0-9._-, max 64)."
        }
        if ($RelayEndpoint -and $RelayEndpoint -notmatch '^[A-Za-z0-9._:\[\]-]{1,128}$') {
            throw "Invalid RelayEndpoint '$RelayEndpoint'."
        }
        if ($TransportMode -notin @('auto', 'direct', 'tunnel-only')) {
            throw "Invalid TransportMode '$TransportMode'."
        }

        Write-Host "[MAST Install] Enrolling node '$NodeId' via local keygen + PKCS#10 CSR..."
        & $installedExe --node-id $NodeId --ca $caPath --cert $crtPath --key $keyPath --enroll $JoinUri --enroll-only
        if ($LASTEXITCODE -ne 0) { throw "Enrollment failed with exit code $LASTEXITCODE" }

        $argsList = "--node-id `"$NodeId`" --ca `"$caPath`" --cert `"$crtPath`" --key `"$keyPath`""
        if ($TransportMode -ne 'auto') { $argsList += " --transport-mode $TransportMode" }
        if ($RelayEndpoint) { $argsList += " --relay `"$RelayEndpoint`"" }

        $taskName = 'MastOperationMeshNode'
        $action = New-ScheduledTaskAction -Execute $installedExe -Argument $argsList -WorkingDirectory $InstallDir
        $trigger = New-ScheduledTaskTrigger -AtStartup
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
        Start-ScheduledTask -TaskName $taskName
        Write-Host "[MAST Install] Scheduled Task '$taskName' registered and started."
    } finally {
        Remove-Item -Path $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
