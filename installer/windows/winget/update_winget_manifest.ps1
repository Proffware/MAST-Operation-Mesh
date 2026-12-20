param(
    [string]$Tag = '',
    [string]$PackageVersion = '',
    [string]$LocalInstallerExe = '',
    [string]$Repo = 'Proffware/MAST-Operation-Mesh'
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$installerAsset = 'Mast-Operation-Mesh-Installer.exe'

function Convert-TagToPackageVersion {
    param([string]$ReleaseTag)
    if ($ReleaseTag -match '(\d+)\.(\d+)\.(\d+)(?:[-_.]?(rc|beta|alpha)[-_.]?(\d+))?') {
        $base = "$($Matches[1]).$($Matches[2]).$($Matches[3])"
        if ($Matches[4]) { return "$base-$($Matches[4].ToLowerInvariant())$($Matches[5])" }
        return $base
    }
    if ($ReleaseTag -match '(\d+)\.(\d+)(?:[-_.]?(rc|beta|alpha)[-_.]?(\d+))?') {
        $base = "$($Matches[1]).$($Matches[2]).0"
        if ($Matches[3]) { return "$base-$($Matches[3].ToLowerInvariant())$($Matches[4])" }
        return $base
    }
    throw "Could not derive semantic PackageVersion from tag '$ReleaseTag'. Pass -PackageVersion explicitly."
}

if ([string]::IsNullOrWhiteSpace($Tag)) {
    Write-Host "Querying GitHub Releases for latest tag in $Repo..."
    $headers = @{
        'User-Agent' = 'MastOperationMesh-WinGet-Updater/1.0'
        'Accept'     = 'application/vnd.github+json'
    }
    $releases = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=10" -Headers $headers
    $picked = $releases | Where-Object {
        -not $_.draft -and ($_.assets | Where-Object { $_.name -eq $installerAsset })
    } | Select-Object -First 1
    if (-not $picked) {
        throw "No published release containing '$installerAsset' found in $Repo. Pass -Tag explicitly."
    }
    $Tag = $picked.tag_name
}

if ([string]::IsNullOrWhiteSpace($PackageVersion)) {
    $PackageVersion = Convert-TagToPackageVersion -ReleaseTag $Tag
}

$displayVersion = ($PackageVersion -split '-')[0]
$installerUrl = "https://github.com/$Repo/releases/download/$Tag/$installerAsset"
$releaseNotesUrl = "https://github.com/$Repo/releases/tag/$Tag"

if (-not [string]::IsNullOrWhiteSpace($LocalInstallerExe)) {
    if (-not (Test-Path $LocalInstallerExe)) {
        throw "Local installer not found: $LocalInstallerExe"
    }
    $sha256 = (Get-FileHash -Path $LocalInstallerExe -Algorithm SHA256).Hash.ToUpperInvariant()
    Write-Host "Computed SHA-256 from local file: $sha256"
} else {
    $sumsUrl = "https://github.com/$Repo/releases/download/$Tag/SHA256SUMS.txt"
    Write-Host "Downloading checksums from $sumsUrl ..."
    $sumsText = (Invoke-WebRequest -Uri $sumsUrl -UseBasicParsing -Headers @{ 'User-Agent' = 'MastOperationMesh-WinGet-Updater/1.0' }).Content
    $sha256 = $null
    foreach ($line in ($sumsText -split "`r?`n")) {
        if ($line -match "^\s*([0-9a-fA-F]{64})\s+\*?$([regex]::Escape($installerAsset))\s*$") {
            $sha256 = $Matches[1].ToUpperInvariant()
            break
        }
    }
    if (-not $sha256) {
        throw "Entry for '$installerAsset' not found in SHA256SUMS.txt for release '$Tag'."
    }
    Write-Host "Resolved release SHA-256: $sha256"
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

$versionPath = Join-Path $scriptDir 'Proffware.MastOperationMesh.yaml'
$versionYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: Proffware.MastOperationMesh
PackageVersion: $PackageVersion
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
"@
[System.IO.File]::WriteAllText($versionPath, ($versionYaml -replace "`r?`n", "`n") + "`n", $utf8NoBom)

$installerPath = Join-Path $scriptDir 'Proffware.MastOperationMesh.installer.yaml'
$installerYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: Proffware.MastOperationMesh
PackageVersion: $PackageVersion
InstallerType: exe
Scope: machine
UpgradeBehavior: install
InstallerSwitches:
  Silent: --install-master --quiet
  SilentWithProgress: --install-master --quiet
AppsAndFeaturesEntries:
  - DisplayName: Mast Operation Mesh
    Publisher: Proffware
    DisplayVersion: $displayVersion
Installers:
  - Architecture: x64
    InstallerUrl: $installerUrl
    InstallerSha256: $sha256
ManifestType: installer
ManifestVersion: 1.6.0
"@
[System.IO.File]::WriteAllText($installerPath, ($installerYaml -replace "`r?`n", "`n") + "`n", $utf8NoBom)

$localePath = Join-Path $scriptDir 'Proffware.MastOperationMesh.locale.en-US.yaml'
$localeYaml = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: Proffware.MastOperationMesh
PackageVersion: $PackageVersion
PackageLocale: en-US
Publisher: Proffware
PublisherUrl: https://github.com/Proffware
PublisherSupportUrl: https://github.com/Proffware/MAST-Operation-Mesh/issues
PackageName: Mast Operation Mesh
PackageUrl: https://github.com/Proffware/MAST-Operation-Mesh
License: GNU AGPLv3
LicenseUrl: https://github.com/Proffware/MAST-Operation-Mesh/blob/main/LICENSE
ShortDescription: Free, open-source self-hosted RMM, remote desktop, Wake-on-LAN, and local AI orchestration platform.
Description: >-
  Mast Operation Mesh is a lightweight C++20 / SQLite WAL self-hosted remote monitoring
  and management (RMM) platform with zero license keys, zero subscriptions, and zero
  device limits. Includes live telemetry, MJPEG remote desktop, remote console, chunked
  file manager, Wake-on-LAN, patch management, cloud backup, tickets, alerts, mTLS node
  enrollment, unified configuration center, and optional offline local AI orchestration
  (SI Mesh) with llama.cpp, Ollama, and LM Studio.
Moniker: mast-operation-mesh
Tags:
  - rmm
  - remote-desktop
  - wake-on-lan
  - homelab
  - self-hosted
  - monitoring
  - mtls
  - local-ai
  - llama-cpp
  - open-source
ReleaseNotesUrl: $releaseNotesUrl
ManifestType: defaultLocale
ManifestVersion: 1.6.0
"@
[System.IO.File]::WriteAllText($localePath, ($localeYaml -replace "`r?`n", "`n") + "`n", $utf8NoBom)

Write-Host ""
Write-Host "Updated WinGet manifests for Proffware.MastOperationMesh $PackageVersion ($Tag)"
Write-Host "  - $versionPath"
Write-Host "  - $installerPath"
Write-Host "  - $localePath"
Write-Host ""
Write-Host "Next free steps to publish to microsoft/winget-pkgs:"
Write-Host "  1. winget validate --manifest `"$scriptDir`""
Write-Host "  2. wingetcreate submit `"$scriptDir`"  # or open a PR to microsoft/winget-pkgs"
