$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outExe = Join-Path $scriptDir 'Mast-Operation-Mesh-Installer.exe'
$srcCs = Join-Path $scriptDir 'MastOperationMeshInstaller.cs'
$manifest = Join-Path $scriptDir 'app.manifest'

$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) {
    throw "csc.exe (.NET Framework 4.x) not found at $csc"
}

$wpfDir = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\WPF'
$refs = @(
    'System.dll',
    'System.Core.dll',
    'System.IO.Compression.dll',
    'System.IO.Compression.FileSystem.dll',
    'System.Xaml.dll',
    (Join-Path $wpfDir 'PresentationCore.dll'),
    (Join-Path $wpfDir 'PresentationFramework.dll'),
    (Join-Path $wpfDir 'WindowsBase.dll')
)

$args = @(
    '/nologo',
    '/target:winexe',
    '/optimize+',
    '/platform:x64',
    "/win32manifest:$manifest",
    "/out:$outExe"
)
foreach ($r in $refs) { $args += "/reference:$r" }
$args += $srcCs

& $csc @args
if ($LASTEXITCODE -ne 0) { throw "csc.exe failed with exit code $LASTEXITCODE" }

$sha = (Get-FileHash $outExe -Algorithm SHA256).Hash.ToLower()
$sz = (Get-Item $outExe).Length
Write-Output "BUILT $outExe ($sz bytes) SHA256=$sha"
