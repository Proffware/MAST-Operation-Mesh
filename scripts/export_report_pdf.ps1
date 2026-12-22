# MAST Operation Mesh — Companion HTML-to-PDF Report Exporter (Windows PowerShell)
param(
    [Parameter(Mandatory = $true)][string]$InputHtml,
    [Parameter(Mandatory = $true)][string]$OutputPdf
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $InputHtml -PathType Leaf)) {
    throw "Input HTML report not found: $InputHtml"
}

$candidates = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
)
$browser = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $browser) {
    throw "No local Edge/Chrome executable found for headless HTML-to-PDF export."
}

$absIn = (Resolve-Path -LiteralPath $InputHtml).Path
$absOut = [IO.Path]::GetFullPath($OutputPdf)
$uri = "file:///" + ($absIn -replace '\\', '/')
& $browser --headless --disable-gpu --no-pdf-header-footer "--print-to-pdf=$absOut" $uri
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $absOut)) {
    throw "Headless browser failed to export PDF (exit $LASTEXITCODE)."
}
Write-Host "[MAST Report] PDF exported to $absOut"
