# MAST Operation Mesh — Fail-Closed Release Verifier (Windows PowerShell)
param(
    [Parameter(Mandatory = $true)][string]$Sums,
    [Parameter(Mandatory = $true)][string]$Sig,
    [Parameter(Mandatory = $true)][string]$PubKey,
    [string]$Dir = '.'
)

$ErrorActionPreference = 'Stop'
foreach ($p in @($Sums, $Sig, $PubKey)) {
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        throw "Required verification file missing: $p (fail-closed)"
    }
}

$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if (-not $openssl) {
    throw "openssl.exe is required for Ed25519 signature verification."
}

Write-Host "[MAST Verify] Checking Ed25519 signature on $Sums..."
& $openssl.Source pkeyutl -verify -pubin -inkey $PubKey -rawin -in $Sums -sigfile $Sig
if ($LASTEXITCODE -ne 0) {
    throw "Ed25519 signature verification FAILED (fail-closed)."
}
Write-Host "[MAST Verify] Ed25519 signature VALID."

$checked = 0
foreach ($line in (Get-Content -LiteralPath $Sums)) {
    $t = $line.Trim()
    if (-not $t) { continue }
    if ($t -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
        throw "Malformed line in SHA256SUMS: $t"
    }
    $expected = $Matches[1].ToLowerInvariant()
    $name = $Matches[2].Trim()
    if ($name -match '[/\\]|\.\.') {
        throw "Unsafe filename in SHA256SUMS: $name"
    }
    $target = Join-Path $Dir $name
    if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
        throw "Missing artifact listed in SHA256SUMS: $target"
    }
    $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch for ${name}: expected $expected, got $actual"
    }
    $checked++
}

if ($checked -eq 0) {
    throw "SHA256SUMS.txt contained 0 verifiable entries."
}
Write-Host "[MAST Verify] ALL $checked artifact(s) passed Ed25519 + SHA-256 verification."
