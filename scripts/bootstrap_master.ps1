# MAST Operation Mesh — Guided <5-minute Master Bootstrap (Windows PowerShell)
param(
    [string]$DataDir = "$env:ProgramData\MAST-Operation-Mesh",
    [string]$SanIps = "127.0.0.1",
    [int]$PortalPort = 6277,
    [int]$WebUiPort = 6280,
    [int]$MtlsPort = 8444,
    [int]$TunnelPort = 0
)

$ErrorActionPreference = 'Stop'
$CertDir = Join-Path $DataDir 'certs'
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue)
if (-not $openssl) {
    throw "openssl.exe not found in PATH. Install OpenSSL 3.x or run Mast-Operation-Mesh-Installer.exe."
}

$caKey = Join-Path $CertDir 'ca.key'
$caCrt = Join-Path $CertDir 'ca.crt'
if (-not (Test-Path $caKey) -or -not (Test-Path $caCrt)) {
    Write-Host "[MAST Bootstrap] Generating fresh ECDSA P-256 Root CA..."
    & $openssl.Source ecparam -name prime256v1 -genkey -noout -out $caKey
    & $openssl.Source req -x509 -new -key $caKey -sha256 -days 1825 `
        -subj "/CN=MAST-Root-CA" `
        -addext "basicConstraints=critical,CA:TRUE" `
        -addext "keyUsage=critical,keyCertSign,cRLSign" `
        -out $caCrt
    icacls $caKey /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
}

$masterKey = Join-Path $CertDir 'master.key'
$masterCrt = Join-Path $CertDir 'master.crt'
if (-not (Test-Path $masterKey) -or -not (Test-Path $masterCrt)) {
    Write-Host "[MAST Bootstrap] Generating Master TLS/mTLS certificate..."
    $sanList = @("DNS:localhost", "DNS:mass-master", "IP:127.0.0.1")
    foreach ($ip in ($SanIps -split ',')) {
        $t = $ip.Trim()
        if ($t -and $t -ne '127.0.0.1') { $sanList += "IP:$t" }
    }
    $extFile = Join-Path $CertDir '.master_ext.cnf'
    @"
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=$($sanList -join ',')
"@ | Set-Content -Path $extFile -Encoding ascii
    $csr = Join-Path $CertDir 'master.csr'
    & $openssl.Source ecparam -name prime256v1 -genkey -noout -out $masterKey
    & $openssl.Source req -new -key $masterKey -subj "/CN=mass-master" -out $csr
    & $openssl.Source x509 -req -in $csr -CA $caCrt -CAkey $caKey -CAcreateserial -out $masterCrt -days 365 -sha256 -extfile $extFile
    Remove-Item $csr, $extFile -Force -ErrorAction SilentlyContinue
    icacls $masterKey /inheritance:r /grant:r "SYSTEM:(F)" "Administrators:(F)" | Out-Null
}

$fpRaw = (& $openssl.Source x509 -in $caCrt -noout -fingerprint -sha256).Split('=')[1]
$fp = ($fpRaw -replace ':', '').ToLowerInvariant()
Write-Host "[MAST Bootstrap] Root CA SHA-256: $fp"
Write-Host "[MAST Bootstrap] Data Dir: $DataDir"
Write-Host "[MAST Bootstrap] Ready to launch mass_master.exe on WebUI :$WebUiPort, Portal :$PortalPort, mTLS :$MtlsPort, Tunnel :$TunnelPort"
