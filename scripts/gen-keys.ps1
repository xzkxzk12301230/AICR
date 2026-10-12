# ===========================================
# AICR Ed25519 Key Pair Generation Script
# Uses OpenSSL 3.x to generate Ed25519 keys
# Converts to base64 format for AICR License system
# ===========================================

param(
    [string]$OutputDir = ".\renew\keys"
)

$ErrorActionPreference = "Stop"

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  AICR Ed25519 Key Pair Generation" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# Create output directory
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$TempDir = Join-Path $env:TEMP "aicr-keygen-$(Get-Random)"
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    # ---- 1. Generate Ed25519 key pair with OpenSSL ----
    Write-Host "`n[1/4] Generating Ed25519 key pair with OpenSSL..." -ForegroundColor Yellow

    $PrivKeyFile = Join-Path $TempDir "private.pem"
    $PubKeyFile = Join-Path $TempDir "public.pem"

    openssl genpkey -algorithm Ed25519 -out $PrivKeyFile 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL genpkey failed"
    }

    openssl pkey -in $PrivKeyFile -pubout -out $PubKeyFile 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL pkey export failed"
    }

    Write-Host "  Private key: $PrivKeyFile" -ForegroundColor Gray
    Write-Host "  Public key:  $PubKeyFile" -ForegroundColor Gray

    # ---- 2. Extract raw key bytes and convert to base64 ----
    Write-Host "`n[2/4] Extracting raw key bytes..." -ForegroundColor Yellow

    $PrivDerFile = Join-Path $TempDir "private.der"
    openssl pkey -in $PrivKeyFile -outform DER -out $PrivDerFile 2>$null

    $PubDerFile = Join-Path $TempDir "public.der"
    openssl pkey -in $PubKeyFile -pubin -outform DER -out $PubDerFile 2>$null

    $privDer = [System.IO.File]::ReadAllBytes($PrivDerFile)
    $pubDer = [System.IO.File]::ReadAllBytes($PubDerFile)

    # Ed25519 PKCS8 DER format:
    #   Private key seed is the last 32 bytes of DER
    #   Public key is the last 32 bytes of DER
    # Go ed25519.PrivateKey is 64 bytes: 32-byte seed + 32-byte public key
    $privSeed = $privDer[-32..-1]
    $pubKeyBytes = $pubDer[-32..-1]
    $privKeyBytes = New-Object byte[] 64
    [Array]::Copy($privSeed, 0, $privKeyBytes, 0, 32)
    [Array]::Copy($pubKeyBytes, 0, $privKeyBytes, 32, 32)

    $privKeyB64 = [Convert]::ToBase64String($privKeyBytes)
    $pubKeyB64 = [Convert]::ToBase64String($pubKeyBytes)

    Write-Host "  Private key (base64): $($privKeyB64.Substring(0,16))..." -ForegroundColor Gray
    Write-Host "  Public key (base64):  $($pubKeyB64.Substring(0,16))..." -ForegroundColor Gray

    # ---- 3. Save key files ----
    Write-Host "`n[3/4] Saving key files..." -ForegroundColor Yellow

    $keyPair = @{
        private_key = $privKeyB64
        public_key  = $pubKeyB64
        generated   = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        algorithm   = "Ed25519"
    }
    $keyPairJson = $keyPair | ConvertTo-Json -Depth 3
    $keyPairFile = Join-Path $OutputDir "license_keys.json"
    $keyPairJson | Out-File -FilePath $keyPairFile -Encoding UTF8 -NoNewline

    $pubKeyFile2 = Join-Path $OutputDir "license_public_key.txt"
    $pubKeyB64 | Out-File -FilePath $pubKeyFile2 -Encoding ASCII -NoNewline

    Copy-Item $PrivKeyFile (Join-Path $OutputDir "private.pem")
    Copy-Item $PubKeyFile (Join-Path $OutputDir "public.pem")

    icacls $keyPairFile /inheritance:r /grant:r "$($env:USERNAME):(R,W)" 2>$null | Out-Null

    # ---- 4. Generate .env config snippet ----
    Write-Host "`n[4/4] Generating configuration..." -ForegroundColor Yellow

    $envSnippet = @"
# ---- License Configuration (auto-generated) ----
# Public key: embedded in backend for License signature verification
LICENSE_PUBLIC_KEY=$pubKeyB64
# License file path
LICENSE_FILE=./license.lic
# Strict mode: refuse to start without License (set true for production)
LICENSE_STRICT_MODE=false
"@

    $envFile = Join-Path $OutputDir "license_env.txt"
    $envSnippet | Out-File -FilePath $envFile -Encoding UTF8

    # ---- Output results ----
    Write-Host "`n========================================" -ForegroundColor Green
    Write-Host "  Key Pair Generated Successfully!" -ForegroundColor Green
    Write-Host "========================================" -ForegroundColor Green

    Write-Host "`nGenerated files:" -ForegroundColor White
    Write-Host "  $keyPairFile        - Key pair JSON (PRIVATE+PUBLIC, keep safe!)" -ForegroundColor Yellow
    Write-Host "  $pubKeyFile2 - Public key text (embed in backend)" -ForegroundColor White
    Write-Host "  $(Join-Path $OutputDir 'private.pem')           - Private key PEM backup" -ForegroundColor White
    Write-Host "  $(Join-Path $OutputDir 'public.pem')            - Public key PEM backup" -ForegroundColor White
    Write-Host "  $envFile       - .env config snippet" -ForegroundColor White

    Write-Host "`nPublic Key (set this to LICENSE_PUBLIC_KEY in .env):" -ForegroundColor Cyan
    Write-Host $pubKeyB64 -ForegroundColor White

    Write-Host "`nNext steps:" -ForegroundColor Magenta
    Write-Host "  1. Configure public key in backend .env: LICENSE_PUBLIC_KEY" -ForegroundColor White
    Write-Host "  2. Backup keys/license_keys.json securely (contains private key for signing)" -ForegroundColor White
    Write-Host "  3. Use license-gen tool to issue License files" -ForegroundColor White
    Write-Host "  4. Place License file in backend, start service" -ForegroundColor White

    Write-Host "`n[WARNING] Security notice:" -ForegroundColor Red
    Write-Host "  - license_keys.json contains the PRIVATE KEY, NEVER leak or commit to Git!" -ForegroundColor Red
    Write-Host "  - Private key leak means anyone can forge Licenses!" -ForegroundColor Red

}
finally {
    Remove-Item $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
