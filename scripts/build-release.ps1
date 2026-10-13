# AICR release builder (Windows PowerShell)
param(
    [Parameter(Mandatory=$true)][string]$Version,
    [string]$OutputDir = ".\release",
    [switch]$UseGarble = $true,
    [switch]$CrossCompile = $true
)
$ErrorActionPreference = "Stop"
$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if (-not [IO.Path]::IsPathRooted($OutputDir)) { $OutputDir = Join-Path $ProjectRoot $OutputDir }
$OutputDir = [IO.Path]::GetFullPath($OutputDir)
$ReleaseDir = Join-Path $OutputDir "aicr-$Version"
$BuildTime = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
New-Item -ItemType Directory -Force -Path (Join-Path $ReleaseDir "bin"), (Join-Path $ReleaseDir "config") | Out-Null

if ($UseGarble) {
    go install mvdan.cc/garble@latest
    if ($LASTEXITCODE -ne 0) { $UseGarble = $false }
}
$LdFlags = "-s -w -X main.Version=$Version -X main.BuildTime=$BuildTime"
$Targets = @(
    @{ GOOS="linux"; GOARCH="amd64"; Suffix="linux-amd64" },
    @{ GOOS="linux"; GOARCH="arm64"; Suffix="linux-arm64" },
    @{ GOOS="windows"; GOARCH="amd64"; Suffix="windows-amd64.exe" }
)
if (-not $CrossCompile) { $Targets = @(@{ GOOS=$env:GOOS; GOARCH=$env:GOARCH; Suffix="current" }) }
Push-Location (Join-Path $ProjectRoot "backend")
try {
    foreach ($target in $Targets) {
        $env:GOOS=$target.GOOS; $env:GOARCH=$target.GOARCH
        $output = Join-Path $ReleaseDir "bin\aicr-server-$($target.Suffix)"
        if ($UseGarble) { garble build -buildvcs=false -ldflags=$LdFlags -o $output ./cmd/server }
        else { go build -buildvcs=false -ldflags=$LdFlags -o $output ./cmd/server }
        if ($LASTEXITCODE -ne 0) { throw "Backend build failed for $($target.Suffix)" }
    }
} finally { Pop-Location; $env:GOOS=""; $env:GOARCH="" }

# CI client (no secrets or server code inside; built without garble so users can verify it).
$CliTargets = @(
    @{ GOOS="linux"; GOARCH="amd64"; Suffix="linux-amd64" },
    @{ GOOS="linux"; GOARCH="arm64"; Suffix="linux-arm64" },
    @{ GOOS="darwin"; GOARCH="arm64"; Suffix="darwin-arm64" },
    @{ GOOS="windows"; GOARCH="amd64"; Suffix="windows-amd64.exe" }
)
Push-Location (Join-Path $ProjectRoot "backend")
try {
    foreach ($target in $CliTargets) {
        $env:GOOS=$target.GOOS; $env:GOARCH=$target.GOARCH; $env:CGO_ENABLED="0"
        go build -buildvcs=false -ldflags="-s -w" -o (Join-Path $ReleaseDir "bin\aicr-$($target.Suffix)") ./cmd/aicr
        if ($LASTEXITCODE -ne 0) { throw "CLI build failed for $($target.Suffix)" }
    }
} finally { Pop-Location; $env:GOOS=""; $env:GOARCH=""; $env:CGO_ENABLED="" }

$LicenseTargets = @(
    @{ GOOS="linux"; GOARCH="amd64"; Suffix="linux-amd64" },
    @{ GOOS="windows"; GOARCH="amd64"; Suffix="windows-amd64.exe" }
)
Push-Location (Join-Path $ProjectRoot "license-gen")
try {
    foreach ($target in $LicenseTargets) {
        $env:GOOS=$target.GOOS; $env:GOARCH=$target.GOARCH
        $output = Join-Path $ReleaseDir "bin\license-gen-$($target.Suffix)"
        if ($UseGarble) { garble build -buildvcs=false -ldflags="-s -w" -o $output ./cmd/licensegen }
        else { go build -buildvcs=false -ldflags="-s -w" -o $output ./cmd/licensegen }
        if ($LASTEXITCODE -ne 0) { throw "License generator build failed for $($target.Suffix)" }
    }
} finally { Pop-Location; $env:GOOS=""; $env:GOARCH="" }

Push-Location (Join-Path $ProjectRoot "frontend")
try {
    npm ci --registry=https://registry.npmmirror.com
    if ($LASTEXITCODE -ne 0) { npm install }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
    Copy-Item -LiteralPath "dist" -Destination (Join-Path $ReleaseDir "frontend-dist") -Recurse -Force
} finally { Pop-Location }

Copy-Item -LiteralPath (Join-Path $ProjectRoot ".env.example") -Destination (Join-Path $ReleaseDir "config\.env.example") -Force
Copy-Item -LiteralPath (Join-Path $ProjectRoot "docker-compose.yml") -Destination $ReleaseDir -Force
Copy-Item -LiteralPath (Join-Path $ProjectRoot "deploy") -Destination $ReleaseDir -Recurse -Force
$ZipPath = Join-Path $OutputDir "aicr-$Version.zip"
if (Test-Path -LiteralPath $ZipPath) { Remove-Item -LiteralPath $ZipPath -Force }
Compress-Archive -Path (Join-Path $ReleaseDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal
$Hash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash
"$Hash  $(Split-Path $ZipPath -Leaf)" | Out-File -LiteralPath "$ZipPath.sha256" -Encoding ascii
Write-Host "Release: $ReleaseDir"
Write-Host "Zip: $ZipPath"