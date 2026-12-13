# Reproducible Windows build script for google转发管理.exe (MIT Open Source)
# Requires Go 1.22+ on Windows (amd64)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDir = Join-Path $root 'src'
$outDir = Join-Path $root 'releases'
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
$outExe = Join-Path $outDir 'google转发管理.exe'

Push-Location $srcDir
try {
  Write-Host '[1/3] Running go vet...' -ForegroundColor Cyan
  go vet ./...
  if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }

  Write-Host '[2/3] Running unit & acceptance tests...' -ForegroundColor Cyan
  go test ./...
  if ($LASTEXITCODE -ne 0) { throw 'go test failed' }

  Write-Host '[3/3] Compiling google转发管理.exe (windows/amd64)...' -ForegroundColor Cyan
  $env:CGO_ENABLED = '0'
  $env:GOOS = 'windows'
  $env:GOARCH = 'amd64'
  go build -trimpath -ldflags='-s -w -H=windowsgui' -o $outExe .
  if ($LASTEXITCODE -ne 0) { throw 'go build failed' }

  $fi = Get-Item $outExe
  Write-Host ("Done! Built: {0} ({1:N0} bytes)" -f $fi.FullName, $fi.Length) -ForegroundColor Green
} finally {
  Pop-Location
}
