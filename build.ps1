# Background Guard — portable Windows build (PowerShell)
# Prereqs: Go, and rsrc (go install github.com/akavel/rsrc@latest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    throw "Go is required: https://go.dev/dl/"
}
if (-not (Get-Command rsrc -ErrorAction SilentlyContinue)) {
    throw "rsrc is required: go install github.com/akavel/rsrc@latest"
}

go test ./...
rsrc -ico backgroundguard.ico -manifest app.manifest -arch amd64 -o rsrc_windows_amd64.syso
$env:GOOS = "windows"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-H windowsgui -s -w" -o BackgroundGuard.exe .
Write-Host "Built BackgroundGuard.exe"
Get-FileHash BackgroundGuard.exe -Algorithm SHA256
