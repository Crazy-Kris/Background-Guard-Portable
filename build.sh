#!/bin/bash
# Background Guard — portable Windows build (cross-compile from Linux/macOS)
# Prereqs: Go, and rsrc (go install github.com/akavel/rsrc@latest)
set -e
cd "$(dirname "$0")"

# Use a local toolchain if present (maintainer's VM), otherwise system Go.
if [ -d "$HOME/workspace/tools/go/bin" ]; then
  export PATH="$HOME/workspace/tools/go/bin:$HOME/workspace/tools/gopath/bin:$PATH"
  export GOPATH="${GOPATH:-$HOME/workspace/tools/gopath}"
  export GOCACHE="${GOCACHE:-$HOME/workspace/tools/gocache}"
  export GOPROXY="${GOPROXY:-off}"
fi

command -v go >/dev/null || { echo "Go is required: https://go.dev/dl/"; exit 1; }
command -v rsrc >/dev/null || { echo "rsrc is required: go install github.com/akavel/rsrc@latest"; exit 1; }

go test ./...
rsrc -ico backgroundguard.ico -manifest app.manifest -arch amd64 -o rsrc_windows_amd64.syso
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-H windowsgui -s -w" -o BackgroundGuard.exe .
echo "Built BackgroundGuard.exe"
ls -la BackgroundGuard.exe
sha256sum BackgroundGuard.exe 2>/dev/null || shasum -a 256 BackgroundGuard.exe
