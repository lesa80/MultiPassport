#!/usr/bin/env bash
# Run with Bash on macOS/Linux (MinGW cross compiler) or MSYS2 on Windows.
set -euo pipefail
cd "$(dirname "$0")"
out=../build/windows-preview
mkdir -p "$out"
if [[ -n "${WINTUN_ZIP:-}" ]]; then
    python3 wintun.py "$WINTUN_ZIP"
else
    python3 wintun.py
fi
go run ./cmd/icons
export GOOS=windows GOARCH=amd64 CGO_ENABLED=1
export CC="${CC:-x86_64-w64-mingw32-gcc}" CXX="${CXX:-x86_64-w64-mingw32-g++}"
"${WINDRES:-x86_64-w64-mingw32-windres}" app.rc -O coff -o resources_windows_amd64.syso
go vet -tags wintun ./...
go test -tags wintun -c -ldflags="-extldflags=-static" -trimpath -o "$out/desktop.test.exe" .
go build -tags wintun -mod=readonly -trimpath -buildvcs=false -ldflags="-extldflags=-static -H=windowsgui -s -w -X multipassport.local/v2/internal/clientupdate.repository=lesa80/MultiPassport" -o "$out/MultiPassport.exe" .
