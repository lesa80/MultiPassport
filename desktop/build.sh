#!/usr/bin/env bash
# Run with Bash on macOS/Linux (MinGW cross compiler) or MSYS2 on Windows.
set -euo pipefail
cd "$(dirname "$0")"
out=../build/windows-preview
mkdir -p "$out"
go run ./cmd/icons
export GOOS=windows GOARCH=amd64 CGO_ENABLED=1
export CC="${CC:-x86_64-w64-mingw32-gcc}" CXX="${CXX:-x86_64-w64-mingw32-g++}"
"${WINDRES:-x86_64-w64-mingw32-windres}" app.rc -O coff -o resources_windows_amd64.syso
go vet ./...
go test -c -trimpath -o "$out/desktop.test.exe" .
go build -mod=readonly -trimpath -buildvcs=false -ldflags="-H=windowsgui -s -w" -o "$out/MultiPassport.exe" .
