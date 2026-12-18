#!/bin/bash
# Build a locally verified macOS transport and an offline Linux/amd64 update.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
mkdir -p build
stage=$(mktemp -d "$PWD/build/update.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage"/{cmd/server,internal/exits,deploy}
npm --prefix web run build
go build -trimpath -o "$stage/mp-ssh" ./cmd/mpclient
mv "$stage/mp-ssh" build/mp-ssh
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
go build -trimpath -o "$stage/server" ./cmd/server
python3 tools/notices.py Linux --verify "$stage/server"
go test -c -o "$stage/cmd/server/server.test" ./cmd/server
go test -c -o "$stage/internal/exits/exits.test" ./internal/exits
cp deploy/server.example.json deploy/vpn.example.json "$stage/deploy/"
cp deploy/update_server.py "$stage/"
shasum -a 256 cmd/server/static/app.js | cut -d' ' -f1 >"$stage/web.sha"
cp build/bin/NOTICES.txt "$stage/"
COPYFILE_DISABLE=1 tar --format ustar -czf "$stage/update.tar.gz" -C "$stage" server web.sha update_server.py cmd internal deploy NOTICES.txt
mv "$stage/update.tar.gz" build/remote-update.tar.gz
echo 'Сборка готова. Проверка на сервере — ./update-server.sh'
