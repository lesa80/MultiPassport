#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=15.0
export CGO_CFLAGS="-O2 -mmacosx-version-min=15.0" CGO_LDFLAGS="-mmacosx-version-min=15.0"
export GOARCH=arm64
[[ $(uname -m) == arm64 ]] || { echo 'Нужен Mac с Apple Silicon.' >&2; exit 1; }
app="${MP_APP_OUTPUT:-$PWD/build/MultiPassport Client.app}"
contents="$app/Contents"
bin="$contents/MacOS"
mkdir -p "$bin" "$contents/Resources"
. tools/update-repo.sh
if [[ ${MP_MAC_PREVIEW:-} == 1 ]]; then
    [[ -n $repo && -z ${MP_MAC_APP_IDENTITY:-} && -z ${MP_MAC_INSTALLER_IDENTITY:-} ]] ||
        { echo "Preview requires an update repository and no Developer ID identities." >&2; exit 2; }
    update_flags+=" -X main.updateChannel=macos-preview"
fi
go build -ldflags="$update_flags" -buildvcs=false -trimpath -o "$bin/mpclient" ./cmd/mpclient
(cd macclient/capture && go build -buildvcs=false -trimpath -mod=readonly -o "$bin/mpcapture" .)
clang -O2 -Wall -Werror -fobjc-arc -framework Foundation -framework SystemConfiguration macclient/Lease.m -o "$bin/mptun"
clang -O2 -Wall -Werror -fobjc-arc -DMP_SERVICE -framework Foundation -framework SystemConfiguration macclient/Lease.m -o "$bin/mpservice"
swiftc -target arm64-apple-macos15.0 -parse-as-library -O -module-cache-path "$PWD/build/SwiftCache" macclient/Client.swift macclient/Traffic.swift macclient/OutletMonitor.swift macclient/OutletPanel.swift macclient/InvitationScanner.swift macclient/TunnelService.swift macclient/ConnectionState.swift macclient/PanelLauncher.swift macclient/NetworkMonitor.swift macclient/GroupPreferences.swift macclient/TUNController.swift macclient/TUNPreferences.swift macclient/SessionRecords.swift -o "$bin/MultiPassportClient"
swiftc -target arm64-apple-macos15.0 -parse-as-library -O -module-cache-path "$PWD/build/SwiftCache" macclient/PanelLauncher.swift macclient/OpenPanel.swift -o "$bin/mpopen"
if [[ -f "$contents/Resources/open-console.command" ]]; then unlink "$contents/Resources/open-console.command"; fi
mkdir -p build/Client.iconset
swift -module-cache-path "$PWD/build/SwiftCache" macclient/RenderIcon.swift build/Client.iconset
iconutil -c icns build/Client.iconset -o "$contents/Resources/MultiPassport.icns"
cp macclient/assets/client-tray*.svg "$contents/Resources/"
python3 tools/notices.py macOS --output "$contents/Resources/NOTICES.txt"
python3 tools/notices.py macOS --verify "$app"
cat > "$contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleName</key><string>MultiPassport Client</string>
<key>CFBundleIdentifier</key><string>local.multipassport.client2</string>
<key>CFBundleExecutable</key><string>MultiPassportClient</string>
<key>CFBundleIconFile</key><string>MultiPassport.icns</string>
<key>CFBundleShortVersionString</key><string>2.3.0</string>
<key>CFBundleVersion</key><string>50</string>
<key>LSMinimumSystemVersion</key><string>15.0</string>
<key>NSCameraUsageDescription</key><string>Сканирование одноразового QR-кода сервера MultiPassport.</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>NSLocalNetworkUsageDescription</key><string>Соединение с зарегистрированным прокси-сервером MultiPassport в локальной сети.</string>
</dict></plist>
PLIST
sign=(-s -)
if [[ -n ${MP_MAC_APP_IDENTITY:-} ]]; then
    [[ $MP_MAC_APP_IDENTITY == "Developer ID Application: "* ]] || exit 2
    sign=(-s "$MP_MAC_APP_IDENTITY" --timestamp)
fi
for binary in mpclient mpcapture mptun mpopen mpservice; do codesign --options runtime -f "${sign[@]}" "$bin/$binary"; done
codesign --options runtime --entitlements macclient/Camera.entitlements -f "${sign[@]}" "$app"
codesign --verify --strict --deep "$app"
printf '%s\n' "$app"
