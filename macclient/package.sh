#!/bin/bash
# Make a script-only Installer package. Use the same verified installation and rollback as the CLI.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
mode=local
if [[ ${MP_MAC_PREVIEW:-} == 1 ]]; then mode=preview; fi
sign=()
if [[ -n ${MP_MAC_INSTALLER_IDENTITY:-} || -n ${MP_MAC_APP_IDENTITY:-} ]]; then
    [[ ${MP_MAC_APP_IDENTITY:-} == 'Developer ID Application: '* &&
       ${MP_MAC_INSTALLER_IDENTITY:-} == 'Developer ID Installer: '* ]] ||
        { echo "Для подписи укажите оба сертификата Developer ID." >&2; exit 2; }
    mode=signed
    sign=(--sign "$MP_MAC_INSTALLER_IDENTITY" --timestamp)
fi
out="$PWD/build/installers"
mkdir -p "$out"
tmp=$(mktemp -d "$PWD/build/.pkg.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/scripts"
app="$tmp/scripts/Client.app"
MP_APP_OUTPUT="$app" ./macclient/build.sh
find "$app" -type d -exec chmod 755 {} +
find "$app" -type f -exec chmod 644 {} +
chmod 755 "$app/Contents/MacOS/"*
plist="$app/Contents/Info.plist"
version=$(plutil -extract CFBundleShortVersionString raw "$plist")
build=$(plutil -extract CFBundleVersion raw "$plist")
file="$out/MultiPassport-$version-$build-macOS-arm64-$mode.pkg"
[[ ! -e "$file" && ! -L "$file" ]] || { echo "Пакет уже существует · $file" >&2; exit 1; }
signature() { codesign -dvvv "$1" 2>&1 | awk -F= '/^CDHash=/{print $2}'; }
client=$(signature "$app")
service=$(signature "$app/Contents/MacOS/mpservice")
[[ $client =~ ^[a-f0-9]{40}$ && $service =~ ^[a-f0-9]{40}$ ]]
for binary in "$app/Contents/MacOS/"*; do
    [[ $(lipo -archs "$binary") == arm64 ]]
    minimum=$(otool -l "$binary" | awk '/LC_BUILD_VERSION/{a=1} a && $1=="minos"{print $2; a=0}')
    [[ -n "$minimum" && ${minimum%%.*} -le 15 ]] || { echo "Unexpected deployment target $binary $minimum" >&2; exit 1; }
done
cp macclient/install-system.sh "$tmp/scripts/install-system.sh"
sed -e "s/@CLIENT@/$client/g" -e "s/@SERVICE@/$service/g" macclient/postinstall.in > "$tmp/scripts/postinstall"
chmod 755 "$tmp/scripts/postinstall"
bash -n "$tmp/scripts/postinstall"
pkgbuild --identifier local.multipassport.client2.installer --version "$version.$build" \
    --nopayload --scripts "$tmp/scripts" ${sign[@]+"${sign[@]}"} "$tmp/client.pkg"
pkgutil --expand-full "$tmp/client.pkg" "$tmp/check"
scripts="$tmp/check/Scripts"
cmp "$tmp/scripts/postinstall" "$scripts/postinstall"
cmp macclient/install-system.sh "$scripts/install-system.sh"
[[ -x "$scripts/postinstall" && $(signature "$scripts/Client.app") == "$client" &&
   $(signature "$scripts/Client.app/Contents/MacOS/mpservice") == "$service" ]]
# Reject private-only app bundles before distributing a root-owned install.
[[ -z $(find "$scripts/Client.app" -type d ! -perm -005 -print -quit) &&
   -z $(find "$scripts/Client.app" -type f ! -perm -004 -print -quit) &&
   -z $(find "$scripts/Client.app/Contents/MacOS" -type f ! -perm -005 -print -quit) ]] ||
    { echo "Обычному пользователю недоступны файлы приложения." >&2; exit 1; }
codesign --verify --strict --deep "$scripts/Client.app"
python3 -B tools/check_client.py "$scripts/Client.app"
python3 tools/notices.py macOS --verify "$scripts/Client.app"
if [[ $mode == signed ]]; then
    pkgutil --check-signature "$tmp/client.pkg"
fi
mv "$tmp/client.pkg" "$file"
echo "$file"
