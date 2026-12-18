#!/bin/bash
# Package existing Gradle outputs. Release credentials are never passed to Gradle.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="${ANDROID_HOME:?set ANDROID_HOME}/build-tools/35.0.0:$PATH"
. android/release-info.sh
case ${1:-} in
    pilot) input=android/app/build/outputs/apk/pilot/app-pilot.apk ;;
    release) input=android/app/build/outputs/apk/release/app-release-unsigned.apk ;;
    *) echo "Usage: android/package.sh pilot|release" >&2; exit 2 ;;
esac
out="$PWD/build/installers"
mkdir -p "$out"
tmp=$(mktemp -d "$out/.apk.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
apk="$tmp/client.apk"
if [[ $1 == release ]]; then
    [[ ${GITHUB_ACTIONS:-} != true ]] || exit 1
    : "${MP_ANDROID_KEYSTORE:?set MP_ANDROID_KEYSTORE}" "${MP_ANDROID_ALIAS:?set MP_ANDROID_ALIAS}"
    [[ ${MP_ANDROID_CERT_SHA256:-} == "$release_pin" ]] || { echo "Check MP_ANDROID_CERT_SHA256 against the pin" >&2; exit 2; }
    key=$(python3 -c 'from pathlib import Path;import sys;print(Path(sys.argv[1]).resolve(strict=True))' "$MP_ANDROID_KEYSTORE")
    [[ $key != "$PWD/"* && -f $key && $key != */debug.keystore ]] || exit 2
    bash android/verify-apk.sh unsigned "$input"
    apksigner sign --ks "$key" --ks-key-alias "$MP_ANDROID_ALIAS" --out "$apk" "$input"
else
    release_asset="MultiPassport-$release_version-pilot.$release_code-Android-arm64.apk"
    cp "$input" "$apk"
fi
bash android/verify-apk.sh "$1" "$apk"
file="$out/$release_asset"
[[ ! -e "$file" && ! -L "$file" ]] || { echo "APK уже существует · $file" >&2; exit 1; }
mv "$apk" "$file"
printf '%s\n' "$file"
