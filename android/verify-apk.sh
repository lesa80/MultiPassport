#!/bin/bash
# Shared checks for local packaging, the unprivileged build and the isolated signer.
set -euo pipefail
cd "$(dirname "$0")/.."
. android/release-info.sh
export PATH="${ANDROID_HOME:?set ANDROID_HOME}/build-tools/35.0.0:$PATH"
mode=${1:?pilot, unsigned or release}
apk=${2:?missing APK}
[[ -f $apk && ! -L $apk ]] || exit 1
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
zipalign -c -P 16 4 "$apk"
aapt dump badging "$apk" > "$tmp/info"
version=$release_version
if [[ $mode == pilot ]]; then version="$version-pilot.$release_code"; fi
expected="package: name='local.multipassport.android' versionCode='$release_code' versionName='$version'"
[[ $(head -n1 "$tmp/info") == "$expected "* ]] || { echo "Expected $expected" >&2; exit 1; }
grep -Fxq "sdkVersion:'29'" "$tmp/info"
grep -Fxq "targetSdkVersion:'35'" "$tmp/info"
grep -Fxq "native-code: 'arm64-v8a'" "$tmp/info"
if grep -Eq '^application-(debuggable|testOnly)' "$tmp/info"; then exit 1; fi
case "$mode" in
    unsigned)
        python3 -B tools/check_client.py --unsigned "$apk"
        if apksigner verify "$apk" >/dev/null 2>&1; then
            echo 'Expected unsigned APK' >&2; exit 1
        fi
        ;;
    pilot|release)
        apksigner verify --verbose --print-certs "$apk" > "$tmp/cert"
        grep -Fxq 'Number of signers: 1' "$tmp/cert"
        fingerprint=$(awk '/^Signer #1 certificate SHA-256 digest:/ {print $NF}' "$tmp/cert")
        [[ $fingerprint =~ ^[0-9a-f]{64}$ ]]
        if [[ $mode == release ]]; then
            [[ $fingerprint == "$release_pin" ]] || { echo 'Unexpected certificate' >&2; exit 1; }
            if grep -Fq 'CN=Android Debug' "$tmp/cert"; then exit 1; fi
        fi
        python3 -B tools/check_client.py "$apk"
        echo "SHA-256 сертификата · $fingerprint"
        ;;
    *) exit 2 ;;
esac
python3 -B tools/notices.py Android --verify "$apk"
