#!/bin/bash
# CI only. The encrypted PKCS#12 and password enter only this step.
set +x
set -euo pipefail
umask 077
export -n encoded password
encoded=${MP_ANDROID_KEYSTORE_BASE64:?missing PKCS#12}
password=${MP_ANDROID_KEYSTORE_PASSWORD:?missing password}
unset MP_ANDROID_KEYSTORE_BASE64 MP_ANDROID_KEYSTORE_PASSWORD
[[ $encoded =~ ^[A-Za-z0-9+/]+=*$ && $password != *$'\n'* && $password != *$'\r'* ]] ||
    { echo 'Expected single-line Base64 and password' >&2; exit 1; }
cd "$(dirname "$0")/.."
. android/release-info.sh
require_android_tag
input=build/unsigned/app-release-unsigned.apk
check_unsigned_digest "$input"
out=build/android-release
[[ ! -e $out && ! -L $out ]] || { echo 'Output already exists' >&2; exit 1; }

# Decode only into pipes. Verify the leaf certificate before invoking the signer.
keystore() { printf '%s' "$encoded" | openssl base64 -d -A; }
fingerprint=$(printf '%s\n' "$password" |
    openssl pkcs12 -nokeys -clcerts -passin stdin -in /dev/fd/3 3< <(keystore) |
    openssl x509 -outform DER | shasum -a 256 | cut -d' ' -f1)
[[ $fingerprint == "$release_pin" ]] || { echo 'Wrong Android signing key' >&2; exit 1; }
tmp=$(mktemp -d build/.sign.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
printf '%s\n' "$password" | "${ANDROID_HOME:?}/build-tools/35.0.0/apksigner" sign \
    --ks /dev/fd/3 --ks-type PKCS12 --ks-key-alias multipassport-android --ks-pass stdin \
    --v4-signing-enabled false --out "$tmp/$release_asset" "$input" 3< <(keystore)
unset encoded password
bash android/verify-apk.sh release "$tmp/$release_asset"
(cd "$tmp" && shasum -a 256 "$release_asset" > SHA256SUMS)
mv "$tmp" "$out"
