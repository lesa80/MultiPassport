#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
. tools/update-repo.sh
mkdir -p android/app/libs
# gomobile records absolute replace paths in Go module metadata even with -trimpath.
# Build the local modules in a neutral directory without the user's account or checkout.
stage=$(mktemp -d /tmp/multipassport-bind.XXXXXXXX)
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/android" "$stage/macclient"
cp -R go.mod internal "$stage/"
cp -R android/mobile "$stage/android/"
cp -R macclient/capture "$stage/macclient/"
# Align ELF segments for Android devices with 16 KiB pages, including NDK r27.
(
    cd "$stage/android/mobile"
    gomobile bind -trimpath -ldflags="$update_flags -s -w -extldflags=-Wl,-z,max-page-size=16384,-z,common-page-size=16384" \
        -target="${MP_ABI:-android/arm64}" -androidapi 29 -o "$stage/mobile.aar" .
)
cp "$stage/mobile.aar" android/app/libs/mobile.aar
