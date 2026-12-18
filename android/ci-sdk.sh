#!/bin/bash
# GitHub runners provide SDK components, but sdkmanager need not be on PATH.
set -euo pipefail
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}
ndk=27.2.12479018
tools=35.0.0
case ${1:-} in
    build|verify) ;;
    *) echo 'Expected build or verify' >&2; exit 2 ;;
esac
missing=()
if [[ ! -x $sdk/build-tools/$tools/apksigner || ! -x $sdk/build-tools/$tools/zipalign || ! -x $sdk/build-tools/$tools/aapt ]]; then
    missing+=("build-tools;$tools")
fi
if [[ $1 == build ]]; then
    [[ -f $sdk/platforms/android-35/android.jar ]] || missing+=('platforms;android-35')
    [[ -f $sdk/ndk/$ndk/source.properties ]] || missing+=("ndk;$ndk")
fi
if (( ${#missing[@]} )); then
    manager="$sdk/cmdline-tools/latest/bin/sdkmanager"
    if [[ ! -x $manager ]]; then
        manager=$(find "$sdk/cmdline-tools" -path '*/bin/sdkmanager' -type f | sort -V | tail -1)
    fi
    [[ -x $manager ]] || { echo 'Missing Android command line tools' >&2; exit 1; }
    JAVA_HOME="${JAVA_HOME_21_X64:-$JAVA_HOME}" "$manager" --sdk_root="$sdk" "${missing[@]}"
fi
echo "ANDROID_HOME=$sdk" >> "$GITHUB_ENV"
if [[ $1 == build ]]; then echo "ANDROID_NDK_HOME=$sdk/ndk/$ndk" >> "$GITHUB_ENV"; fi
