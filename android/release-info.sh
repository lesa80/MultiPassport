# Sourced from the repository root. Read literal metadata without executing Gradle.
release_version=$(sed -nE "s/^[[:space:]]*versionName +'([0-9.]+)'[[:space:]]*$/\1/p" android/app/build.gradle)
release_code=$(sed -nE 's/^[[:space:]]*versionCode +([0-9]+)[[:space:]]*$/\1/p' android/app/build.gradle)
[[ $release_version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $release_code =~ ^[1-9][0-9]{0,9}$ &&
   $release_code -le 2100000000 ]] || { echo 'Invalid Android version' >&2; exit 1; }
release_tag="android-v$release_version-$release_code"
release_asset="MultiPassport-$release_version-$release_code-Android-arm64.apk"
release_pin=$(cat android/release-cert.sha256)
[[ $release_pin =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid certificate pin' >&2; exit 1; }

require_android_tag() {
    [[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_PROTECTED:-} == true &&
       ${GITHUB_REF_NAME:-} == "$release_tag" ]] || { echo "Expected protected tag $release_tag" >&2; exit 1; }
}

check_unsigned_digest() {
    [[ -f $1 && ! -L $1 && ${MP_ANDROID_UNSIGNED_SHA256:-} =~ ^[0-9a-f]{64}$ &&
       $(shasum -a 256 < "$1" | cut -d' ' -f1) == "$MP_ANDROID_UNSIGNED_SHA256" ]] ||
        { echo 'Unexpected unsigned APK digest' >&2; exit 1; }
}
