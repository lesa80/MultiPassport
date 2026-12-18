#!/bin/bash
# Offline rehearsal with a disposable PKCS#12. Does not install the APK or change the production pin.
set +x
set -euo pipefail
umask 077
unset GH_TOKEN GITHUB_TOKEN MP_ANDROID_KEYSTORE_BASE64 MP_ANDROID_KEYSTORE_PASSWORD
cd "$(dirname "$0")/.."
. android/release-info.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
repo="$tmp/repo"
mkdir -p "$repo"/{android/app,tools,build/unsigned,web,macclient/capture,android/mobile} "$tmp/bin"
cp android/{check-signing-input,sign-release,verify-apk,release-info}.sh "$repo/android/"
cp android/app/build.gradle "$repo/android/app/"
cp tools/{notices,check_client}.py "$repo/tools/"
cp -R licenses LICENSE BRANDING.md go.mod "$repo/"
cp web/package-lock.json "$repo/web/"
cp android/mobile/go.mod "$repo/android/mobile/"
cp macclient/capture/go.mod "$repo/macclient/capture/"
input=build/unsigned/app-release-unsigned.apk
cp android/app/build/outputs/apk/release/app-release-unsigned.apk "$repo/$input"
cat > "$tmp/bin/git" <<'MOCK'
#!/bin/bash
[[ $* == 'rev-parse HEAD' ]] || exit 2
echo test-build
MOCK
cat > "$tmp/bin/gh" <<'MOCK'
#!/bin/bash
[[ $* == "api repos/sample/server/commits/tags/$GITHUB_REF_NAME --jq .sha" ]] || exit 2
echo "$TEST_REMOTE"
MOCK
chmod +x "$tmp/bin/"{git,gh}
export PATH="$tmp/bin:$PATH" TEST_REMOTE=test-build
[[ $(command -v gh) == "$tmp/bin/gh" && $(command -v git) == "$tmp/bin/git" ]]
export GITHUB_ACTIONS=true GITHUB_REF_TYPE=tag GITHUB_REF_PROTECTED=true
export GITHUB_REPOSITORY=sample/server GITHUB_REF_NAME="$release_tag" GITHUB_SHA=test-build
cd "$repo"
pw=$(openssl rand -hex 32)
printf '%s\n' "$pw" | keytool -genkeypair -alias multipassport-android -keyalg RSA -keysize 4096 \
    -sigalg SHA256withRSA -validity 7 -dname 'CN=Disposable Android signing test' \
    -keystore "$tmp/test.p12" -storetype PKCS12 -storepass:file /dev/stdin -noprompt
printf '%s\n' "$pw" | keytool -exportcert -alias multipassport-android -keystore "$tmp/test.p12" \
    -storepass:file /dev/stdin | shasum -a 256 | cut -d' ' -f1 > android/release-cert.sha256
[[ $(cat android/release-cert.sha256) != "$release_pin" ]]
MP_ANDROID_UNSIGNED_SHA256=$(shasum -a 256 "$input" | cut -d' ' -f1)
export MP_ANDROID_UNSIGNED_SHA256
expect_failure() {
    if "$@" >/dev/null 2>&1; then echo "Unexpected success in $2" >&2; exit 1; fi
}

check=(bash android/check-signing-input.sh)
GITHUB_REF_TYPE=branch expect_failure "${check[@]}"
GITHUB_REF_PROTECTED=false expect_failure "${check[@]}"
GITHUB_REF_NAME="$release_tag-1" expect_failure "${check[@]}"
TEST_REMOTE=moved expect_failure "${check[@]}"
MP_ANDROID_UNSIGNED_SHA256= expect_failure "${check[@]}"
"${check[@]}"
out=build/android-release
(
    MP_ANDROID_KEYSTORE_BASE64=$(openssl base64 -A -in "$tmp/test.p12")
    export MP_ANDROID_KEYSTORE_BASE64 MP_ANDROID_KEYSTORE_PASSWORD="$pw"
    sign=(bash android/sign-release.sh)
    GITHUB_REF_PROTECTED=false expect_failure "${sign[@]}"
    MP_ANDROID_KEYSTORE_BASE64= expect_failure "${sign[@]}"
    MP_ANDROID_KEYSTORE_PASSWORD= expect_failure "${sign[@]}"
    MP_ANDROID_KEYSTORE_BASE64='not-base64' expect_failure "${sign[@]}"
    MP_ANDROID_KEYSTORE_PASSWORD=invalid expect_failure "${sign[@]}"
    mv android/release-cert.sha256 "$tmp/pin"
    echo "$release_pin" > android/release-cert.sha256
    expect_failure "${sign[@]}"
    mv "$tmp/pin" android/release-cert.sha256
    cp "$input" "$tmp/original"
    echo modified >> "$input"
    expect_failure "${sign[@]}"
    mv "$tmp/original" "$input"
    GITHUB_REF_NAME=android-v0.0.0-1 expect_failure "${sign[@]}"
    [[ ! -e $out ]]
    "${sign[@]}" > "$tmp/output" 2>&1 || { echo 'Test signing failed' >&2; exit 1; }
    log=$(cat "$tmp/output")
    [[ $log != *"$pw"* && $log != *"$MP_ANDROID_KEYSTORE_BASE64"* ]]
    expect_failure "${sign[@]}"
)
(cd "$out" && shasum -a 256 -c SHA256SUMS)
apk="$out/$release_asset"
bash android/verify-apk.sh release "$apk"
expect_failure bash android/verify-apk.sh unsigned "$apk"
# Mutate the disposable certificate inside the signing block, leaving ZIP entries intact.
python3 - "$apk" <<'PYTEST'
from pathlib import Path
import sys

path = Path(sys.argv[1])
data = path.read_bytes()
name = b"Disposable Android signing test"
assert name in data
path.write_bytes(data.replace(name, name.swapcase()))
PYTEST
expect_failure bash android/verify-apk.sh unsigned "$apk"
expect_failure bash android/verify-apk.sh release "$apk"
if (cd "$out" && shasum -a 256 -c SHA256SUMS >/dev/null 2>&1); then exit 1; fi
echo 'Offline Android signing checks passed'
