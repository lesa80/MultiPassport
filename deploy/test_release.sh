#!/bin/bash
# Offline Linux smoke test. Real DEB, signature and checksums, no network or sudo.
set +x
set -euo pipefail
unset GITHUB_ACTIONS GH_TOKEN GITHUB_TOKEN MP_RELEASE_PRIVATE_KEY MP_RELEASE_KEY_PASSPHRASE
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
export fixture="$dir/server" PATH="$dir/bin:$PATH"
mkdir -p "$dir/bin" "$dir/pkg/DEBIAN" "$dir/packages"
expect_failure() {
    if "$@" >/dev/null 2>&1; then echo "Unexpected success: $1" >&2; exit 1; fi
}
tag=v$(python3 -c 'import json; print(json.load(open("web/package.json"))["version"])')-rc.1
version=$(python3 tools/release.py version "$tag")
for arch in amd64 arm64; do
    cat > "$dir/pkg/DEBIAN/control" <<EOF
Package: multipassport-server
Version: $version
Architecture: $arch
Maintainer: Test <test@example.org>
Description: disposable test package
EOF
    dpkg-deb --root-owner-group --build "$dir/pkg" "$dir/packages/multipassport-server_${version}_$arch.deb"
done
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$dir/key" 2>/dev/null
openssl pkey -in "$dir/key" -pubout -out "$dir/pub"
args=("$tag" --repo sample/server --public-key "$dir/pub" --output "$fixture")
python3 tools/release.py prepare "${args[@]}" --packages "$dir/packages"
python3 tools/release.py verify "${args[@]}"
expect_failure python3 tools/release.py prepare "${args[@]}" --packages "$dir/packages"
cp "$fixture/install.sh" "$dir/original"
echo '# modified' >> "$fixture/install.sh"
expect_failure python3 tools/release.py verify "${args[@]}"
mv "$dir/original" "$fixture/install.sh"
bash -n "$fixture/install.sh"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/other" 2>/dev/null
expect_failure bash deploy/sign-release.sh "$fixture" "$dir/other"
[[ ! -e "$fixture/SHA256SUMS.sig" ]]
bash deploy/sign-release.sh "$fixture" "$dir/key"
cat > "$dir/bin/curl" <<'SCRIPT'
#!/bin/bash
set -eu
while [[ $# -gt 0 ]]; do
    case "$1" in
        --output|-o) file=$2; shift 2 ;;
        https://github.com/sample/server/releases/download/*) url=$1; shift ;;
        *) shift ;;
    esac
done
cp "$fixture/${url##*/}" "$file"
SCRIPT
cat > "$dir/bin/dpkg" <<'SCRIPT'
#!/bin/bash
if [[ $1 == --print-architecture ]]; then echo "$TEST_ARCH"; else exec /usr/bin/dpkg "$@"; fi
SCRIPT
cat > "$dir/bin/sudo" <<'SCRIPT'
#!/bin/bash
touch "$fixture/UNEXPECTED_SUDO"
exit 1
SCRIPT
chmod +x "$dir/bin/"*
# Exercise the protected step with offline substitutes. No token or remote.
mkdir -p "$dir/repo"/{deploy,tools,web,build}
cp deploy/{sign-release.sh,verify-release.sh,draft-release.sh,install.sh.in} "$dir/repo/deploy/"
cp tools/release.py "$dir/repo/tools/"
cp web/package.json "$dir/repo/web/"
cp -R "$fixture" "$dir/repo/build/release"
rm "$dir/repo/build/release/SHA256SUMS.sig"
sha256sum "$dir/pub" | cut -d' ' -f1 > "$dir/repo/deploy/release-public.sha256"
test_password=$(openssl rand -hex 32)
encrypt_key() {
    printf '%s\n' "$test_password" | openssl pkcs8 -topk8 -in "$1" -v2 aes-256-cbc -passout stdin
}
cat > "$dir/bin/git" <<'SCRIPT'
#!/bin/bash
[[ "$*" == 'rev-parse HEAD' ]] || exit 2
echo local-build
SCRIPT
cat > "$dir/bin/gh" <<'SCRIPT'
#!/bin/bash
set -eu
if [[ $1 == api ]]; then
    [[ "$*" == "api repos/sample/server/commits/tags/$GITHUB_REF_NAME --jq .sha" ]]
    echo "$TEST_REMOTE"
    exit
fi
[[ "$*" == "release create $GITHUB_REF_NAME --repo sample/server --verify-tag --draft --prerelease --title MultiPassport Server $GITHUB_REF_NAME --notes-file NOTES.md multipassport-server_${GITHUB_REF_NAME#v}_amd64.deb multipassport-server_${GITHUB_REF_NAME#v}_arm64.deb install.sh release-public.pem SHA256SUMS SHA256SUMS.sig" ]]
touch "$fixture/DRAFT"
SCRIPT
chmod +x "$dir/bin/"{gh,git}
(
    cd "$dir/repo"
    export GITHUB_ACTIONS=true GITHUB_REF_TYPE=tag GITHUB_REF_PROTECTED=true GITHUB_REF_NAME="$tag"
    export GITHUB_REPOSITORY=sample/server GITHUB_SHA=local-build TEST_REMOTE=local-build
    [[ $(command -v gh) == "$dir/bin/gh" && $(command -v git) == "$dir/bin/git" ]]
    bundle=build/release
    MP_MANIFEST_SHA256=$(sha256sum "$bundle/SHA256SUMS" | cut -d' ' -f1)
    export MP_MANIFEST_SHA256
    check=(bash deploy/verify-release.sh)
    sign=(bash deploy/sign-release.sh "$bundle" --ci)
    GITHUB_REF_TYPE=branch expect_failure "${check[@]}"
    GITHUB_REF_PROTECTED=false expect_failure "${check[@]}"
    GITHUB_SHA=other expect_failure "${check[@]}"
    TEST_REMOTE=moved-tag expect_failure "${check[@]}"
    touch "$bundle/extra"
    expect_failure "${check[@]}"
    rm "$bundle/extra"
    mv "$bundle/NOTES.md" "$dir/notes"
    ln -s "$dir/notes" "$bundle/NOTES.md"
    expect_failure "${check[@]}"
    mv -f "$dir/notes" "$bundle/NOTES.md"
    # An attacker could rewrite only the unsigned installation instructions.
    echo 'modified' >> "$bundle/NOTES.md"
    expect_failure "${check[@]}"
    cp "$fixture/NOTES.md" "$bundle/"
    # A substituted package and its regenerated sums must not match the original build.
    deb=multipassport-server_${tag#v}_amd64.deb
    echo tampered >> "$bundle/$deb"
    (cd "$bundle" && sha256sum install.sh *.deb release-public.pem > SHA256SUMS)
    expect_failure "${check[@]}"
    cp "$fixture/$deb" "$fixture/SHA256SUMS" "$bundle/"
    "${check[@]}"
    (
        MP_RELEASE_PRIVATE_KEY=$(encrypt_key "$dir/key")
        export MP_RELEASE_PRIVATE_KEY MP_RELEASE_KEY_PASSPHRASE="$test_password"
        expect_failure bash deploy/sign-release.sh "$bundle" "$dir/key"
        GITHUB_REF_PROTECTED=false expect_failure "${sign[@]}"
        MP_MANIFEST_SHA256= expect_failure "${sign[@]}"
        MP_RELEASE_KEY_PASSPHRASE= expect_failure "${sign[@]}"
        MP_RELEASE_PRIVATE_KEY= expect_failure "${sign[@]}"
        MP_RELEASE_KEY_PASSPHRASE=invalid expect_failure "${sign[@]}"
        MP_RELEASE_KEY_PASSPHRASE="$test_password"$'\n' expect_failure "${sign[@]}"
        MP_RELEASE_PRIVATE_KEY=$(cat "$dir/key") expect_failure "${sign[@]}"
        MP_RELEASE_PRIVATE_KEY=$(encrypt_key "$dir/other") expect_failure "${sign[@]}"
        cp deploy/release-public.sha256 "$dir/pin"
        sha256sum "$dir/other" | cut -d' ' -f1 > deploy/release-public.sha256
        expect_failure "${sign[@]}"
        mv "$dir/pin" deploy/release-public.sha256
        [[ ! -e "$bundle/SHA256SUMS.sig" ]]
        "${sign[@]}"
        expect_failure "${sign[@]}"
    )
    cmp "$bundle/SHA256SUMS.sig" "$fixture/SHA256SUMS.sig"
    MP_SIGNATURE_BASE64=$(base64 -w0 "$bundle/SHA256SUMS.sig")
    export MP_SIGNATURE_BASE64
    rm "$bundle/SHA256SUMS.sig"
    TEST_REMOTE=moved-tag expect_failure bash deploy/draft-release.sh
    MP_SIGNATURE_BASE64=YmFk expect_failure bash deploy/draft-release.sh
    [[ ! -e "$bundle/SHA256SUMS.sig" ]]
    [[ ! -e "$fixture/DRAFT" ]]
    bash deploy/draft-release.sh
    [[ -f "$fixture/DRAFT" ]]
    echo 'Protected signing and draft-only checks passed'
)
for TEST_ARCH in arm64 amd64; do
    export TEST_ARCH
    bash "$fixture/install.sh" --check --network --updates
done
expect_failure bash "$fixture/install.sh" --check --desktop --headless
expect_failure bash "$fixture/install.sh" --unknown
TEST_ARCH=i386 expect_failure bash "$fixture/install.sh" --check
for file in SHA256SUMS SHA256SUMS.sig multipassport-server_"${tag#v}"_amd64.deb; do
    mv "$fixture/$file" "$dir/backup"
    printf 'broken\n' > "$fixture/$file"
    expect_failure bash "$fixture/install.sh" --check
    mv "$dir/backup" "$fixture/$file"
done
# Run the command copied from the notes, with no package installation.
checked=$(grep '^(set -eu;.* --check)$' "$fixture/NOTES.md")
[[ -n $checked ]]
bash -c "$checked"
echo '# tampered' >> "$fixture/install.sh"
expect_failure bash -c "$checked"
[[ ! -e "$fixture/UNEXPECTED_SUDO" ]]
echo "Offline installer tests passed"
