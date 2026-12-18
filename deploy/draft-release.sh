#!/bin/bash
# The only job with write access. Receives the public signature, never the signing secrets.
set -euo pipefail
cd "$(dirname "$0")/.."
bash deploy/verify-release.sh
tag=$GITHUB_REF_NAME
cd build/release
signature=$(mktemp .signature.XXXXXXXX)
trap 'rm -f -- "$signature"' EXIT
printf '%s' "${MP_SIGNATURE_BASE64:?missing signature}" | base64 --decode > "$signature"
openssl dgst -sha256 -verify release-public.pem -signature "$signature" SHA256SUMS
sha256sum --strict -c SHA256SUMS
ln "$signature" SHA256SUMS.sig
flags=()
if [[ $tag == *-* ]]; then flags+=(--prerelease); fi
gh release create "$tag" --repo "$GITHUB_REPOSITORY" --verify-tag --draft "${flags[@]}" \
    --title "MultiPassport Server $tag" --notes-file NOTES.md \
    "multipassport-server_${tag#v}_amd64.deb" "multipassport-server_${tag#v}_arm64.deb" \
    install.sh release-public.pem SHA256SUMS SHA256SUMS.sig
