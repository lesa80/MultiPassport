#!/bin/bash
# Run without signing secrets, before signing and again on the separate draft runner.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_PROTECTED:-} == true ]] ||
    { echo 'Expected a protected tag' >&2; exit 1; }
tag=$GITHUB_REF_NAME
python3 tools/release.py version "$tag" >/dev/null
head=$(git rev-parse HEAD)
[[ $head == "$GITHUB_SHA" && $(gh api "repos/$GITHUB_REPOSITORY/commits/tags/$tag" --jq .sha) == "$head" ]] ||
    { echo 'Tag changed during the build' >&2; exit 1; }
[[ ! -L build/release ]] || exit 1
cd build/release
for file in release-public.pem SHA256SUMS; do
    [[ -f $file && ! -L $file ]] || exit 1
done
pin=$(cat ../../deploy/release-public.sha256)
[[ $pin =~ ^[0-9a-f]{64}$ && ${MP_MANIFEST_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || exit 1
printf '%s  release-public.pem\n%s  SHA256SUMS\n' "$pin" "$MP_MANIFEST_SHA256" | sha256sum --strict -c -
# The public key is trusted only after the pin check above.
cd ../..
python3 tools/release.py verify "$tag" --repo "$GITHUB_REPOSITORY" --public-key build/release/release-public.pem
