#!/bin/bash
# Local: sign-release.sh build/release /path/to/private.pem (OpenSSL prompts as needed).
# CI: sign-release.sh build/release --ci, after verify-release.sh on a protected tag.
set +x
set -euo pipefail
umask 077
dir=${1:?missing release directory}
key=${2:?missing key or --ci}
if [[ $key == --ci ]]; then
    # Do not export either secret to subprocesses, write a key file or put a password in argv.
    export -n encrypted passphrase
    encrypted=${MP_RELEASE_PRIVATE_KEY:?missing encrypted PEM}
    passphrase=${MP_RELEASE_KEY_PASSPHRASE:?missing passphrase}
    unset MP_RELEASE_PRIVATE_KEY MP_RELEASE_KEY_PASSPHRASE
    [[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_REF_TYPE:-} == tag && ${GITHUB_REF_PROTECTED:-} == true ]] || exit 1
    pem_type='ENCRYPTED PRIVATE KEY'
    nl=$'\n'
    pem_pattern="^-----BEGIN $pem_type-----${nl}[A-Za-z0-9+/=${nl}]+${nl}-----END $pem_type-----${nl}?$"
    [[ $encrypted =~ $pem_pattern &&
       $passphrase != *$'\n'* && $passphrase != *$'\r'* ]] ||
        { echo 'Expected encrypted PKCS#8 and a single-line passphrase' >&2; exit 1; }
    pin=$(cat "$(dirname "$0")/release-public.sha256")
    [[ $pin =~ ^[0-9a-f]{64}$ && ${MP_MANIFEST_SHA256:-} =~ ^[0-9a-f]{64}$ ]] || exit 1
    (cd "$dir" && printf '%s  release-public.pem\n%s  SHA256SUMS\n' "$pin" "$MP_MANIFEST_SHA256" | sha256sum --strict -c -)
elif [[ ${GITHUB_ACTIONS:-} == true ]]; then
    echo 'GitHub signing requires --ci' >&2
    exit 1
fi
[[ ! -e "$dir/SHA256SUMS.sig" && ! -L "$dir/SHA256SUMS.sig" ]] || { echo 'Signature already exists' >&2; exit 1; }
(cd "$dir" && sha256sum --strict -c SHA256SUMS)
signature=$(mktemp "$dir/.signature.XXXXXXXX")
trap 'rm -f -- "$signature"' EXIT
if [[ $key == --ci ]]; then
    openssl dgst -sha256 -sign /dev/fd/3 -passin fd:4 -out "$signature" "$dir/SHA256SUMS" \
        3< <(printf '%s\n' "$encrypted") 4< <(printf '%s\n' "$passphrase")
    unset encrypted passphrase
else
    openssl dgst -sha256 -sign "$key" -out "$signature" "$dir/SHA256SUMS"
fi
openssl dgst -sha256 -verify "$dir/release-public.pem" -signature "$signature" "$dir/SHA256SUMS"
chmod 644 "$signature"
ln "$signature" "$dir/SHA256SUMS.sig"
