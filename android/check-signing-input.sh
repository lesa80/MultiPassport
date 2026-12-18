#!/bin/bash
# No signing credentials here. Check the exact artifact and tag approved for this run.
set -euo pipefail
cd "$(dirname "$0")/.."
. android/release-info.sh
require_android_tag
head=$(git rev-parse HEAD)
[[ $head == "$GITHUB_SHA" && $(gh api "repos/$GITHUB_REPOSITORY/commits/tags/$release_tag" --jq .sha) == "$head" ]] ||
    { echo 'Android tag changed during the build' >&2; exit 1; }
apk=build/unsigned/app-release-unsigned.apk
check_unsigned_digest "$apk"
bash android/verify-apk.sh unsigned "$apk"
