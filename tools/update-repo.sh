# Sourced by both client builds. Local builds can omit the repository.
repo=${MP_UPDATE_REPO-${GITHUB_REPOSITORY:-}}
if [[ -n $repo && ! $repo =~ ^[a-zA-Z0-9][a-zA-Z0-9-]*/[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]]; then
    echo 'MP_UPDATE_REPO must be OWNER/REPO' >&2
    exit 2
fi
update_flags="-X multipassport.local/v2/internal/clientupdate.repository=$repo"
