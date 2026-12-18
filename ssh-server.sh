#!/bin/bash
# Keep the existing SSH alias, host key and user credentials.
set -eu
base=$(cd "$(dirname "$0")" && pwd)
export MP_SSH_TOOL="$base/build/mp-ssh"
export MP_SSH_PORT="${MP_SSH_PORT:-22}"
[[ "${MP_HOST:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || { echo 'Укажите SSH-алиас в MP_HOST' >&2; exit 2; }
if [[ ! -x "$MP_SSH_TOOL" ]]; then
    echo "Сначала выполните ./build-update.sh" >&2
    exit 1
fi
tty=()
if [[ "${1:-}" = -t ]]; then
    tty=(-tt)
    shift
fi
exec ssh ${tty[@]+"${tty[@]}"} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=28 \
    -o ControlPath=none -o ForwardAgent=no -o ClearAllForwardings=yes \
    -o 'ProxyCommand=exec "$MP_SSH_TOOL" ssh-stdio "$MP_SSH_PORT"' "$MP_HOST" "$@"
