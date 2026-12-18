#!/bin/bash
set -euo pipefail
# The normal path uses the paired device. Never fall back to an SSH
# administrator session when device access fails.
if [[ $# == 0 ]]; then
  launcher="/Applications/MultiPassport Client.app/Contents/MacOS/mpopen"
  if [[ ! -x "$launcher" ]]; then launcher="$HOME$launcher"; fi
  if [[ ! -x "$launcher" ]]; then
    echo "Установите MultiPassport Client 2.3.0 в /Applications или откройте панель из приложения." >&2
    exit 1
  fi
  exec "$launcher"
fi
case "$1" in
  --ssh|--test|--stop) ;;
  *) echo "Допустимые параметры обслуживания: --ssh, --test, --stop" >&2; exit 2 ;;
esac
# Explicit maintenance access for the Linux operator only.
host="${MP_HOST:?Укажите SSH-алиас в MP_HOST}"
port="${MP_PORT:-18782}"
[[ "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ && "$port" =~ ^[0-9]{4,5}$ ]] || exit 2
umask 077
dir="${TMPDIR:-/tmp}/mp-console-$(id -u)"
mkdir -p "$dir"
[[ -O "$dir" && ! -L "$dir" ]] || exit 1
chmod 700 "$dir"
socket="$dir/$host-$port.ctl"
remote='multipassport2'
ssh_cmd=(/usr/bin/ssh -o ConnectTimeout=7)
if [[ "${1:-}" == --stop ]]; then
  "${ssh_cmd[@]}" -S "$socket" -O exit "$host"
  exit
else
  if [[ "${1:-}" == --test ]]; then remote='mp-ui-test/multipassport2'; fi
  runtime=$("${ssh_cmd[@]}" "$host" 'printf %s "$XDG_RUNTIME_DIR"')
fi
[[ "$runtime" =~ ^/run/user/[0-9]+$ ]] || exit 1
if "${ssh_cmd[@]}" -S "$socket" -O check "$host" 2>/dev/null; then
  "${ssh_cmd[@]}" -S "$socket" -O exit "$host"
fi
"${ssh_cmd[@]}" -S "$socket" -M -fNT -o ControlPersist=no -o ExitOnForwardFailure=yes -o ServerAliveInterval=25 -o ServerAliveCountMax=3 -L "127.0.0.1:$port:$runtime/$remote/web.sock" "$host" >/dev/null
if [[ "${1:-}" == --test ]]; then exit; fi
key=$("${ssh_cmd[@]}" -S "$socket" "$host" "cat '$runtime/$remote/web.key'")
[[ "$key" =~ ^[0-9a-f]{64}$ ]] || exit 1
url="http://127.0.0.1:$port/#key=$key"
open "$url"
