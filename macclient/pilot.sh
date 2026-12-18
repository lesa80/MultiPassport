#!/bin/bash
# Operate only the isolated device listener on the paired server.
set -eu
host=${2:-${MP_HOST:?Укажите SSH-алиас в MP_HOST или вторым аргументом}}
case "${1:-status}" in
    status|start|stop) action=${1:-status} ;;
    *) echo "pilot.sh [status|start|stop] [SSH-алиас]" >&2; exit 2 ;;
esac
[[ "$host" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]*$ ]] || exit 2
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes "$host" "bash -s -- $action" <<'REMOTE'
set -eu
umask 077
unit=multipassport-mac-pilot.service
cd -P "$HOME/.local/share/multipassport/mac-pilot"
if [[ "$1" == stop ]]; then
    if systemctl --user is-active --quiet "$unit"; then systemctl --user stop "$unit"; fi
    exit 0
fi
if [[ "$1" == start ]] && ! systemctl --user is-active --quiet "$unit"; then
    systemctl --user is-active --quiet multipassport2.service || { echo "Основной сервер выключен" >&2; exit 1; }
    mkdir -p run
    cp "$HOME/.config/multipassport2/exits.json" run/exits.json
    systemd-run --user --unit="$unit" --property=PartOf=multipassport2.service \
        --property=BindsTo=multipassport2.service --property=After=multipassport2.service \
        --property=NoNewPrivileges=true --collect --setenv=XDG_RUNTIME_DIR="$PWD/run" \
        "$PWD/bin/server" -config "$PWD/run/exits.json" -device "$PWD/device/profile.json"
    sleep 1
fi
systemctl --user is-active "$unit"
python3 - <<'PY'
import json, socket
cfg=json.load(open("device/profile.json"))
address,port=cfg["listen"].split(":")
with socket.create_connection((address,int(port)),timeout=2):
    print("Вход для",cfg["device"],"·",cfg["listen"],"· назначений",len(cfg["grants"]))
PY
REMOTE
