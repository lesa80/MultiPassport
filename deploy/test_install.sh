#!/bin/bash
# Run as a normal Linux user. No systemd changes or real client listeners.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
root=$(mktemp -d /tmp/multipassport-test.XXXXXXXX)
pid=
cleanup() {
    if [[ -n "$pid" ]]; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" || true
    fi
    rm -rf -- "$root"
}
trap cleanup EXIT
export HOME="$root/home" XDG_RUNTIME_DIR="$root/run"
mkdir "$HOME" "$XDG_RUNTIME_DIR"
bin="$HOME/.local/share/multipassport/bin"
cfg="$HOME/.config/multipassport2/exits.json"
unit="$HOME/.config/systemd/user/multipassport2.service"
./deploy/install-server.sh --check
[[ ! -e "$HOME/.config" && ! -e "$HOME/.local" ]]
./deploy/install-server.sh --apply
cmp build/bin/NOTICES.txt "$bin/NOTICES.txt"
cmp deploy/multipassport2.service "$unit"
cmp deploy/server.example.json "$cfg"
[[ $(stat -c %a "$cfg") == 600 ]]
printf '\n' >> "$cfg"
cp "$cfg" "$root/saved.json"
if ./deploy/install-server.sh --apply; then
    echo 'Повторная установка должна сохранить существующие данные.' >&2
    exit 1
fi
cmp "$cfg" "$root/saved.json"
"$bin/server" -config "$cfg" &
pid=$!
for _ in {1..100}; do
    kill -0 "$pid"
    if [[ -S "$XDG_RUNTIME_DIR/multipassport2/proxy.sock" && -S "$XDG_RUNTIME_DIR/multipassport2/web.sock" ]]; then
        "$bin/mpctl" exits list
        kill -TERM "$pid"
        wait "$pid"
        pid=
        echo "Проверены установка, защита настроек, запуск и остановка сервера."
        exit 0
    fi
    sleep 0.1
done
echo "Сокеты сервера не появились за 10 секунд." >&2
exit 1
