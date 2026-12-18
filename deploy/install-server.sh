#!/bin/bash
# First installation only. Leave existing profiles and service units untouched.
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:---check}" in
    --check|--apply) mode=${1:---check} ;;
    *) echo 'Использование: deploy/install-server.sh [--check|--apply]' >&2; exit 2 ;;
esac
[[ $# -le 1 && $(uname -s) == Linux && $EUID != 0 ]] || {
    echo "Запускайте от обычного пользователя Linux." >&2
    exit 2
}
if ! command -v ip >/dev/null; then
    echo "Не найдена команда ip. Установите пакет iproute2." >&2
    exit 1
fi
umask 077
bin="$HOME/.local/share/multipassport/bin"
cfg="$HOME/.config/multipassport2"
units="$HOME/.config/systemd/user"
unit=multipassport2.service
files=(server gateway mpctl mpclient peerroute)
for item in "${files[@]}"; do
    test -x "build/bin/$item" || { echo "Сначала выполните make server" >&2; exit 1; }
done
test -s build/bin/NOTICES.txt || { echo "Соберите уведомления через make server" >&2; exit 1; }
for path in "$bin/NOTICES.txt" "$units/$unit" "$units/$unit.d" "$cfg/exits.json" "$bin/server" "$bin/mpclient" "$bin/gateway" "$bin/mpctl" "$bin/peerroute"; do
    if [[ -e "$path" || -L "$path" ]]; then
        echo "Файл или каталог уже существует. Установка остановлена: $path" >&2
        exit 1
    fi
done
build/bin/server -check -config deploy/server.example.json
echo "Каталоги установки: $bin, $cfg, $units"
if [[ $mode == --check ]]; then
    echo "Изменений нет. Для установки добавьте --apply."
    exit 0
fi
mkdir -p "$bin" "$cfg" "$units"
for item in "${files[@]}"; do install -m 755 "build/bin/$item" "$bin/$item"; done
install -m 644 build/bin/NOTICES.txt "$bin/NOTICES.txt"
install -m 600 deploy/server.example.json "$cfg/exits.json"
install -m 644 "deploy/$unit" "$units/$unit"
echo "Установлено. Для запуска выполните systemctl --user daemon-reload и systemctl --user enable --now $unit."
