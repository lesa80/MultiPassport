#!/bin/bash
# Only upgrade the original pinned, active SSH return service.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
if [[ ${1:-} != --apply ]]; then
    exec /usr/bin/python3 -I -B "$(dirname "$0")/ssh_return.py"
fi
[[ $EUID = 0 && $# = 4 && $2 =~ ^[a-f0-9]{64}$ && $3 =~ ^[a-f0-9]{64}$ && $4 =~ ^[a-f0-9]{64}$ ]] || exit 2
[[ ${SUDO_USER:-} =~ ^[a-z_][a-z0-9_-]*$ && $SUDO_USER != root ]] || exit 2
cd "$(dirname "$0")"
unit=multipassport-ssh-return.service
socket=multipassport-ssh-return.socket
helper=/usr/local/libexec/multipassport-ssh-return
target=/etc/systemd/system/$unit
control=/etc/systemd/system/$socket
work=$(mktemp -d /run/multipassport-return.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
install -m 0644 ssh_return.py "$work/helper"
install -m 0644 "$unit" "$work/$unit"
install -m 0644 "$socket" "$work/$socket"
cd "$work"
printf '%s  helper\n%s  %s\n%s  %s\n' "$2" "$3" "$unit" "$4" "$socket" | sha256sum -c -
sed -i "s/@USER@/$SUDO_USER/" "$socket"
/usr/bin/python3 -I -B helper
systemd-analyze verify "$work/$unit" "$work/$socket"
upgrade=false
if [[ -e $control || -L $control || -L $target || -L $helper || -e /run/multipassport-ssh-return.sock ]]; then
    echo 'Файлы управления уже установлены. Изменения не внесены.' >&2
    exit 1
fi
if [[ -e $helper || -e $target ]]; then
    # Do not adopt a custom helper, service, port or inactive installation.
    printf '%s  %s\n' adda961b5cbb47633c5ace6a4614aee2587300126580335a3bad474cdca79c6c "$helper" \
        9c122156582e72cc762b1753feff4affd5316f5144650978e3bb674ad41210af "$target" | sha256sum -c -
    [[ -z $(systemctl show "$unit" -p DropInPaths --value) ]]
    systemctl is-active --quiet "$unit"
    systemctl is-enabled --quiet "$unit"
    cp -p "$helper" old-helper
    cp -p "$target" old-unit
    upgrade=true
fi
rollback() {
    trap - ERR
    set +e
    systemctl disable --now "$unit"
    systemctl stop "$socket"
    rm -f -- "$control"
    if $upgrade; then
        install -m 0644 old-helper "$helper"
        install -m 0644 old-unit "$target"
    else
        rm -f -- "$target" "$helper"
    fi
    systemctl daemon-reload
    if $upgrade; then systemctl enable --now "$unit"; fi
    echo 'Ошибка установки. Проверьте состояние службы обратного маршрута.' >&2
    exit 1
}
trap rollback ERR
if $upgrade; then systemctl stop "$unit"; fi
install -m 0644 helper "$helper"
install -m 0644 "$unit" "$target"
install -m 0644 "$socket" "$control"
systemctl daemon-reload
systemctl enable --now "$unit"
python3 -I -B - "$upgrade" <<'PY'
import json, socket, sys
def request(**msg):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(15)
        s.connect('/run/multipassport-ssh-return.sock')
        s.sendall(json.dumps(msg).encode()+b'\n')
        reply=json.loads(s.makefile("rb").readline(4096))
        if 'failure' in reply:
            raise SystemExit(reply['failure'])
        return reply
status=request(action='status')
if sys.argv[1]=='true':
    if status['configured']:
        raise SystemExit('Найдена другая настройка SSH')
    status=request(action='enable', port=22, revision=status['revision'])
    if not status['active']:
        raise SystemExit('Не удалось восстановить маршрут SSH')
PY
systemctl is-active --quiet "$unit" "$socket"
if $upgrade; then
    ip -4 -N rule show pref 8749 | grep 'sport 22 lookup 51876 proto 244'
    ip -4 -N route show table 51876 | grep '^default via '
fi
trap - ERR
echo 'Управление обратным маршрутом SSH установлено.'
