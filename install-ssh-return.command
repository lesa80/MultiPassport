#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
source ./deploy/target.sh
echo 'Установка обратного маршрута SSH на сервере. Служба sshd и VPN останутся включены.'
files=(ssh_return.py multipassport-ssh-return.service install-ssh-return.sh multipassport-ssh-return.socket)
digest() { shasum -a 256 "deploy/$1" | cut -d' ' -f1; }
helper=$(digest "${files[0]}")
unit=$(digest "${files[1]}")
installer=$(digest "${files[2]}")
socket=$(digest "${files[3]}")
stage=$(COPYFILE_DISABLE=1 tar --format ustar -czf - -C deploy "${files[@]}" | ./ssh-server.sh "expected=$expected;"'
    set -eu
    test "$(hostname)" = "$expected" || { echo "Имя сервера не совпало" >&2; exit 1; }
    umask 077
    stage=$(mktemp -d "$HOME/.local/share/multipassport/return.XXXXXXXX")
    cd "$stage"
    tar xzf -
    echo "${stage##*/}"
')
[[ "$stage" =~ ^return\.[a-zA-Z0-9]{8}$ ]] || exit 1
echo 'Введите пароль пользователя Linux только в запросе sudo на этом Mac.'
exec ./ssh-server.sh -t "set -eu; cd ~/.local/share/multipassport/$stage; echo '$installer  install-ssh-return.sh' | sha256sum -c -; sudo /bin/bash \"\$PWD/install-ssh-return.sh\" --apply '$helper' '$unit' '$socket'"
