#!/bin/bash
# The server restarts the transport we use for SSH. The transaction must
# therefore run independently and roll back unless a new session confirms it.
set -euo pipefail
cd "$(dirname "$0")"
source ./deploy/target.sh
case "${1:---check}" in
    --check) mode=check ;;
    --apply) mode=apply ;;
    *) echo "Использование — $0 [--check|--apply]" >&2; exit 2 ;;
esac
archive=build/remote-update.tar.gz
[[ -f "$archive" ]] || { echo 'Сначала выполните ./build-update.sh' >&2; exit 1; }
hash=$(shasum -a 256 "$archive" | cut -d' ' -f1)
[[ "$hash" =~ ^[0-9a-f]{64}$ ]] || exit 1
echo 'Передаю сборку и проверяю её на сервере…'
# All interpolated values have been restricted to shell-safe characters.
id=$(./ssh-server.sh "digest=$hash; mode=$mode; expected=$expected;"'
    set -eu
    test "$(hostname)" = "$expected" || { echo "Имя сервера не совпало" >&2; exit 1; }
    test "$(uname -m)" = x86_64
    umask 077
    stage=$(mktemp -d "$HOME/.local/share/multipassport/update.XXXXXXXX")
    cd "$stage"
    cat >update.tar.gz
    echo "$digest  update.tar.gz" | sha256sum -c - >&2
    tar xzf update.tar.gz
    rm update.tar.gz
    echo "$expected" >expected-host
    (cd internal/exits && ./exits.test -test.timeout=60s) >&2
    (cd cmd/server && ./server.test -test.timeout=60s) >&2
    python3 update_server.py check >&2
    if test "$mode" = check; then
        rm -rf -- "$stage"
        exit 0
    fi
    unit="mp-${stage##*/}"
    systemd-run --user --quiet --collect --unit="$unit" /usr/bin/python3 "$stage/update_server.py" apply
    echo "${stage##*/}"
' <"$archive")
if [[ "$mode" = check ]]; then echo 'Проверки пройдены. Служба не перезапускалась.'; exit 0; fi
[[ "$id" =~ ^update\.[a-zA-Z0-9]{8}$ ]] || exit 1
echo "Проверяю повторный вход. Журнал на сервере — journalctl --user -u mp-$id.service"
end=$((SECONDS+150))
while ((SECONDS < end)); do
    sleep 3
    if result=$(./ssh-server.sh "cd ~/.local/share/multipassport/$id && python3 update_server.py status" </dev/null); then
        case "$result" in
            done) echo 'Сервер проверен. Вход по SSH восстановлен.'; exit 0 ;;
            rolled-back) echo 'Проверка не пройдена. Восстановлена прежняя версия.' >&2; exit 1 ;;
            failed) echo 'Ошибка установки. Проверьте журнал на сервере.' >&2; exit 1 ;;
        esac
    fi
done
echo 'Не удалось подтвердить результат. Проверьте журнал на сервере.' >&2
exit 1
