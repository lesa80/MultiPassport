#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
app="$PWD/build/MultiPassport Client.app"
[[ $EUID != 0 && $(stat -f %u /dev/console) == "$EUID" ]] || { echo 'Запустите установку из активной учётной записи без sudo.' >&2; exit 1; }
codesign --verify --strict --deep "$app"
signature() { codesign -dvvv "$1" 2>&1 | awk -F= '/^CDHash=/{print $2}'; }
client=$(signature "$app")
helper=$(signature "$app/Contents/MacOS/mpservice")
[[ $client =~ ^[a-f0-9]{40}$ && $helper =~ ^[a-f0-9]{40}$ ]]
# The complete installation program and both expected hashes are fixed
# before the dialog. The installed daemon has no script execution API.
exec /usr/bin/osascript - "$(cat macclient/install-system.sh)" "$app" "$EUID" "$client" "$helper" <<'APPLESCRIPT'
on run argv
    set commandLine to "/bin/bash -c " & quoted form of item 1 of argv & " multipassport-install"
    repeat with i from 2 to 5
        set commandLine to commandLine & " " & quoted form of item i of argv
    end repeat
    do shell script commandLine with administrator privileges with prompt "MultiPassport установит клиент в «Программы» и системный помощник для управления TUN и DNS. При подключении пароль больше не потребуется."
end run
APPLESCRIPT
