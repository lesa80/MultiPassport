#!/bin/bash
# Read-only check on the enrolled Mac. Optional boot epoch must precede
# the current boot. Never start the app here: this checks login restoration.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
app="/Applications/MultiPassport Client.app"
label=local.multipassport.client2.tun
tool="/Library/PrivilegedHelperTools/$label"
boot=$(sysctl -n kern.boottime | awk '{print $4}' | tr -d ,)
echo "Загрузка macOS $boot"
if [[ $# -eq 1 ]]; then
    [[ "$1" =~ ^[0-9]+$ && "$boot" -gt "$1" ]] || { echo "Новой загрузки Mac пока не было." >&2; exit 1; }
elif [[ $# -ne 0 ]]; then
    echo "Укажите только время предыдущей загрузки в секундах Unix." >&2; exit 2
fi
plist="/Library/LaunchDaemons/$label.plist"
for file in "$app" "$plist" "$tool"; do
    [[ -e "$file" && ! -L "$file" && $(stat -f %u "$file") == 0 ]] || { echo "Не установлено или неверный владелец — $file" >&2; exit 1; }
done
[[ $(plutil -extract ProgramArguments.1 raw "$plist") == "$EUID" ]]
hash=$(plutil -extract ProgramArguments.2 raw "$plist")
[[ $hash =~ ^[0-9a-f]{40}$ ]]
codesign -v --deep --strict -R="identifier \"local.multipassport.client2\" and cdhash H\"$hash\"" "$app"
cmp "$app/Contents/MacOS/mpservice" "$tool"
launchctl print "system/$label" | grep 'state = running'
checkProcess() {
    ps -axww -o uid=,pid=,comm= | awk -v user="$1" -v path="$2" '
        $1 == user { pid=$2; sub(/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+/, "")
                     if ($0 == path) { print pid, path; found++ } }
        END { exit (found != 1) }'
}
checkProcess 0 "$tool"
checkProcess "$EUID" "$app/Contents/MacOS/MultiPassportClient"
checkProcess "$EUID" "$app/Contents/MacOS/mpcapture"
scope=$(defaults read local.multipassport.client2 tunResumeScope)
echo "Режим $scope"
nic=$(route -n get 198.18.0.2 | awk '/interface:/{print $2}')
[[ $nic =~ ^utun[0-9]+$ ]]
if [[ "$scope" == full ]]; then
    [[ $(route -n get 1.1.1.1 | awk '/interface:/{print $2}') == "$nic" ]]
fi
echo "TUN $nic"
scutil --dns | awk '/nameserver\[[0-9]+\] : 198\.18\.0\.2$/ {found=1} END {exit !found}'
echo "DNS 198.18.0.2"
probe=${MP_PROBE_HOST:-example.org}
[[ "$probe" =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$ ]] || { echo "Укажите домен в MP_PROBE_HOST" >&2; exit 2; }
ip=$(dscacheutil -q host -a name "$probe" | awk '/^ip_address:/{print $2; exit}')
[[ $ip == 198.18.* ]] || { echo "$probe вне DNS туннеля"; exit 1; }
curl -q --noproxy '*' --fail -4 -sS --max-time 18 -o /dev/null -w 'HTTPS · HTTP %{http_code}, TLS %{ssl_verify_result}, IP %{remote_ip}\n' "https://$probe/"
