#!/bin/bash
# Invoked by the authorized installer or install-helper.sh.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 022
src=$1
owner=$2
clientHash=$3
serviceHash=$4
label=local.multipassport.client2.tun
app="/Applications/MultiPassport Client.app"
plist="/Library/LaunchDaemons/$label.plist"
tool="/Library/PrivilegedHelperTools/$label"
[[ $EUID == 0 && "$owner" =~ ^[1-9][0-9]*$ && "$owner" == "$(stat -f %u /dev/console)" ]]
[[ $clientHash =~ ^[a-f0-9]{40}$ && $serviceHash =~ ^[a-f0-9]{40}$ ]]
[[ ! -L "$app" && ! -L "$plist" && ! -L "$tool" ]]
if [[ -e "$app" || -e "$plist" || -e "$tool" ]]; then
    [[ -d "$app" && -f "$plist" && -f "$tool" && $(stat -f %u "$app") == 0 ]]
    [[ $(plutil -extract ProgramArguments.1 raw "$plist") == "$owner" ]]
    [[ $(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist") == local.multipassport.client2 ]]
    if pgrep -x mpservice >/dev/null && scutil --dns | grep -F '198.18.0.2' >/dev/null; then
        echo "Отключите TUN перед обновлением установленного помощника." >&2
        exit 1
    fi
fi
# Stage a private copy. Never run code from a user-writable bundle as root.
if [[ ! -e /Library/PrivilegedHelperTools ]]; then
    install -d -o root -g wheel -m 755 /Library/PrivilegedHelperTools
fi
[[ ! -L /Library/PrivilegedHelperTools && -d /Library/PrivilegedHelperTools ]]
stage=$(mktemp -d /Library/PrivilegedHelperTools/.mp-install.XXXXXXXX)
ditto --noacl --noextattr --norsrc "$src" "$stage/client.app"
[[ -z $(find "$stage/client.app" ! -type f ! -type d -print -quit) ]]
chown -R root:wheel "$stage/client.app"
# ditto retains the builder's permissions, including a restrictive umask.
# Only the signed app is shared. Credentials stay in the user's private directory.
find "$stage/client.app" -type d -exec chmod 755 {} +
find "$stage/client.app" -type f -exec chmod 644 {} +
chmod 755 "$stage/client.app/Contents/MacOS/"*
codesign --verify --deep --strict -R="identifier \"local.multipassport.client2\" and cdhash H\"$clientHash\"" "$stage/client.app"
install -o root -g wheel -m 755 "$stage/client.app/Contents/MacOS/mpservice" "$stage/helper"
codesign --verify --strict -R="cdhash H\"$serviceHash\"" "$stage/helper"
cat > "$stage/service.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array><string>$tool</string><string>$owner</string><string>$clientHash</string></array>
<key>MachServices</key><dict><key>$label</key><true/></dict>
<key>AssociatedBundleIdentifiers</key><array><string>local.multipassport.client2</string></array>
</dict></plist>
PLIST
plutil -lint "$stage/service.plist"
chown root:wheel "$stage/service.plist"
chmod 644 "$stage/service.plist"
rollback() {
    trap - ERR
    launchctl bootout "system/$label" 2>/dev/null || true
    if [[ ! -e "$stage/client.app" && -d "$app" ]]; then mv "$app" "$stage/failed.app"; fi
    if [[ ! -e "$stage/helper" && -e "$tool" ]]; then mv "$tool" "$stage/failed-helper"; fi
    if [[ ! -e "$stage/service.plist" && -e "$plist" ]]; then mv "$plist" "$stage/failed.plist"; fi
    if [[ -e "$stage/previous.app" ]]; then mv "$stage/previous.app" "$app"; fi
    if [[ -e "$stage/previous-helper" ]]; then mv "$stage/previous-helper" "$tool"; fi
    if [[ -e "$stage/previous.plist" ]]; then mv "$stage/previous.plist" "$plist"; fi
    if [[ -e "$plist" ]]; then launchctl bootstrap system "$plist"; fi
    exit 1
}
if launchctl print "system/$label" >/dev/null 2>&1; then launchctl bootout "system/$label"; fi
trap rollback ERR
if [[ -e "$app" ]]; then
    mv "$app" "$stage/previous.app"
    mv "$tool" "$stage/previous-helper"
    mv "$plist" "$stage/previous.plist"
fi
mv "$stage/client.app" "$app"
mv "$stage/helper" "$tool"
mv "$stage/service.plist" "$plist"
launchctl bootstrap system "$plist"
launchctl print "system/$label" >/dev/null
trap - ERR
echo "Системный помощник MultiPassport установлен. Каталог установки $stage"
