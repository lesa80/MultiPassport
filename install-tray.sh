#!/bin/bash
# Run as the desktop user on Linux after installing the server.
set -euo pipefail
cd "$(dirname "$0")"
base="$HOME/.local/share/multipassport"
units="$HOME/.config/systemd/user"
icons="$HOME/.local/share/icons/hicolor/scalable/apps"
apps="$HOME/.local/share/applications"
test -x "$base/bin/server"
python3 -B -c 'import gi, ctypes; gi.require_version("Gtk","3.0"); ctypes.CDLL("libayatana-appindicator3.so.1")'
test -x /usr/lib/systemd/systemd-socket-proxyd
systemd-analyze --user verify deploy/multipassport-{tray.service,panel.socket,panel.service,prepare-gateway.service,vpn-start.service}
desktop-file-validate deploy/multipassport-tray.desktop
install -d "$base/tray" "$units" "$icons" "$apps"
install -m 644 tray/{indicator.py,controller.py,vpn_start.py,*.svg} "$base/tray/"
install -m 644 tray/*.svg "$icons/"
install -m 644 deploy/multipassport-{tray.service,panel.socket,panel.service,vpn-start.service} "$units/"
if [[ -f /etc/systemd/system/multipassport-gateway.service ]]; then
    install -d "$units/multipassport2.service.d"
    install -m 644 deploy/multipassport-prepare-gateway.service "$units/"
    install -m 644 deploy/multipassport2.service.d/20-ngate.conf "$units/multipassport2.service.d/"
fi
install -m 644 deploy/multipassport-tray.desktop "$apps/"
systemctl --user daemon-reload
systemctl --user enable multipassport-tray.service
systemctl --user restart multipassport-tray.service
