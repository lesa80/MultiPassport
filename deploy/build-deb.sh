#!/bin/bash
# Package already built Linux binaries without root or maintainer scripts.
set -euo pipefail
umask 022
cd "$(dirname "$0")/.."
arch=$1
case "$arch" in amd64|arm64) ;; *) exit 2 ;; esac
version=${DEB_VERSION:-2.3.0~preview1}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(~(rc|preview)[0-9]+)?(\+local[0-9]+)?$ ]] || exit 2
contact=${MP_RELEASE_CONTACT:-maintainers@example.invalid}
[[ $contact =~ ^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]] || { echo "Invalid package contact" >&2; exit 2; }
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
lib="$dir/usr/lib/multipassport"
units="$dir/usr/lib/systemd/user"
doc="$dir/usr/share/doc/multipassport-server"
install -d "$dir/DEBIAN" "$lib/tray" "$units" "$doc" "$dir/usr/bin" \
    "$dir/usr/share/applications" "$dir/usr/share/icons/hicolor/scalable/apps" build/deb
cat > "$dir/DEBIAN/control" <<CONTROL
Package: multipassport-server
Version: $version
Architecture: $arch
Maintainer: MultiPassport contributors <$contact>
Section: net
Priority: optional
Depends: systemd (>= 249), dbus-user-session, python3 (>= 3.10), iproute2, ca-certificates, curl, openssl
Recommends: python3-gi, gir1.2-gtk-3.0, libayatana-appindicator3-1, librsvg2-common, xdg-utils
Description: MultiPassport routing server and local setup wizard
 User service, local management console and optional desktop indicator.
 Run multipassport setup as the intended service account.
CONTROL
install -m755 "build/$arch/"{server,mpctl,mpclient,gateway,peerroute} "$lib/"
install -m644 tray/{indicator.py,controller.py,vpn_start.py,*.svg} "$lib/tray/"
install -m644 tray/multipassport-server.svg "$dir/usr/share/icons/hicolor/scalable/apps/"
install -m644 deploy/{first_run.py,setup_gtk.py,server.example.json,routes.py,ssh_return.py,network.py,link_owners.py} "$lib/"
# Inert templates. Only an explicit routes --apply binds them to a local user.
install -d "$lib/units"
install -m644 deploy/multipassport-{gateway.service,peer.socket,peer@.service,ssh-return.service,ssh-return.socket} \
    deploy/multipassport2.service.d/20-ngate.conf "$lib/units/"
for name in vpn-start prepare-gateway; do
    sed 's|%h/.local/share/multipassport/|/usr/lib/multipassport/|g' \
        "deploy/multipassport-$name.service" > "$units/multipassport-$name.service"
done
install -d "$dir/usr/lib/systemd/system"
install -m644 deploy/multipassport-{update,network,links,recovery}@.{socket,service} "$dir/usr/lib/systemd/system/"
install -m644 deploy/multipassport-managed@.service "$dir/usr/lib/systemd/system/"
install -m644 deploy/managed_vpn.py deploy/service_recovery.py "$lib/"
install -m644 deploy/{release_update.py,release-public.sha256} "$lib/"
printf '%s\n' "$version" > "$lib/package-version"
install -m755 deploy/multipassport "$dir/usr/bin/"
install -m644 deploy/multipassport-panel.{socket,service} "$units/"
sed 's|%h/.local/share/multipassport/|/usr/lib/multipassport/|' \
    deploy/multipassport-tray.service > "$units/multipassport-tray.service"
sed -e '/^\[Unit\]/a\
ConditionPathExists=%h/.config/multipassport2/listener.env\
StartLimitIntervalSec=0
' -e '/^\[Service\]/a\
EnvironmentFile=%h/.config/multipassport2/listener.env
' -e 's|%h/.local/share/multipassport/bin/|/usr/lib/multipassport/|' \
    -e '/^ExecStart=/s|$| -clients ${MP_LISTEN}|' \
    deploy/multipassport2.service > "$units/multipassport2.service"
sed -e 's|^Exec=.*|Exec=/usr/bin/multipassport desktop|' \
    -e 's/^Comment=.*/Comment=Set up MultiPassport or open the local console/' \
    -e 's/^Comment\[ru\]=.*/Comment[ru]=Настроить сервер или открыть панель/' \
    deploy/multipassport-tray.desktop > "$dir/usr/share/applications/multipassport-server.desktop"
install -m644 LICENSE BRANDING.md build/bin/NOTICES.txt docs/setup.ru.md "$doc/"
ln -s NOTICES.txt "$doc/copyright"
echo "Installed-Size: $(du -sk "$dir/usr" | cut -f1)" >> "$dir/DEBIAN/control"
# mktemp creates a 0700 directory. Do not propagate that mode to the archive root.
chmod 0755 "$dir"
dpkg-deb --root-owner-group -Zgzip -z6 --build "$dir" "build/deb/multipassport-server_$version""_$arch.deb"
