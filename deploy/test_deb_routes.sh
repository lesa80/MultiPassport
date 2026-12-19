#!/bin/bash
set -euo pipefail
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
dpkg-deb -x "$1" "$dir"
for path in "$dir" "$dir/usr" "$dir/usr/bin" "$dir/usr/lib/multipassport"; do
    test "$(stat -c %a "$path")" = 755
done
lib="$dir/usr/lib/multipassport"
for exe in server gateway peerroute; do test -x "$lib/$exe"; done
for name in vpn-start prepare-gateway; do
    unit="$dir/usr/lib/systemd/user/multipassport-$name.service"
    grep -q '/usr/lib/multipassport/tray/' "$unit"
    ! grep -q '%h/.local/share' "$unit"
done
test -f "$lib/tray/vpn_start.py"
test -f "$lib/ssh_return.py"
test -f "$lib/network.py"
test -f "$lib/link_owners.py"
grep -q '^Wants=multipassport-links@%i.socket' "$dir/usr/lib/systemd/system/multipassport-network@.socket"
grep -q '^SocketMode=0600' "$dir/usr/lib/systemd/system/multipassport-links@.socket"
grep -q '^SocketUser=%i' "$dir/usr/lib/systemd/system/multipassport-links@.socket"
grep -q '^ExecStart=/usr/bin/python3 -IB /usr/lib/multipassport/link_owners.py' "$dir/usr/lib/systemd/system/multipassport-links@.service"
grep -q 'SocketUser=%i' "$dir/usr/lib/systemd/system/multipassport-network@.socket"
grep -q 'SocketMode=0600' "$dir/usr/lib/systemd/system/multipassport-network@.socket"
grep -q '/usr/lib/multipassport/network.py %i' "$dir/usr/lib/systemd/system/multipassport-network@.service"
grep -q 'enable-network)' "$dir/usr/bin/multipassport"
cd "$lib"
python3 -B - <<'PY'
import json
from pathlib import Path
import subprocess
import routes
for flags in (["--ssh"], ["--gateway", "vpn.example.org"], ["--peer", "1.1.1.1"],
              ["--gateway", "vpn.example.org", "--peer", "1.1.1.1", "--sota", "172.19.0.1", "--ssh"]):
    args = routes.parse(flags)
    files, starts = routes.system_files(args, 1001)
    for p, text in files.items():
        if p.suffix == ".json":
            Path("policy.json").write_text(text)
            subprocess.run(["./server", "-check", "-config", "policy.json"], check=True)
        else:
            assert "/usr/local/libexec/" not in text and "@EXIT@" not in text
            if p.suffix == ".socket":
                assert "SocketUser=1001" in text and "SocketMode=0600" in text
                assert "SocketGroup=" not in text
PY
