"""Read-only TUN ownership inventory. No client-provided paths, PIDs or commands."""
import json
import os
from pathlib import Path
import re
import socket
import time

UNIT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@:-]{0,116}\.service")
DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")


def unit_for(group):
    for line in group.splitlines():
        if line.startswith("0::/system.slice/"):
            for part in line.split("/")[2:]:
                if UNIT.fullmatch(part):
                    return part
    return ""


def tun_links(net=Path("/sys/class/net")):
    return {p.name: int((p / "ifindex").read_text()) for p in net.iterdir()
             if DEVICE.fullmatch(p.name) and (p / "tun_flags").exists()}


def owners(proc=Path("/proc"), net=Path("/sys/class/net")):
    """Match actual TUN descriptors, never correlate by IP or process name."""
    ns = (proc / "self/ns/net").stat().st_ino
    links = tun_links(net)
    # Return only inode numbers of established local streams held by the
    # TUN owner. No command lines, socket paths, traffic or remote peers.
    streams = set()
    try:
        with (proc / "net/unix").open() as table:
            for line in table:
                cols = line.split(maxsplit=7)
                if len(cols) == 8 and cols[4:6] == ["0001", "03"] and cols[6].isdecimal():
                    streams.add(cols[6])
    except (OSError, UnicodeError):
        pass
    found, ipc = {}, {}
    for task in proc.iterdir():
        if not task.name.isdecimal():
            continue
        try:
            if (task / "ns/net").stat().st_ino != ns:
                continue
            group = (task / "cgroup").read_text()
            sockets, devices = set(), set()
            for fd in (task / "fd").iterdir():
                try:
                    target = os.readlink(fd)
                    if target != "/dev/net/tun":
                        if target.startswith("socket:[") and target[8:-1] in streams:
                            sockets.add(target[8:-1])
                        continue
                    with (task / "fdinfo" / fd.name).open() as info:
                        name = next((s.split(":", 1)[1].strip() for s in info if s.startswith("iff:")), "")
                    if name in links and (task / "cgroup").read_text() == group:
                        devices.add(name)
                except (OSError, UnicodeError):
                    continue
            if devices and (task / "cgroup").read_text() == group:
                for name in devices:
                    found.setdefault(name, set()).add(unit_for(group))
                    ipc.setdefault(name, set()).update(sockets)
        except (OSError, UnicodeError):
            continue
    result = []
    for name, units in found.items():
        if len(units) != 1 or "" in units:
            continue
        if int((net / name / "ifindex").read_text()) == links[name]:
            row = dict(device=name, index=links[name], unit=next(iter(units)))
            if 0 < len(ipc[name]) <= 32:
                row["streams"] = sorted(ipc[name])
            result.append(row)
    return result


def serve(listener):
    listener.settimeout(30)
    payload, expires, links = b"", 0, None
    while True:
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            return
        with conn:
            try:
                conn.settimeout(1)
                # TUN names can be reused immediately with a new ifindex.
                # Invalidate the short /proc cache on a link change.
                current = tun_links()
                if current != links or time.monotonic() >= expires:
                    payload = json.dumps(owners()).encode() + b"\n"
                    links = current
                    expires = time.monotonic() + 1
                conn.sendall(payload)
            except (OSError, ValueError):
                continue


if __name__ == "__main__":
    serve(socket.socket(fileno=3))
