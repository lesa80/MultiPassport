"""One root grant per machine, account, exit and exact system unit."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import struct
import subprocess
import time

CONFIG = Path("/etc/multipassport")
STATE = Path("/var/lib/multipassport-recovery")
MIN_PAUSE = 300


def require(ok):
    if not ok:
        raise ValueError("Invalid or stale VPN recovery grant")


def key(uid, outlet, unit):
    require(type(uid) is int and uid > 0)
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", outlet))
    require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,220}\.service", unit))
    return CONFIG / f"recovery-{uid}" / (hashlib.sha256(unit.encode()).hexdigest() + ".json")


def trusted(path):
    for p in (path, *path.parents):
        st = p.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022 and not stat.S_ISLNK(st.st_mode))


def system(*args):
    return subprocess.check_output(["/usr/bin/systemctl", *args], timeout=30,
                                   text=True, env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"})


def identity(unit):
    fields = "Id,FragmentPath,DropInPaths,LoadState,ActiveState,MainPID,NeedDaemonReload"
    info = dict(s.split("=", 1) for s in system("show", "-p", fields, "--", unit).splitlines())
    path = Path(info["FragmentPath"])
    require(info["Id"] == unit and info["LoadState"] == "loaded" and not info["DropInPaths"])
    require(info["NeedDaemonReload"] == "no" and info["ActiveState"] == "active" and int(info["MainPID"]) > 1)
    require(path.name == unit and str(path.parent) in ("/usr/lib/systemd/system", "/etc/systemd/system", "/lib/systemd/system"))
    path = path.resolve(strict=True)
    trusted(path)
    require(path.is_file() and path.name == unit)
    return hashlib.sha256(path.read_bytes()).hexdigest(), int(info["MainPID"])


def administer(action, uid, outlet, unit):
    path = key(uid, outlet, unit)
    for directory in (CONFIG, path.parent):
        if not directory.exists():
            directory.mkdir(mode=0o755)
            directory.chmod(0o755)
        trusted(directory)
    if action == "revoke":
        trusted(path)
        require(json.loads(path.read_text())["id"] == outlet)
        path.unlink()
        return
    digest, _ = identity(unit)
    grant = dict(id=outlet, unit=unit, digest=digest)
    with path.open("x") as f:
        f.write(json.dumps(grant) + "\n")
        os.fchmod(f.fileno(), 0o644)


def handle(uid, request):
    require(isinstance(request, dict) and set(request) == {"id", "unit", "action"})
    action = request["action"]
    require(action in ("check", "restart"))
    unit = request["unit"]
    path = key(uid, request["id"], unit)
    trusted(path)
    with (STATE / path.stem).open("a+") as lock:
        # Serialize even if more than one user has a grant for this unit.
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        lock.seek(0)
        last = lock.read().strip()
        now = int(time.time())
        digest, before = identity(unit)
        require(json.loads(path.read_text()) == dict(id=request["id"], unit=unit, digest=digest))
        if last and now < int(last) + MIN_PAUSE:
            return "cooldown"
        if action == "check":
            return "ready"
        lock.seek(0)
        lock.truncate()
        lock.write(str(now))
        lock.flush()
        os.fsync(lock.fileno())
        system("try-restart", "--", unit)
        after_digest, after = identity(unit)
        require(after != before and after_digest == digest)
        return "restarted"


def serve(uid):
    require(uid > 0 and os.environ.get("LISTEN_PID") == str(os.getpid()) and os.environ.get("LISTEN_FDS") == "1")
    with socket.socket(fileno=3) as listener:
        listener.settimeout(5)
        try:
            conn, _ = listener.accept()
        except TimeoutError:
            return
        with conn:
            conn.settimeout(2)
            try:
                pid, owner, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                expected = f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/multipassport2.service"
                require(owner == uid and expected in Path(f"/proc/{pid}/cgroup").read_text().splitlines())
                raw = conn.makefile("rb").readline(1025)
                require(len(raw) <= 1024 and raw.endswith(b"\n"))
                result = handle(uid, json.loads(raw))
            except (TypeError, ValueError, OSError, KeyError, subprocess.SubprocessError, RecursionError) as exc:
                print("VPN recovery denied or failed", type(exc).__name__)
                result = "denied"
            conn.sendall(result.encode() + b"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["allow", "revoke", "serve"])
    parser.add_argument("uid", type=int)
    parser.add_argument("outlet", nargs="?")
    parser.add_argument("unit", nargs="?")
    args = parser.parse_args()
    require(os.geteuid() == 0)
    if args.action == "serve":
        serve(args.uid)
    else:
        administer(args.action, args.uid, args.outlet, args.unit)
