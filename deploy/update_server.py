"""Run only from a private staging directory on the Linux server."""
import fcntl
import hashlib
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

STAGE = Path(__file__).resolve().parent
UNIT = "multipassport2.service"
RUNTIME = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")) / "multipassport2"
SERVER = Path.home() / ".local/share/multipassport/bin/server"
CONFIG = Path.home() / ".config/multipassport2/exits.json"


def ctl(*args: str) -> str:
    return subprocess.check_output(["systemctl", "--user", *args, UNIT], text=True, timeout=45).strip()


class Panel(http.client.HTTPConnection):
    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(15)
        self.sock.connect(str(RUNTIME / "web.sock"))


def get(path: str) -> bytes:
    conn = Panel("127.0.0.1:18782")
    try:
        key = (RUNTIME / "web.key").read_text().strip()
        conn.request("GET", path, headers={"Authorization": "Bearer " + key})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"HTTP {response.status}")
        return response.read()
    finally:
        conn.close()


def target() -> str:
    expected = (STAGE / "expected-host").read_text().strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,252}", expected) or socket.gethostname() != expected:
        raise RuntimeError("Имя сервера не совпало")
    return expected


def snapshot() -> tuple:
    data = json.loads(get("/api/state"))
    if data["host"] != target() or data["access"]["role"] != "admin":
        raise RuntimeError("Проверьте имя сервера и доступ к панели")
    # "devices" contains the legacy public TCP policy, not the current registry.
    # Counters, online status and invitation expiry change during a restart.
    fields = ("serial", "paired", "role", "blocked", "listen", "source", "external",
              "externalOnly", "externalPanel", "private", "public", "validTo")
    bindings = {row["id"]: tuple(row.get(k) for k in fields) for row in data["clients"]}
    return data["config"], data["devices"], bindings


def running() -> tuple:
    pid = ctl("show", "-p", "MainPID", "--value")
    proc = Path("/proc") / pid
    args = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")[1:]
    if SERVER.is_symlink() or not SERVER.samefile(proc / "exe") or str(CONFIG) not in args:
        raise RuntimeError("Неожиданные расположение сервера или профиль")
    return pid, args


def verify_panel() -> None:
    if hashlib.sha256(get("/app.js")).hexdigest() != (STAGE / "web.sha").read_text().strip():
        raise RuntimeError("Версия панели не совпала")


def set_status(value: str) -> None:
    temp = STAGE / "status.new"
    temp.write_text(value)
    temp.replace(STAGE / "status")


def report() -> None:
    path = STAGE / "status"
    state = path.read_text() if path.exists() else "pending"
    if state == "ready":
        # This command can only arrive over a new authenticated SSH connection.
        verify_panel()
        (STAGE / "confirmed").touch()
    print(state)


def check() -> tuple:
    target()
    if os.uname().machine != "x86_64":
        raise RuntimeError("Нужен сервер Linux x86_64")
    pid, args = running()
    subprocess.run([STAGE / "server", "-check", *args], check=True, timeout=30)
    before = snapshot()
    print("Правил в профиле", len(before[0].get("rules") or []), flush=True)
    return pid, before


def restart(before: tuple) -> None:
    ctl("restart")
    if ctl("is-active") != "active" or snapshot() != before:
        raise RuntimeError("Не удалось подтвердить профиль или привязки")


def install_notices() -> None:
    # Publish only after the new server passes verification and is confirmed.
    candidate = STAGE / "NOTICES.txt"
    if candidate.is_symlink() or not candidate.is_file() or not candidate.stat().st_size:
        raise RuntimeError("В обновлении отсутствуют лицензии")
    candidate.replace(SERVER.with_name("NOTICES.txt"))


def apply() -> None:
    pid, before = check()
    new = STAGE / "server"
    if SERVER.read_bytes() == new.read_bytes():
        verify_panel()
        install_notices()
        set_status("done")
        return
    backup = SERVER.with_name("server.before-" + STAGE.name)
    candidate = SERVER.with_name("server.new-" + STAGE.name)
    shutil.copy2(new, candidate)
    candidate.chmod(0o700)
    if running()[0] != pid or before != snapshot():
        raise RuntimeError("Сервис или настройки изменились, повторите установку")
    os.link(SERVER, backup)
    print("Резервная копия", backup, flush=True)
    candidate.replace(SERVER)
    try:
        restart(before)
        verify_panel()
        set_status("ready")
        deadline = time.monotonic() + 90
        while not (STAGE / "confirmed").exists():
            if time.monotonic() >= deadline:
                raise RuntimeError("Нет подтверждения с Mac")
            time.sleep(1)
        install_notices()
        set_status("done")
    except BaseException:
        backup.replace(SERVER)
        restart(before)
        set_status("rolled-back")
        raise


def main() -> None:
    os.umask(0o077)
    action, = sys.argv[1:]
    target()
    if action == "status":
        report()
    elif action == "check":
        check()
    elif action == "apply":
        try:
            with (SERVER.parent / ".update.lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                apply()
        except BaseException:
            if not (STAGE / "status").exists() or (STAGE / "status").read_text() != "rolled-back":
                set_status("failed")
            raise
        finally:
            for name in ("server", "internal/exits/exits.test", "cmd/server/server.test"):
                (STAGE / name).unlink(missing_ok=True)
    else:
        raise ValueError("Неверный режим обновления")


if __name__ == "__main__":
    main()
