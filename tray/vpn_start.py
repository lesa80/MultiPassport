"""Start desktop VPNs once per graphical login, through the local server API."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import time

from controller import PORT


def request(endpoint: str, payload: dict | None = None) -> dict | str:
    base = Path(os.environ["XDG_RUNTIME_DIR"]) / "multipassport2"
    host = f"127.0.0.1:{PORT}"
    headers = {"Authorization": "Bearer " + (base / "web.key").read_text().strip(),
               "Origin": "http://" + host, "Content-Type": "application/json"}
    connection = http.client.HTTPConnection(host)
    try:
        connection.sock = socket.socket(socket.AF_UNIX)
        connection.sock.settimeout(8)
        connection.sock.connect(str(base / "web.sock"))
        body = json.dumps(payload) if payload else None
        connection.request("POST" if body else "GET", "/api/" + endpoint, body, headers)
        response = connection.getresponse()
        if response.status != 200:
            raise OSError(f"{endpoint} HTTP {response.status}")
        return json.load(response)
    finally:
        connection.close()


def tray_ready() -> bool:
    result = subprocess.run(
        ["/usr/bin/busctl", "--user", "--timeout=2", "get-property",
         "org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher",
         "org.kde.StatusNotifierWatcher", "IsStatusNotifierHostRegistered"],
        capture_output=True, text=True, timeout=4)
    return result.returncode == 0 and result.stdout.strip() == "b true"


class Login:
    def __init__(self) -> None:
        self.pending: dict[str, str] = {}
        self.initialized = False
        self.launched = set()
        self.sent = set()

    def update(self, data: dict) -> None:
        config = data["config"]["exits"]
        exits = {e["id"]: e for e in data["exits"]}
        ready = {key for key, e in exits.items() if e.get("devices") and not e.get("error")}
        # Modern bindings are handled by the persistent per-exit supervisor.
        if not self.initialized:
            self.initialized = True
            self.pending = {k: "ожидание рабочего стола" for k, e in config.items()
                            if e.get("type") == "vpn" and e.get("trayExecutable")
                            and not e.get("autoLink") and not e.get("gatewayClient")}
        for name in list(self.pending):
            item = config.get(name)
            if not item or not item.get("trayExecutable") or item.get("autoLink") or item.get("gatewayClient"):
                print(name, "· нет подходящего клиента в профиле, пропуск")
                del self.pending[name]
                continue
            try:
                if name in ready:
                    print(name, "· выход готов", *exits[name]["devices"])
                    del self.pending[name]
                    continue
                parent = item.get("transport")
                if parent and parent not in ready:
                    self.pending[name] = "ожидание выхода " + parent
                    continue
                if name not in self.launched and not exits.get(name, {}).get("attached"):
                    request("vpn", dict(id=name, action="launch", revision=data["revision"], apply=True))
                    self.launched.add(name)
                if name in self.sent or exits.get(name, {}).get("attached"):
                    self.pending[name] = "ожидание готовности туннеля"
                    continue
                # The server checks revision, actual menu action and transport
                # again on apply. Never send a toggle or a disconnect.
                command = {"id": name, "action": "connect", "revision": data["revision"]}
                request("vpn", dict(command, apply=False))
                self.sent.add(name)  # delivery can be ambiguous on a socket timeout
                request("vpn", dict(command, apply=True))
                print(name, "· запрос подключения отправлен")
                self.pending[name] = "ожидание готовности туннеля"
            except (OSError, http.client.HTTPException, subprocess.SubprocessError) as error:
                self.pending[name] = str(error)


def main() -> int:
    login = Login()
    deadline = time.monotonic() + 120
    last_error = ""
    while time.monotonic() < deadline:
        try:
            if tray_ready():
                login.update(request("state"))
                last_error = ""
                if not login.pending:
                    return 0
        except (OSError, http.client.HTTPException, subprocess.SubprocessError) as error:
            last_error = str(error)
        time.sleep(2)
    for name, reason in login.pending.items():
        print(name, "· время ожидания истекло ·", last_error or reason)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
