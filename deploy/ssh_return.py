"""Return local SSH replies through the active physical IPv4 gateway."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import socket
import tempfile
import time
import signal
import subprocess
import threading

PRIORITY = "8749"
TABLE = "51876"
PROTOCOL = "244"
IP = "/usr/sbin/ip"


def ip(*args: str) -> str:
    result = subprocess.run([IP, "-4", "-N", *args], text=True, capture_output=True, timeout=4)
    if result.returncode:
        raise RuntimeError(f"ip {' '.join(args)} — {result.stderr.strip()}")
    return result.stdout


def physical(name: str) -> bool:
    link = Path("/sys/class/net") / name
    return (link / "device").exists() and (link / "type").read_text().strip() == "1"


def plan(routes: list, port: int, is_physical=physical, table_id=TABLE, priority=PRIORITY,
         protocol=PROTOCOL, transport="tcp") -> list:
    main = [r for r in routes if str(r.get("table", "254")) == "254" and "linkdown" not in r.get("flags", [])]
    for route in sorted(main, key=lambda r: r.get("metric", 0)):
        dev = route.get("dev", "")
        if route.get("dst") != "default" or not route.get("gateway") or not is_physical(dev):
            continue
        gateway = ipaddress.IPv4Address(route["gateway"])
        for link in main:
            if link.get("dev") != dev or str(link.get("scope")) not in ("253", "link") or not link.get("prefsrc"):
                continue
            subnet = ipaddress.IPv4Network(link["dst"])
            source = route.get("prefsrc") or link["prefsrc"]
            if gateway not in subnet or ipaddress.IPv4Address(source) not in subnet:
                continue
            table = ("table", table_id, "protocol", protocol)
            # Keep peers on this LAN on-link, including the router's NAT loopback.
            return [
                ("route", str(subnet), "dev", dev, "scope", "link", *table),
                ("route", "default", "via", str(gateway), "dev", dev, *table),
                ("rule", "pref", priority, "from", source + "/32", "iif", "lo",
                 "ipproto", transport, "sport", str(port), "lookup", table_id, "protocol", protocol),
            ]
    return []


def vacant(rules: list, routes: list) -> None:
    if any(str(r.get("priority")) == PRIORITY or str(r.get("table")) == TABLE for r in rules):
        raise RuntimeError("Приоритет или ссылка на таблицу SSH уже заняты")
    if any(str(r.get("table")) == TABLE for r in routes):
        raise RuntimeError("Таблица SSH уже занята")


def remove(owned: list, run=ip) -> None:
    while owned:
        kind, *args = owned[-1]
        try:
            run(kind, "del", *args)
        except RuntimeError as error:
            # Kernel may already have removed routes after link loss.
            if not any(msg in str(error) for msg in ("No such process", "No such file", "Cannot find device", "No such device")):
                raise
        owned.pop()


def install(owned: list, entries: list, run=ip) -> None:
    try:
        for kind, *args in entries:
            run(kind, "add", *args)
            owned.append((kind, *args))
    except Exception:
        remove(owned, run)
        raise


def validate_port(port: int) -> None:
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Укажите локальный порт SSH от 1 до 65535")


class Controller:
    """Single writer. Only the local port and enabled state are configurable."""

    def __init__(self, path: Path, run=ip, is_physical=physical):
        self.path = path
        self.run = run
        self.physical = is_physical
        self.owned = []
        self.error = ""
        self.settings = json.loads(path.read_text()) if path.exists() else None
        if self.settings is not None:
            validate_port(self.settings["port"])
            if type(self.settings["enabled"]) is not bool:
                raise ValueError("Неверное состояние маршрута SSH")

    def revision(self) -> str:
        return hashlib.sha256(json.dumps(self.settings, sort_keys=True).encode()).hexdigest()

    def save(self, settings: dict | None) -> None:
        if settings is None:
            self.path.unlink(missing_ok=True)
            return
        with tempfile.NamedTemporaryFile("w", dir=self.path.parent, delete=False) as f:
            tmp = Path(f.name)
            try:
                json.dump(settings, f)
                f.flush()
                os.fsync(f.fileno())
                tmp.replace(self.path)
            finally:
                tmp.unlink(missing_ok=True)

    def sync(self, settings: dict | None) -> None:
        entries = []
        if settings and settings["enabled"]:
            routes = json.loads(self.run("-j", "route", "show", "table", "all"))
            entries = plan(routes, settings["port"], self.physical)
        if entries != self.owned:
            remove(self.owned, self.run)
            if entries:
                vacant(json.loads(self.run("-j", "rule", "show")),
                       json.loads(self.run("-j", "route", "show", "table", "all")))
                install(self.owned, entries, self.run)
        self.error = "" if entries or not settings or not settings["enabled"] else "Ожидание физического шлюза IPv4"

    def status(self) -> dict:
        result = {"configured": self.settings is not None, "active": False,
                  "revision": self.revision(), "error": self.error}
        if self.settings:
            result.update(port=self.settings["port"], enabled=self.settings["enabled"])
        if len(self.owned) == 3:
            _, route, rule = self.owned
            address = rule[4].split("/")[0]
            rules = json.loads(self.run("-j", "rule", "show", "pref", PRIORITY))
            routes = json.loads(self.run("-j", "route", "show", "table", TABLE))
            active = any(r.get("src") == address and str(r.get("table")) == TABLE
                         and r.get("sport") == self.settings["port"] and str(r.get("protocol")) == PROTOCOL
                         for r in rules) and any(r.get("dst") == "default" and r.get("dev") == route[5]
                         and r.get("gateway") == route[3] and str(r.get("protocol")) == PROTOCOL
                         for r in routes)
            result.update(active=active, interface=route[5], gateway=route[3], address=address)
            if not active:
                result["error"] = "Не найдено действующее правило или маршрут в Linux"
        return result

    def request(self, msg: dict) -> dict:
        if msg == {"action": "status"}:
            return self.status()
        if not isinstance(msg, dict) or set(msg) - {"action", "revision", "port"}:
            raise ValueError("Недопустимая команда")
        if msg.get("revision") != self.revision():
            raise ValueError("Настройка SSH изменилась. Обновите страницу.")
        action = msg.get("action")
        if action == "enable":
            validate_port(msg.get("port"))
            new = {"enabled": True, "port": msg["port"]}
        elif action in ("disable", "remove") and self.settings and "port" not in msg:
            new = dict(self.settings, enabled=False) if action == "disable" else None
        else:
            raise ValueError("Неизвестное действие для текущего состояния SSH")
        try:
            self.sync(new)
            self.save(new)
        except Exception:
            self.sync(self.settings)
            raise
        self.settings = new
        print("SSH", action, msg.get("port", ""), flush=True)
        return self.status()


def serve(listener: socket.socket, path: Path, stop: threading.Event) -> None:
    controller = Controller(path)
    listener.settimeout(1)
    refresh = 0
    try:
        while not stop.is_set():
            if time.monotonic() >= refresh:
                try:
                    controller.sync(controller.settings)
                except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                    controller.error = str(error)
                refresh = time.monotonic() + 10
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    with conn.makefile("rb") as stream:
                        raw = stream.readline(1025)
                    if len(raw) > 1024 or not raw.endswith(b"\n"):
                        raise ValueError("Недопустимая команда")
                    reply = controller.request(json.loads(raw))
                except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                    reply = {"failure": str(error)}
                try:
                    conn.sendall(json.dumps(reply, ensure_ascii=False).encode() + b"\n")
                except OSError:
                    pass
    finally:
        remove(controller.owned, controller.run)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=22)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--managed", action="store_true")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("проверьте локальный порт SSH")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    if args.managed:
        if not args.apply or os.getenv("LISTEN_PID") != str(os.getpid()) or os.getenv("LISTEN_FDS") != "1":
            raise SystemExit("Нужен системный сокет управления")
        with socket.socket(fileno=3) as listener:
            serve(listener, Path(os.environ["STATE_DIRECTORY"]) / "settings.json", stop)
        return
    owned = []
    try:
        while not stop.is_set():
            routes = json.loads(ip("-j", "route", "show", "table", "all"))
            entries = plan(routes, args.port)
            if not args.apply:
                if not entries:
                    raise SystemExit("Нет физического шлюза IPv4")
                for kind, *parts in entries:
                    print("ip -4", kind, "add", *parts)
                return
            if entries != owned:
                remove(owned)
                if entries:
                    vacant(json.loads(ip("-j", "rule", "show")),
                           json.loads(ip("-j", "route", "show", "table", "all")))
                    install(owned, entries)
                    print("SSH", *entries[-1][1:], "·", *entries[1][2:6], flush=True)
            stop.wait(10)
    finally:
        remove(owned)


if __name__ == "__main__":
    main()
