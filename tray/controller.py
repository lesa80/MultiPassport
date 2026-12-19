"""Control only MultiPassport units. Keep the proxy independent from the tray."""
import http.client
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

PROXY = "multipassport2.service"
GATEWAY = "multipassport-gateway.service"
WEB_SOCKET = "multipassport-panel.socket"
PORT = 18782
USER = ("/usr/bin/systemctl", "--user")
SYSTEM = ("/usr/bin/systemctl",)
BUS = ("/usr/bin/busctl", "--user", "--json=short")
MANAGER = "org.freedesktop.systemd1"


class ControlError(Exception):
    pass


def run(*args: str) -> str:
    result = subprocess.run(args, capture_output=True, text=True, timeout=150)
    if result.returncode:
        if result.returncode in (126, 127) and args[0] == "/usr/bin/pkexec":
            raise ControlError("Linux не подтвердил изменение маршрутов. Проверьте запрос авторизации.")
        raise ControlError(result.stderr.strip()[:360] or "Не удалось выполнить команду systemd.")
    return result.stdout.strip()


@dataclass(frozen=True)
class State:
    proxy: bool
    gateway: bool | None

    @property
    def title(self) -> str:
        if self.proxy and self.gateway is not False:
            return "Сервер включён"
        if self.proxy:
            return "Сервер без маршрутов к шлюзу VPN"
        if self.gateway:
            return "Активны только маршруты к шлюзу VPN"
        return "Сервер отключён"


def gateway_managed() -> bool:
    # Only an explicitly enabled gateway participates in tray actions.
    dropin = Path.home() / ".config/systemd/user/multipassport2.service.d/20-ngate.conf"
    return dropin.is_file() and (Path("/etc/systemd/system") / GATEWAY).is_file()


class Controller:
    def __init__(self, execute=run):
        self.run = execute

    def active(self, unit: str) -> bool:
        scope = SYSTEM if unit == GATEWAY else USER
        value = self.run(*scope, "show", "--property=ActiveState", "--value", unit)
        if value not in ("active", "failed", "inactive"):
            raise ControlError(f"Служба {unit} меняет состояние. Повторите позже.")
        return value == "active"

    def state(self) -> State:
        return State(self.active(PROXY), self.active(GATEWAY) if gateway_managed() else None)

    def check_profile(self) -> None:
        # Use systemd's parsed argv, including repeated -device, -clients and
        # -route-peer. LoadUnit also works before a stopped proxy is started.
        server = str(Path.home() / ".local/share/multipassport/bin/server")
        try:
            unit = json.loads(self.run(*BUS, "call", MANAGER, "/org/freedesktop/systemd1",
                                       MANAGER + ".Manager", "LoadUnit", "s", PROXY))["data"][0]
            commands = json.loads(self.run(*BUS, "get-property", MANAGER, unit,
                                           MANAGER + ".Service", "ExecStart"))["data"]
            command, = commands
            executable, argv = command[:2]
            if executable == "/usr/lib/multipassport/server":
                server = executable
                # D-Bus returns the unexpanded EnvironmentFile variable.
                listener = Path.home() / ".config/multipassport2/listener.env"
                endpoint = listener.read_text().strip().removeprefix("MP_LISTEN=")
                argv = [endpoint if arg == "${MP_LISTEN}" else arg for arg in argv]
            if executable != server or not isinstance(argv, list) or argv[0] != server:
                raise ValueError
            if any(arg.split("=", 1)[0] in ("-check", "--check", "-export-routing", "--export-routing")
                   for arg in argv[1:]):
                raise ValueError
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ControlError("Не удалось определить параметры запуска MultiPassport.") from exc
        self.run(server, "-check", *argv[1:])

    def restart(self) -> None:
        if not self.active(PROXY):
            raise ControlError("Прокси отключён.")
        self.check_profile()
        # Ask before dropping any connections. A live gateway must keep its
        # host routes throughout the proxy restart.
        managed = gateway_managed()
        if managed:
            self.prepare_gateway()
        self.run(*USER, "restart", PROXY)
        if not self.active(PROXY):
            raise ControlError("Не удалось перезапустить прокси.")
        if not managed:
            return
        if not self.active(GATEWAY):
            raise ControlError("Прокси запущен, но служба маршрутов к шлюзу VPN остановлена.")
        self.verify_routes(True)

    def ensure_gateway(self) -> None:
        if not self.active(GATEWAY):
            self.gateway(True)

    def prepare_gateway(self) -> None:
        self.ensure_gateway()
        self.verify_routes(True)

    def verify_routes(self, enabled: bool, *, attempts: int = 30) -> None:
        for _ in range(attempts):
            rule = self.run("ip", "-4", "rule", "show", "pref", "8750")
            owned = any("lookup 51874" in line and "proto 242" in line
                        for line in rule.splitlines())
            if enabled and owned:
                routes = self.run("ip", "-4", "route", "show", "table", "51874", "proto", "242")
                if " via " in routes:
                    return
            if not enabled and not owned:
                routes = self.run("ip", "-4", "-N", "route", "show", "table", "all", "proto", "242")
                if "table 51874 " not in routes:
                    return
            time.sleep(0.4)
        raise ControlError("Не удалось подтвердить состояние прямых маршрутов к шлюзу VPN.")

    def verify_startup_routes(self) -> None:
        # The system gateway polls every 20 s. Allow two cycles after Wi-Fi
        # comes up, without extending the synchronous timeout in the tray.
        self.verify_routes(True, attempts=120)

    def gateway(self, enabled: bool) -> None:
        # Only systemctl runs with elevated privileges, never the tray or browser.
        self.run("/usr/bin/pkexec", "--disable-internal-agent", *SYSTEM,
                 "enable" if enabled else "disable", "--now", GATEWAY)

    def switch(self, enabled: bool, expected: State) -> None:
        if self.state() != expected:
            raise ControlError("Состояние изменилось. Повторите действие.")
        if enabled:
            self.check_profile()
        changed = False
        try:
            # If the user cancels authentication, the running proxy stays untouched.
            if expected.gateway is not None and expected.gateway != enabled:
                self.gateway(enabled)
                changed = True
            if expected.gateway is not None:
                self.verify_routes(enabled)
            if expected.proxy != enabled:
                self.run(*USER, "start" if enabled else "stop", PROXY)
            if self.state() != State(enabled, enabled if expected.gateway is not None else None):
                raise ControlError("Состояние служб изменилось во время операции.")
        except (ControlError, OSError, subprocess.SubprocessError) as cause:
            try:
                if changed:
                    self.gateway(expected.gateway)
                if self.active(PROXY) != expected.proxy:
                    self.run(*USER, "start" if expected.proxy else "stop", PROXY)
            except (ControlError, OSError, subprocess.SubprocessError) as restore:
                raise ControlError(f"{cause}\nНе удалось восстановить службы. {restore}") from cause
            raise

    def panel_url(self) -> str:
        if not self.active(PROXY):
            raise ControlError("Сначала включите прокси-сервер.")
        self.run(*USER, "start", WEB_SOCKET)
        key_path = Path(os.environ["XDG_RUNTIME_DIR"]) / "multipassport2/web.key"
        key = key_path.read_text(encoding="ascii").strip()
        if not re.fullmatch("[a-f0-9]{64}", key):
            raise ControlError("Ключ панели недоступен.")
        # Check the loopback listener before giving the browser a session key.
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
        try:
            conn.request("GET", "/")
            reply = conn.getresponse()
            if reply.status != 200 or b'MultiPassport' not in reply.read(4096):
                raise ControlError("Локальная панель недоступна.")
        finally:
            conn.close()
        return f"http://127.0.0.1:{PORT}/#key={key}"


if __name__ == "__main__":
    controller = Controller()
    actions = {
        "--prepare-gateway": controller.prepare_gateway,
        "--ensure-gateway": controller.ensure_gateway,
        "--verify-gateway": controller.verify_startup_routes,
    }
    if len(sys.argv) != 2 or sys.argv[1] not in actions:
        sys.exit("Использование: controller.py " + " | ".join(actions))
    try:
        actions[sys.argv[1]]()
    except (ControlError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(str(exc))
