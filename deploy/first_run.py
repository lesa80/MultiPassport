"""Local setup for the Debian package. Never run in a package maintainer script."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

LIB = Path(__file__).resolve().parent
CONFIG = Path.home() / ".config/multipassport2"
UNIT = "multipassport2.service"
TRAY = "multipassport-tray.service"
NETWORKS = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


class SetupError(Exception):
    pass


def run(*args: str) -> str:
    result = subprocess.run(args, text=True, capture_output=True, timeout=40)
    if result.returncode:
        raise SetupError(result.stderr.strip() or result.stdout.strip() or f"Ошибка команды {args[0]}")
    return result.stdout.strip()


def systemctl(*args: str) -> str:
    return run("systemctl", "--user", *args)


def addresses() -> dict[str, str]:
    routes = json.loads(run("ip", "-j", "-4", "route", "show", "table", "main", "default"))
    interfaces = json.loads(run("ip", "-j", "-4", "address", "show", "up"))
    found = {}
    for route in sorted(routes, key=lambda entry: entry.get("metric", 0)):
        name = route.get("dev")
        if not name or "linkdown" in route.get("flags", []) or not (Path("/sys/class/net") / name / "device").exists():
            continue
        for iface in interfaces:
            if iface["ifname"] != name or "LOWER_UP" not in iface["flags"]:
                continue
            for info in iface["addr_info"]:
                addr = ipaddress.IPv4Address(info["local"])
                if any(addr in block for block in NETWORKS):
                    found[str(addr)] = name
    if not found:
        raise SetupError("Нет активного LAN или Wi-Fi с частным IPv4 и основным маршрутом. Проверьте сеть.")
    return found


def ensure_new() -> None:
    units = Path.home() / ".config/systemd/user"
    for path in (CONFIG, Path.home() / ".local/share/multipassport/bin/server",
                 units / UNIT, units / (UNIT + ".d"), units / TRAY, units / "multipassport-panel.socket",
                 units / "multipassport-panel.service"):
        if os.path.lexists(path):
            raise SetupError(f"Уже существует {path}. Настройки оставлены без изменений.")


def ready() -> bool:
    return (CONFIG / "listener.env").is_file() and (CONFIG / "exits.json").is_file()


def create(name: str, address: str, port: int, external: str, autostart: bool, legacy: bool = False) -> str:
    ensure_new()
    if not name.strip() or len(name.strip()) > 48:
        raise SetupError("Введите название сервера длиной до 48 символов.")
    if address not in addresses() or not 1024 <= port <= 65535:
        raise SetupError("Выберите активный локальный IPv4 и порт от 1024 до 65535.")
    endpoint = f"{address}:{port}"
    with socket.socket() as probe:
        try:
            probe.bind((address, port))
        except OSError as error:
            raise SetupError(f"Не удалось занять {endpoint}. Проверьте адрес и свободен ли порт.") from error
    systemctl("daemon-reload")
    fragment = systemctl("show", "-p", "FragmentPath", "--value", UNIT)
    if Path(fragment).resolve() != Path("/usr/lib/systemd/user") / UNIT or systemctl(
            "show", "-p", "DropInPaths", "--value", UNIT):
        raise SetupError("Проверьте установку DEB и локальные переопределения службы.")
    if systemctl("show", "-p", "UnitFileState", "--value", UNIT) != "disabled" or systemctl(
            "show", "-p", "ActiveState", "--value", UNIT) not in ("inactive", "failed"):
        raise SetupError("Служба уже настроена. Проверьте systemctl --user status multipassport2.")
    profile = json.loads((LIB / "server.example.json").read_text())
    profile["groups"] = {"default": ["path-1"]}
    profile["routing"] = {
        "connections": True, "chains": {"path-1": ["direct"]},
        "names": {"default": "Физическая сеть", "path-1": "Авто", "direct": "Авто",
                  "wifi:direct": "Wi-Fi", "lan:direct": "LAN"},
    }
    profile["firstRun"] = True
    profile["rules"] = []
    if legacy:
        profile["rules"].append({"match": "example.org", "port": 443, "via": "default"})
    files = {
        "exits.json": json.dumps(profile, indent=2),
        "server-info.json": json.dumps({"name": name.strip(), "external": external.strip()}),
        "listener.env": f"MP_LISTEN={endpoint}\n",
    }
    CONFIG.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=CONFIG.parent) as tmp:
        for filename, data in files.items():
            (Path(tmp) / filename).write_text(data)
        run(str(LIB / "server"), "-check", "-config", str(Path(tmp) / "exits.json"), "-clients", endpoint)
        # mkdir is exclusive, including if two instances of setup raced.
        CONFIG.mkdir(mode=0o700)
        try:
            for filename in files:
                (Path(tmp) / filename).rename(CONFIG / filename)
            if autostart:
                systemctl("enable", UNIT)
            systemctl("start", UNIT)
            systemctl("is-active", UNIT)
        except BaseException:
            # Only undo the service that was inactive and disabled before this attempt.
            systemctl("disable", "--now", UNIT)
            saved = Path(tempfile.mkdtemp(prefix="multipassport-incomplete-", dir=CONFIG.parent))
            CONFIG.rename(saved / "profile")
            raise
    return endpoint


def dns_warning() -> str:
    # A host VPN may synthesize benchmark addresses for all guests. The
    # clients' address policy deliberately rejects these even for TLS.
    try:
        result = subprocess.run(["getent", "ahostsv4", "example.org"], capture_output=True, text=True, timeout=5)
        ips = {ipaddress.IPv4Address(row.split()[0]) for row in result.stdout.splitlines() if row.strip()}
        if ips and all(ip in ipaddress.ip_network("198.18.0.0/15") for ip in ips):
            return ("DNS возвращает служебные адреса 198.18.0.0/15 для example.org. "
                    "Проверьте DNS и режим Fake IP на хосте. Проверьте доступ к сайтам через панель.")
        if ips:
            return ""
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return "Системный DNS не подтвердил IPv4 для example.org. Проверьте подключение и DNS."


def invite(label: str, legacy: bool = False) -> str:
    """Use the same authenticated local console as the desktop, with client-only rights."""
    directory = Path(os.environ["XDG_RUNTIME_DIR"]) / "multipassport2"
    key = (directory / "web.key").read_text().strip()
    conn = http.client.HTTPConnection("127.0.0.1", 18782, timeout=10)
    conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        conn.sock.settimeout(10)
        conn.sock.connect(str(directory / "web.sock"))
        data = {"action": "create", "label": label, "role": "client", "public": True,
                "tun": True, "checks": ["example.org:443"] if legacy else [], "localGroups": True}
        conn.request("POST", "/api/clients", json.dumps(data), {
            "Origin": "http://127.0.0.1:18782", "Content-Type": "application/json",
            "Authorization": "Bearer " + key})
        response = conn.getresponse()
        result = json.load(response)
        if response.status != 200 or not result.get("code"):
            raise SetupError(result.get("error") or "Не удалось создать приглашение.")
        return result["code"]
    finally:
        conn.close()


def terminal() -> None:
    ensure_new()
    options = addresses()
    print("1 / 3   Сервер · автоматический выход через LAN или Wi-Fi")
    name = input("Название [MultiPassport] ").strip() or "MultiPassport"
    for addr, device in options.items():
        print(f"  {addr} · {device}")
    addr = input(f"Локальный IPv4 [{next(iter(options))}] ").strip() or next(iter(options))
    port = int(input("Порт [18784] ").strip() or "18784")
    print("2 / 3   Доступ · новые устройства только из локальной сети")
    external = input("Внешний IPv4:порт для будущих подключений [пропустить] ").strip()
    auto = input("Запускать при входе в систему? [Да/нет] ").strip().lower() in ("", "да", "д", "y", "yes")
    legacy = input("Есть клиенты macOS до сборки 36 или Android до 16? [да/Нет] ").strip().lower() in ("да", "д", "y", "yes")
    print(f"3 / 3   {name} · {addr}:{port} · автозапуск {'включён' if auto else 'выключен'}")
    print("Совместимость со старыми клиентами · правило example.org:443" if legacy else
          "Без правил. Для остальных запросов доступна физическая сеть.")
    if input("Применить и запустить? [да/Нет] ").strip().lower() not in ("да", "д", "y", "yes"):
        print("Отменено.")
        return
    print("Сервер запущен ·", create(name, addr, port, external, auto, legacy))
    warning = dns_warning()
    if warning:
        print(warning)
    print("Приглашение для первого устройства · multipassport invite ИМЯ" + (" --legacy-check" if legacy else ""))
    print("Панель в графическом сеансе · multipassport desktop")
    print("Системные маршруты · multipassport enable-network. Обновления · multipassport enable-updates")


def main() -> None:
    parser = argparse.ArgumentParser(description="Сервер MultiPassport")
    parser.add_argument("command", nargs="?", default="setup", choices=["setup", "desktop", "invite", "status"])
    parser.add_argument("label", nargs="?")
    parser.add_argument("--legacy-check", action="store_true", help="Добавить проверку example.org:443 для старого клиента")
    args = parser.parse_args()
    if args.legacy_check and args.command != "invite":
        parser.error("--legacy-check используется с invite")
    if not os.getuid():
        raise SetupError("Запускайте от обычного пользователя без sudo.")
    os.umask(0o077)
    if not os.environ.get("XDG_RUNTIME_DIR"):
        raise SetupError("Войдите в сеанс пользователя systemd на сервере.")
    if args.command == "desktop":
        sys.path.insert(0, str(LIB))
        sys.path.insert(0, str(LIB / "tray"))
        from setup_gtk import desktop
        desktop()
    elif args.command == "status":
        sys.exit(subprocess.call(["systemctl", "--user", "status", "--no-pager", UNIT]))
    elif args.command == "invite":
        if not args.label or not ready():
            raise SetupError("После настройки выполните multipassport invite ИМЯ.")
        print(invite(args.label, args.legacy_check))
    else:
        terminal()


if __name__ == "__main__":
    try:
        main()
    except (SetupError, ValueError, OSError, EOFError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(f"MultiPassport · {exc}")
