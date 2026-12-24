"""Optional Linux routing helpers. The privileged part accepts only explicit pins."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

LIB = Path(__file__).resolve().parent
SYSTEM = Path("/etc/systemd/system")
PINS = Path("/etc/multipassport2")
USER = Path.home() / ".config/systemd/user"
PROFILE = Path.home() / ".config/multipassport2"
UNIT = "multipassport2.service"
LOGIN = "multipassport-vpn-start.service"
SSH = "multipassport-ssh-return.service"
PEER = "multipassport-peer.socket"
GATEWAY = "multipassport-gateway.service"
SYSTEMCTL = "/usr/bin/systemctl"


def require(ok: bool, message: str) -> None:
    if not ok:
        raise ValueError(message)


def parse(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="multipassport routes",
                                     description="Проверка помощников маршрутизации без изменений")
    parser.add_argument("--ssh", action="store_true", help="управление обратным маршрутом SSH из панели")
    parser.add_argument("--gateway", metavar="DNS", help="имя публичного шлюза NGate")
    parser.add_argument("--peer", metavar="IPv4", help="публичный IPv4 узла Amnezia")
    parser.add_argument("--sota", metavar="IPv4", help="локальный IPv4 туннеля SOTA для резерва Amnezia")
    parser.add_argument("--vpn-start", action="store_true", help="запуск клиентов прежнего профиля при входе в рабочий стол")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="проверить без изменений (по умолчанию)")
    mode.add_argument("--apply", action="store_true", help="установить выбранные помощники")
    parser.add_argument("--system", action="store_true", help=argparse.SUPPRESS)
    a = parser.parse_args(argv)
    require(any((a.ssh, a.gateway, a.peer, a.vpn_start)), "Выберите функции · multipassport routes --help")
    if a.gateway is not None:
        labels = a.gateway.split(".")
        require(len(a.gateway) <= 253 and len(labels) > 1 and not labels[-1].isdigit() and
                all(re.fullmatch("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", s) for s in labels),
                "Укажите DNS-имя шлюза NGate без схемы и порта")
    if a.peer is not None:
        ip = ipaddress.IPv4Address(a.peer)
        require(ip.is_global and not ip.is_multicast and not ip.is_reserved, "Нужен публичный IPv4 Amnezia")
    if a.sota is not None:
        ip = ipaddress.IPv4Address(a.sota)
        require(a.peer and not (ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_reserved),
                "Для резерва задайте --peer и локальный IPv4 интерфейса SOTA")
    return a


def policy(gateway: str | None = None, peer: str | None = None, sota: str | None = None) -> str:
    # No user files, arbitrary program names or device rules in a privileged service.
    exits = {"direct": dict(type="physical", probe="https://example.org/")}
    if gateway:
        exits["ngate"] = dict(type="vpn", service="ngatetun.service", transport="direct",
                              nmConnection="NGate VPN Tunnel ({device})", gatewayHost=gateway,
                              gatewayClient="/opt/cprongate/ngateclient", probe="https://example.org/")
    if sota:
        exits["sota"] = dict(type="vpn", service="sota-connect.service", address=sota,
                             transport="direct", probe="https://example.org/")
    if peer:
        exits["amnezia"] = dict(type="vpn", service="AmneziaVPN.service", device="amn0",
                                transport="sota" if sota else "direct", peer=peer,
                                verifyPeerLog=True, probe="https://example.org/")
    return json.dumps(dict(timeoutSeconds=6, exits=exits, groups={"default": ["direct"]}), indent=2) + "\n"


def system_files(a: argparse.Namespace, uid: int) -> tuple[dict[Path, str], list[str]]:
    require(uid > 0, "Требуется обычный пользователь")
    files, starts = {}, []

    def unit(name: str) -> None:
        data = (LIB / "units" / name).read_text()
        data = data.replace("SocketMode=0660\nSocketGroup=@GROUP@", "SocketMode=0600\nSocketUser=@USER@")
        data = data.replace("@USER@", str(uid)).replace("@EXIT@", "amnezia")
        for old, new in (("gateway", "gateway"), ("peer", "peerroute"), ("ssh-return", "ssh_return.py")):
            data = data.replace("/usr/local/libexec/multipassport-" + old, str(LIB / new))
        if name.startswith("multipassport-peer"):
            data = data.replace("/etc/multipassport2/gateway.json", "/etc/multipassport2/peer.json")
        files[SYSTEM / name] = data

    if a.ssh:
        unit("multipassport-ssh-return.socket")
        unit(SSH)
        starts.append(SSH)
    if a.gateway:
        files[PINS / "gateway.json"] = policy(gateway=a.gateway)
        unit(GATEWAY)
        starts.append(GATEWAY)
    if a.peer:
        files[PINS / "peer.json"] = policy(peer=a.peer, sota=a.sota)
        unit("multipassport-peer@.service")
        unit(PEER)
        starts.append(PEER)
    return files, starts


def new_files(files: dict[Path, str]) -> dict[Path, str]:
    pending = {}
    for path, text in files.items():
        if not os.path.lexists(path):
            pending[path] = text
        else:
            require(not path.is_symlink() and path.is_file() and path.read_text() == text,
                    f"Существующий файл отличается · {path}. Изменения отменены")
    return pending


def write_new(files: dict[Path, str], created: list[Path]) -> None:
    for path, text in files.items():
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with path.open("x") as f:
            created.append(path)
            f.write(text)


def system(a: argparse.Namespace) -> None:
    require(os.getuid() == 0 and a.apply, "Запустите multipassport routes от владельца профиля")
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o022)
    files, starts = system_files(a, int(os.environ["SUDO_UID"]))
    for directory in (PINS, SYSTEM, LIB):
        if os.path.lexists(directory):
            st = directory.lstat()
            require(not directory.is_symlink() and st.st_uid == 0 and not st.st_mode & 0o022,
                    f"Проверьте владельца и права {directory}")
    pending = new_files(files)
    for path in files:
        if path not in pending:
            st = path.stat()
            require(st.st_uid == 0 and not st.st_mode & 0o022, f"Проверьте владельца и права {path}")
        if path.parent == SYSTEM:
            if path in pending:
                require(not any((Path(root) / path.name).exists() for root in
                                ("/run/systemd/system", "/usr/lib/systemd/system", "/usr/local/lib/systemd/system")),
                        f"Уже есть системная служба {path.name}")
            out = subprocess.check_output([SYSTEMCTL, "show", "-p", "DropInPaths", "--value", path.name],
                                          text=True, timeout=10) if "@." not in path.name else ""
            require(not out.strip(), f"Проверьте переопределения {path.name}")
    created, enabled = [], []
    try:
        write_new(pending, created)
        subprocess.run([SYSTEMCTL, "daemon-reload"], check=True, timeout=40)
        for name in starts:
            if SYSTEM / name in pending:
                enabled.append(name)
                subprocess.run([SYSTEMCTL, "enable", "--now", name], check=True, timeout=45)
            subprocess.run([SYSTEMCTL, "is-active", name], check=True, timeout=10)
    except BaseException:
        for name in reversed(enabled):
            subprocess.run([SYSTEMCTL, "disable", "--now", name])
            if name == SSH and SYSTEM / "multipassport-ssh-return.socket" in created:
                subprocess.run([SYSTEMCTL, "stop", "multipassport-ssh-return.socket"])
        for path in reversed(created):
            path.unlink(missing_ok=True)
        subprocess.run([SYSTEMCTL, "daemon-reload"])
        raise


def plan(a: argparse.Namespace, cfg: dict) -> dict[Path, str]:
    exits = cfg["exits"]
    files = {}
    drop = USER / (UNIT + ".d")
    if a.gateway:
        e = exits.get("ngate", {})
        require(e.get("gatewayClient") == "/opt/cprongate/ngateclient" and
                e.get("gatewayHost") in (None, "", a.gateway), "Проверьте выход NGate в панели")
        e["gatewayHost"] = a.gateway
        files[drop / "20-ngate.conf"] = (LIB / "units/20-ngate.conf").read_text()
    if a.peer:
        e = exits.get("amnezia", {})
        require(e.get("peer") == a.peer and e.get("verifyPeerLog"), "Сверьте IPv4 Amnezia в панели")
        if a.sota:
            require(exits.get("sota", {}).get("address") == a.sota, "Сверьте IPv4 туннеля SOTA в панели")
        require(e.get("transport") == "direct" or (a.sota and e.get("transport") == "sota"),
                "Текущий транспорт Amnezia не разрешён")
        files[drop / "30-peer.conf"] = (
            "[Service]\nExecStart=\nExecStart=/usr/lib/multipassport/server "
            "-config %h/.config/multipassport2/exits.json -clients ${MP_LISTEN} -route-peer amnezia\n")
    return files


def user(a: argparse.Namespace, argv: list[str]) -> None:
    require(os.getuid() != 0, "Запускайте без sudo от владельца профиля")
    os.umask(0o077)
    path = PROFILE / "exits.json"
    require(not path.is_symlink() and path.is_file(), "Сначала выполните multipassport setup")
    endpoint = (PROFILE / "listener.env").read_text().strip().removeprefix("MP_LISTEN=")
    old = path.read_bytes()
    cfg = json.loads(old)
    files = new_files(plan(a, cfg))
    ctl = [SYSTEMCTL, "--user"]
    if a.peer or a.gateway:
        overrides = subprocess.check_output([*ctl, "show", UNIT, "-p", "DropInPaths", "--value"], text=True)
        require(all(Path(p) in {USER / (UNIT + ".d") / n for n in ("20-ngate.conf", "30-peer.conf")}
                    for p in overrides.split()), "Проверьте локальные переопределения службы")
    peer = a.peer or (USER / (UNIT + ".d/30-peer.conf")).is_file()
    with tempfile.TemporaryDirectory(dir=PROFILE) as temp:
        candidate = Path(temp) / "exits.json"
        candidate.write_text(json.dumps(cfg, ensure_ascii=False, indent=2) + "\n")
        registry = PROFILE / "clients.json"
        if registry.exists():
            require(not registry.is_symlink(), "Проверьте реестр устройств")
            (candidate.parent / registry.name).write_bytes(registry.read_bytes())
        subprocess.run([str(LIB / "server"), "-check", "-config", str(candidate), "-clients", endpoint] +
                       (["-route-peer", "amnezia"] if peer else []), check=True)
        if a.ssh:
            print("SSH · включить управление из панели без изменения порта")
        if a.gateway:
            print("NGate · прямой маршрут TCP/443 к", a.gateway)
        if a.peer:
            print("Amnezia · маршрут UDP к", a.peer, "· резерв SOTA", a.sota or "выключен")
        if a.vpn_start:
            print("Автозапуск · проверенные приложения старого профиля при входе в рабочий стол")
        if files or json.loads(old) != cfg:
            print("Потребуется перезапуск работающего прокси")
        sys.stdout.flush()
        if not a.apply:
            print("Изменений нет. Для установки добавьте --apply.")
            return
        if a.ssh or a.peer or a.gateway:
            subprocess.run(["/usr/bin/sudo", "/usr/bin/python3", "-IB", str(LIB / "routes.py"),
                            "--system", *argv], check=True)
        require(path.read_bytes() == old and
                (not registry.exists() or registry.read_bytes() == (candidate.parent / registry.name).read_bytes()),
                "Профиль изменён. Повторите проверку")
        created = []
        changed = cfg != json.loads(old)
        backup = Path(temp) / "original"
        backup.write_bytes(old)
        try:
            write_new(files, created)
            if changed:
                candidate.replace(path)
            subprocess.run([*ctl, "daemon-reload"], check=True)
            if files or changed:
                subprocess.run([*ctl, "try-restart", UNIT], check=True)
            if a.vpn_start:
                subprocess.run([*ctl, "enable", LOGIN], check=True)
        except BaseException:
            if changed and not candidate.exists():
                backup.replace(path)
            for p in created:
                p.unlink(missing_ok=True)
            subprocess.run([*ctl, "daemon-reload"])
            if files or changed:
                subprocess.run([*ctl, "try-restart", UNIT])
            raise
    print("Настройки применены. Порт SSH и восстановление VPN настраиваются в панели.")


if __name__ == "__main__":
    try:
        options = parse(sys.argv[1:])
        if options.system:
            system(options)
        else:
            user(options, sys.argv[1:])
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        sys.exit(f"MultiPassport · {error}")
