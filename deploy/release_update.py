"""GitHub Releases updater for the DEB installation. No package URLs from clients."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

LIB = Path(__file__).resolve().parent
PACKAGE = "multipassport-server"
REPO = "lesa80/MultiPassport"
BASE = f"https://github.com/{REPO}/releases"
TAG = re.compile(r"v([0-9]{1,8})\.([0-9]{1,8})\.([0-9]{1,8})(?:-rc\.([1-9][0-9]{0,7}))?")
UNIT = "multipassport2.service"
TRAY = "multipassport-tray.service"


class UpdateError(Exception):
    pass


def require(value, message):
    if not value:
        raise UpdateError(message)


def order(tag):
    m = TAG.fullmatch(tag)
    require(m, "Некорректная версия сервера")
    return (*map(int, m.groups()[:3]), int(m[4]) if m[4] else 100000000)


def deb_version(tag):
    order(tag)
    return tag[1:].replace("-rc.", "~rc")


def command(*args, **kwargs):
    result = subprocess.run(args, text=True, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, **kwargs)
    require(result.returncode == 0, f"Ошибка операции {Path(args[0]).name} ({result.returncode})")
    return result.stdout.strip()


def installed():
    value = command("dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", PACKAGE)
    require(value.startswith("installed "), "Пакет сервера не установлен")
    # A local test DEB is ordered after its base, before the next official release.
    base = re.sub(r"\+local[0-9]+$", "", value.split()[1])
    tag = "v" + base.replace("~rc", "-rc.")
    order(tag)
    return tag


def architecture():
    arch = command("dpkg", "--print-architecture")
    require(arch in ("amd64", "arm64"), "Архитектура не поддерживается")
    return arch


def filename(tag, arch):
    return f"{PACKAGE}_{tag[1:]}_{arch}.deb"


def select(releases, current, arch):
    choices = []
    for row in releases:
        tag = row.get("tag_name", "")
        if row.get("draft") or not TAG.fullmatch(tag) or order(tag) <= order(current):
            continue
        if "-" not in current and (row.get("prerelease") or "-" in tag):
            continue
        if bool(row.get("prerelease")) != ("-" in tag):
            continue
        required = {filename(tag, arch), "SHA256SUMS", "SHA256SUMS.sig", "release-public.pem"}
        if required <= {a.get("name") for a in row.get("assets", [])}:
            choices.append(tag)
    return max(choices, key=order, default="")


def check(current):
    raw = command("curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https",
                  "--max-time", "12", "--max-filesize", "8388608",
                  f"https://api.github.com/repos/{REPO}/releases?per_page=100")
    records = json.loads(raw)
    require(isinstance(records, list), "Нет списка выпусков GitHub")
    return select(records, current, architecture())


def write_json(path, value, public=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        json.dump(value, tmp)
        if public:
            os.fchmod(tmp.fileno(), 0o644)
    os.replace(tmp.name, path)


def read_json(path):
    try:
        return json.loads(path.read_text())
    except (ValueError, OSError):
        return {}


def socket_path(uid):
    return Path(f"/run/multipassport-update-{uid}.sock")


def job_path(uid):
    return socket_path(uid).with_suffix(".json")


def job_status(uid):
    data = read_json(job_path(uid))
    if data.get("running") and time.time() - data["time"] > 1800:
        data.update(running=False, message="Проверьте состояние системной службы обновления")
    return data


def status(refresh=False):
    uid = os.getuid()
    current = installed()
    cache = Path.home() / ".cache/multipassport/releases.json"
    state = read_json(cache)
    if state.get("current") != current:
        state = {"current": current}
    if refresh:
        try:
            latest = check(current)
            state = {"current": current, "available": latest, "checked": int(time.time())}
        except (UpdateError, OSError, ValueError):
            state["error"] = "Не удалось проверить выпуски GitHub. Повторите позже."
        cache.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json(cache, state)
    state["enabled"] = socket_path(uid).is_socket()
    state["job"] = job_status(uid)
    return state


def request(tag):
    state = status()
    require(state["enabled"], "Выполните multipassport enable-updates в терминале сервера.")
    require(tag and tag == state.get("available") and order(tag) > order(state["current"]),
            "Сначала проверьте доступные обновления")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(5)
        client.connect(str(socket_path(os.getuid())))
        client.sendall(tag.encode("ascii") + b"\n")
        require(client.recv(64).strip() == b"OK", "Обновление не принято. Проверьте состояние.")
    return status()


def verified_package(directory, tag, arch, pin):
    """Use a new private directory for each version, including the rollback package."""
    version = deb_version(tag)
    directory.mkdir(mode=0o700)

    def fetch(name, limit):
        target = directory / name
        command("curl", "-qfsSL", "--proto", "=https", "--proto-redir", "=https",
                "--connect-timeout", "15", "--max-time", "180", "--retry", "1",
                "--max-filesize", str(limit), "-o", str(target), f"{BASE}/download/{tag}/{name}")
        require(0 < target.stat().st_size <= limit, "Недопустимый размер файла")
        return target

    key = fetch("release-public.pem", 4096)
    require(hashlib.sha256(key.read_bytes()).hexdigest() == pin, "Изменился ключ подписи")
    sums = fetch("SHA256SUMS", 16384)
    sig = fetch("SHA256SUMS.sig", 4096)
    command("openssl", "dgst", "-sha256", "-verify", str(key), "-signature", str(sig), str(sums))
    name = filename(tag, arch)
    hashes = re.findall(r"^([a-f0-9]{64})  " + re.escape(name) + "$", sums.read_text(), re.M)
    require(len(hashes) == 1, "В манифесте нет однозначной контрольной суммы")
    deb = fetch(name, 134217728)
    require(hashlib.sha256(deb.read_bytes()).hexdigest() == hashes[0], "Повреждён пакет")
    for field, expected in (("Version", version), ("Architecture", arch), ("Package", PACKAGE)):
        require(command("dpkg-deb", "-f", str(deb), field) == expected, "Получен другой пакет")
    return deb


def profile():
    return Path.home() / ".config/multipassport2"


def snapshot():
    root = profile()
    require((root / "exits.json").is_file() and (root / "listener.env").is_file(),
            "Сначала завершите настройку сервера")
    require(not root.is_symlink() and not any(p.is_symlink() for p in root.rglob("*")),
            "Проверьте ссылки в каталоге профиля")
    parent = Path.home() / ".local/state/multipassport/backups"
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=parent))
    shutil.copytree(root, dest / "profile", symlinks=True)
    for f in root.rglob("*"):
        if f.is_file() and not f.name.endswith(".stats"):
            require((dest / "profile" / f.relative_to(root)).read_bytes() == f.read_bytes(),
                    "Во время копирования изменился профиль")
    return dest


def user_command(uid, *args):
    account = pwd.getpwuid(uid)
    env = {"HOME": account.pw_dir, "XDG_RUNTIME_DIR": f"/run/user/{uid}", "PATH": "/usr/bin:/bin",
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"}
    return command(*args, user=uid, group=account.pw_gid, extra_groups=[], cwd="/", env=env, timeout=60)


def active(uid, unit):
    try:
        return user_command(uid, "systemctl", "--user", "is-active", unit) == "active"
    except UpdateError:
        return False


def install(uid, deb, tag, tray):
    command("dpkg", "--install", str(deb))
    require(installed() == tag, "Проверка версии не пройдена")
    command("systemctl", "daemon-reload", timeout=40)
    user_command(uid, "systemctl", "--user", "daemon-reload")
    user_command(uid, "systemctl", "--user", "restart", UNIT)
    if tray:
        user_command(uid, "systemctl", "--user", "restart", TRAY)
    for _ in range(3):
        time.sleep(1)
        require(active(uid, UNIT) and (not tray or active(uid, TRAY)), "Служба не запустилась")
        user_command(uid, "/usr/lib/multipassport/mpctl", "exits", "list")
        user_command(uid, "curl", "-qfsS", "--max-time", "5", "--unix-socket",
                     f"/run/user/{uid}/multipassport2/web.sock", "http://127.0.0.1:18782/", "-o", "/dev/null")


def upgrade(uid, target, progress):
    current = installed()
    require(order(target) > order(current) and ("-" in current or "-" not in target),
            "Недопустимая версия или канал")
    require(active(uid, UNIT), "Служба сервера не запущена")
    tray = active(uid, TRAY)
    arch = architecture()
    pin = (LIB / "release-public.sha256").read_text().strip()
    with tempfile.TemporaryDirectory(dir="/var/tmp" if os.getuid()==0 else None, prefix="multipassport-") as tmp:
        progress("Загрузка и проверка двух подписанных пакетов")
        new = verified_package(Path(tmp) / "new", target, arch, pin)
        old = verified_package(Path(tmp) / "old", current, arch, pin)
        require(installed() == current and active(uid, UNIT), "Состояние сервера изменилось")
        progress("Резервная копия профиля")
        user_command(uid, "/usr/bin/python3", "-IB", str(LIB / "release_update.py"), "snapshot")
        progress("Установка и проверка служб")
        try:
            install(uid, new, target, tray)
        except Exception as exc:
            progress("Восстановление предыдущей версии")
            try:
                install(uid, old, current, tray)
            except Exception as rollback:
                raise UpdateError("Требуется ручное восстановление пакета и проверка служб") from rollback
            raise UpdateError(f"Проверка не пройдена. Восстановлена {current}") from exc


def serve(uid):
    require(os.getuid() == 0 and uid > 0, "Требуется системная служба")
    with socket.socket(fileno=3) as listener:
        listener.setblocking(True)
        client, _ = listener.accept()
    with client, open("/run/multipassport-update.lock", "a") as lock:
        client.settimeout(3)
        _, caller, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == caller, "Недоступно для этого пользователя")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        tag = client.makefile("rb").readline(64).decode("ascii").strip()
        require(order(tag) > order(installed()), "Версия устарела")

        def progress(message, running=True):
            write_json(job_path(uid), {"target": tag, "message": message, "running": running,
                                       "time": int(time.time())}, public=True)

        progress("Начало обновления")
        client.sendall(b"OK\n")
        client.close()
        try:
            upgrade(uid, tag, progress)
            progress(f"Установлена {tag}", False)
        except Exception as exc:
            progress(str(exc) if isinstance(exc, UpdateError) else "Сбой обновления. Проверьте журнал службы.", False)
            raise


def main(args):
    os.umask(0o077)
    action = args[0] if args else "update"
    if action == "serve":
        serve(int(args[1]))
    elif action == "snapshot" and os.getuid():
        print(snapshot())
    elif action in ("status", "check", "start") and os.getuid():
        state = request(args[1]) if action == "start" else status(action == "check")
        print(json.dumps(state))
    elif action == "enable-updates" and os.getuid():
        require((LIB / "release-public.sha256").is_file(), "Установите сервер из DEB")
        subprocess.run(["sudo", "systemctl", "enable", "--now", f"multipassport-update@{os.getuid()}.socket"], check=True)
    elif action == "update" and os.getuid() and args[1:] in ([], ["--check"]):
        info = status(True)
        require("error" not in info, info.get("error"))
        print("Установлена", info["current"])
        tag = info["available"]
        if tag:
            print("Доступна", tag, BASE + "/tag/" + tag)
            if "--check" not in args and input("Установить с перезапуском прокси? [y/N] ").lower() == "y":
                request(tag)
                while True:
                    job = job_status(os.getuid())
                    if not job.get("running"):
                        require(installed() == tag, job.get("message", "Сбой установки"))
                        print(job["message"])
                        break
                    time.sleep(2)
        else:
            print("Новых выпусков сервера нет.")
    else:
        raise UpdateError("Используйте multipassport update [--check] или multipassport enable-updates")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (UpdateError, OSError, subprocess.SubprocessError, ValueError, EOFError) as exc:
        sys.exit(str(exc))
