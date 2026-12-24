"""One explicitly enrolled VPN per Linux account. No web-provided commands."""
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import warnings
from urllib.parse import urlsplit

LIB = Path("/usr/lib/multipassport")
ROOT = Path("/etc/multipassport")
CONFIG = Path.home() / ".config/multipassport2/exits.json"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def output(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL, timeout=4)


def private_write(path, value, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(value)
        os.fchmod(f.fileno(), mode)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def profile_slot(cfg, profile):
    key = profile["id"]
    e = cfg["exits"].get(key, {})
    if (e.get("type") != "vpn" or e.get("service") != profile["unit"]
            or e.get("autoLink") != "unit:" + profile["unit"]
            or cfg["exits"].get(e.get("transport"), {}).get("type") != "physical"
            or cfg.get("health", {}).get(key, {}).get("autoReconnect")):
        return None
    active = [r for r in cfg["systemRoutes"] if not r.get("disabled")]
    for i, r in enumerate(active):
        if r["kind"] == "gateway" and r.get("auto") and r.get("exit") == key:
            return i
    return None


def valid_endpoint(host, address):
    ip = ipaddress.IPv4Address(address)
    return (ip.is_global and not ip.is_multicast and not ip.is_reserved and
            len(host) <= 253 and "." in host and
            all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", label) for label in host.split(".")))


def route(address, slot):
    rows = json.loads(output("ip", "-j", "-4", "route", "get", address,
                             "ipproto", "tcp", "dport", "443"))
    row = rows[0]
    if (str(row.get("table")) == str(51900 + slot) and row.get("prefsrc") and
            Path("/sys/class/net", row["dev"], "device").exists()):
        return row["prefsrc"]
    return ""


def safe_binary(path):
    for part in (path, *path.parents):
        info = part.lstat()
        require(not part.is_symlink() and info.st_uid == 0 and not info.st_mode & 0o022,
                "Небезопасный путь клиента VPN")
    require(path.is_file() and os.access(path, os.X_OK), "Клиент недоступен")


class NGate:
    """Vendor-specific protocol. Routing and launch policy use no display names."""
    kind = "ngate-console"
    executable = Path("/opt/cprongate/ngateconsoleclient")
    desktop = executable.with_name("ngateclient")
    unit = "ngatetun.service"

    @classmethod
    def discover(cls):
        safe_binary(cls.executable)
        fields = {}
        for line in (Path.home() / ".config/Crypto Pro/NGateClient.conf").read_text().splitlines():
            key, _, v = line.partition("=")
            if key in (r"1\url", r"1\username", "size"):
                fields[key] = v
        url = urlsplit(fields[r"1\url"])
        require(fields.get("size") == "1" and url.scheme == "https" and url.hostname
                and not url.username and not url.password and url.port in (None, 443)
                and url.path in ("", "/") and not url.query and not url.fragment,
                "Нужен один профиль клиента с адресом HTTPS")
        cfg = json.loads(CONFIG.read_text())
        matches = [(key, profile_slot(cfg, {"id": key, "unit": cls.unit})) for key in cfg["exits"]]
        matches = [(key, slot) for key, slot in matches if slot is not None]
        require(len(matches) == 1, "Нужен один выход с автоматическим прямым маршрутом")
        key, slot = matches[0]
        addresses = set()
        for line in output("ss", "-Hntp4", "state", "established").splitlines():
            columns = line.split()
            for pid in re.findall(r"pid=(\d+),", line):
                try:
                    exe = Path(os.readlink("/proc/" + pid + "/exe"))
                except OSError:
                    continue
                if exe not in (cls.desktop, cls.executable):
                    continue
                address, port = columns[3].rsplit(":", 1)
                if (port == "443" and valid_endpoint(url.hostname, address) and
                        route(address, slot) == columns[2].split(":")[0].split("%")[0]):
                    addresses.add(address)
        require(len(addresses) == 1, "Сначала подключите клиент напрямую к одному шлюзу")
        return dict(adapter=cls.kind, id=key, unit=cls.unit, host=url.hostname, port=443,
                    address=addresses.pop(), login=fields[r"1\username"])

    @staticmethod
    def ini(profile, login, password):
        require(re.fullmatch(r"[a-zA-Z0-9._@-]{1,128}", login), "Проверьте логин")
        require(password and not any(ord(ch) < 32 for ch in password), "Проверьте пароль")
        # Qt QSettings reserves a leading @ and interprets backslash escapes.
        value = password.replace("\\", "\\\\").replace('"', '\\"')
        if value.startswith("@"):
            value = "@" + value
        return ('[General]\nurl=https://' + profile["host"] + '\nusername=' + login +
                '\npassword="' + value + '"\nkeepSession=false\nverbose=0\njournalVerbose=0\n').encode()

    @classmethod
    def start(cls):
        safe_binary(cls.executable)
        path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "client.ini"
        require(path.is_file(), "Нет защищённых учётных данных")
        return subprocess.Popen([str(cls.executable), "-N", "-c", str(path), "-l", "/dev/null"],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, close_fds=True)


ADAPTERS = {NGate.kind: NGate}


def enroll():
    warnings.simplefilter("error", getpass.GetPassWarning)
    uid = int(os.environ["SUDO_UID"])
    require(os.getuid() == 0 and uid > 0, "Запустите через sudo от владельца профиля")
    data = json.loads(sys.stdin.buffer.read(4096))
    login = data.pop("login")
    adapter = ADAPTERS[data["adapter"]]
    safe_binary(adapter.executable)
    require(set(data) == {"adapter", "unit", "id", "host", "address", "port"} and data["port"] == 443 and
            data["unit"] == adapter.unit and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", data["id"])
            and valid_endpoint(data["host"], data["address"]) and
            re.fullmatch(r"[a-zA-Z0-9._@-]{1,128}", login), "Проверьте данные профиля")
    print(f"VPN · https://{data['host']} · {data['address']} · {login} · {data['unit']}", flush=True)
    with open("/dev/tty", "r") as tty:
        require(tty.isatty(), "Нужен терминал")
        print("Если шлюз и логин верны, нажмите Enter. Для отмены нажмите Ctrl+C.", flush=True)
        require(tty.readline() == "\n", "Отменено")
        secret = getpass.getpass("Пароль VPN (ввод скрыт): ")
        require(secret == getpass.getpass("Повторите пароль VPN: "), "Пароли не совпали")
    raw = adapter.ini(data, login, secret)
    encrypted = subprocess.run(["/usr/bin/systemd-creds", "encrypt", "--with-key=host",
                                "--name=client.ini", "-", "-"], input=raw,
                               stdout=subprocess.PIPE, check=True).stdout
    require(len(encrypted) > 50, "Ошибка шифрования")
    directory = ROOT / f"managed-{uid}"
    for p in (ROOT, directory):
        if not p.exists():
            p.mkdir(mode=0o755)
            p.chmod(0o755)
        require(not p.is_symlink() and p.stat().st_uid == 0 and not p.stat().st_mode & 0o022,
                "Неверные права каталога")
    old = directory / "profile.json"
    if old.exists():
        require(json.loads(old.read_text()) == data, "Сначала отключите и удалите прежнюю привязку")
    # The binding applies only to this service namespace. Keep DNS and TLS names intact.
    hosts = Path("/etc/hosts").read_text()
    require(not any(data["host"] in ln.split("#")[0].lower().split()[1:] for ln in hosts.splitlines()),
            "Имя шлюза уже задано в /etc/hosts")
    private_write(directory / "hosts", (hosts + "\n" + data["address"] + " " + data["host"] + "\n").encode(), 0o644)
    private_write(directory / "profile.json", json.dumps(data).encode(), 0o644)
    private_write(directory / "encrypted", encrypted)
    print("Зашифрованный профиль сохранён на этом сервере.")


def tunnel(unit):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(1)
        s.connect(f"/run/multipassport-links-{os.getuid()}.sock")
        return any(item["unit"] == unit for item in json.loads(s.recv(32768)))


def foreign(adapter, child=None):
    for p in Path("/proc").iterdir():
        if not p.name.isdecimal() or child and p.name == str(child.pid):
            continue
        try:
            if Path(os.readlink(p / "exe")) in (adapter.desktop, adapter.executable):
                return True
        except OSError:
            continue
    return False


class Policy:
    def __init__(self, path):
        self.path = path
        self.data = (json.loads(path.read_text()) if path.exists() else
                     dict(auto=True, paused=False, blocked=False, last=0))
        self.wanted = self.data["auto"] and not self.data["paused"] and not self.data["blocked"]

    def save(self, **changes):
        self.data.update(changes)
        private_write(self.path, json.dumps(self.data).encode())

    def action(self, action, live, now):
        if action == "enable":
            self.save(auto=True)
        elif action == "disable":
            self.save(auto=False)
        elif action == "disconnect":
            self.save(paused=True, blocked=False)
            self.wanted = False
        elif action == "reconnect":
            require(live and not self.data["blocked"] and now >= self.data["last"] + 60,
                    "Дождитесь подтверждения и конца паузы")
            self.save(paused=False)
            self.wanted = True
        elif action == "connect":
            require(not live and not self.wanted and now >= self.data["last"] + 60,
                    "Проверьте состояние и дождитесь конца паузы")
            self.save(paused=False, blocked=False)
            self.wanted = True
        else:
            raise ValueError("Неизвестная команда")

    def begin(self, now):
        # Even an abrupt service restart must not repeat an unconfirmed push.
        self.save(blocked=True, last=now)

    def ended(self, confirmed):
        retry = confirmed and self.data["auto"] and not self.data["paused"]
        self.save(blocked=not confirmed)
        self.wanted = retry


class Controller:
    def __init__(self, profile, policy):
        self.profile = profile
        self.adapter = ADAPTERS[profile["adapter"]]
        self.policy = policy
        self.process = None
        self.phase = "idle"
        self.since = self.started = self.first_up = self.lost = 0
        self.confirmed = False
        self.restart_requested = False

    def state(self, phase):
        if phase != self.phase:
            self.phase = phase
            self.since = int(time.time())
            print("VPN", phase, flush=True)

    def status(self):
        return dict(id=self.profile["id"], unit=self.profile["unit"],
                    phase=self.phase, auto=self.policy.data["auto"],
                    wanted=self.policy.wanted, since=self.since,
                    retryAt=int(self.policy.data["last"] + 60),
                    running=self.process is not None)

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=4)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process = None

    def handle(self, q):
        require(set(q) == {"id", "action"} and q["id"] == self.profile["id"], "Профиль недоступен")
        if q["action"] != "status":
            if q["action"] == "reconnect":
                require(self.phase == "connected" and self.confirmed and not self.restart_requested,
                        "Сначала дождитесь подключения")
            self.policy.action(q["action"], self.process is not None, time.time())
            if q["action"] == "reconnect":
                self.restart_requested = True
                self.state("preparing")
            elif q["action"] == "disconnect":
                self.state("stopping")
            elif q["action"] == "connect":
                self.state("preparing")
        return self.status()

    def tick(self):
        policy, p = self.policy, self.profile
        if self.restart_requested:
            self.restart_requested = False
            self.stop()
        if not policy.wanted:
            self.stop()
            return self.state("blocked" if policy.data["blocked"] else "idle")
        if self.process and self.process.poll() is not None:
            self.process = None
            policy.ended(self.confirmed)
            return self.state("retry" if policy.wanted else "blocked" if policy.data["blocked"] else "idle")
        now = time.monotonic()
        if self.process and not self.confirmed and now - self.started > 120:
            self.stop()
            policy.ended(False)
            return self.state("blocked")
        slot = profile_slot(json.loads(CONFIG.read_text()), p)
        if slot is None:
            self.stop()
            policy.ended(False)
            return self.state("mismatch")
        if not self.process:
            if policy.data["last"] + 60 > time.time():
                return self.state("retry")
            if foreign(self.adapter) or tunnel(p["unit"]):
                return self.state("other")
            self.state("preparing")
            if output("systemctl", "is-active", p["unit"]).strip() != "active":
                return
            if not route(p["address"], slot):
                return
            # Confirm the private hosts mapping before the client sees credentials.
            ips = {x[4][0] for x in socket.getaddrinfo(p["host"], 443, socket.AF_INET)}
            if ips != {p["address"]}:
                return self.state("mismatch")
            policy.begin(time.time())
            try:
                self.process = self.adapter.start()
            except (OSError, ValueError):
                policy.ended(False)
                return self.state("blocked")
            self.started, self.first_up, self.confirmed, self.lost = now, 0, False, 0
            return self.state("auth")
        if not tunnel(p["unit"]):
            self.first_up = 0
            if self.confirmed:
                self.lost = self.lost or now
                if now - self.lost >= 120:
                    self.stop()
                    policy.ended(True)
                    return self.state("retry" if policy.wanted else "idle")
            return self.state("recovering" if self.confirmed else "auth")
        self.lost = 0
        if not self.first_up:
            self.first_up = now
        if not self.confirmed and now - self.first_up >= 15:
            self.confirmed = True
            policy.save(blocked=False)
        self.state("connected")


def serve():
    uid = os.getuid()
    require(uid > 0, "Нужен пользователь")
    profile = json.loads((ROOT / f"managed-{uid}/profile.json").read_text())
    ctl = Controller(profile, Policy(Path(os.environ["STATE_DIRECTORY"]) / "policy.json"))
    path = Path(os.environ["RUNTIME_DIRECTORY"]) / "control"
    path.unlink(missing_ok=True)
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(path))
        listener.listen(8)
        deadline = 0
        while True:
            if time.monotonic() >= deadline:
                try:
                    ctl.tick()
                except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError, IndexError):
                    ctl.state("waiting")
                deadline = time.monotonic() + (4 if ctl.phase == "connected" else 1)
            listener.settimeout(max(0.01, deadline - time.monotonic()))
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(0.4)
                if struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1] != uid:
                    continue
                try:
                    line = conn.makefile("rb").readline(512)
                    request = json.loads(line)
                    reply = ctl.handle(request)
                    if request["action"] != "status":
                        deadline = 0
                except (OSError, ValueError, TypeError, KeyError):
                    reply = {"phase": "rejected"}
                try:
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError:
                    pass


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ["serve"]:
        serve()
    elif sys.argv[1:] == ["discover"]:
        print(json.dumps(NGate.discover()))
    elif sys.argv[1:] == ["enroll"]:
        enroll()
    else:
        sys.exit("discover | enroll | serve")
