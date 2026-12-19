"""Opt-in Linux route leases. Only typed, local IPv4 selectors cross the socket."""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import signal
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ssh_return as net

IPT = "/usr/sbin/iptables"
PROTO = "245"
LIMIT = 16


def cgroup(uid):
    return f"user.slice/user-{uid}.slice/user@{uid}.service/app.slice/multipassport2.service"


def command(*args, optional=False):
    result = subprocess.run(args, text=True, capture_output=True, timeout=4)
    if result.returncode and not optional:
        raise RuntimeError(result.stderr.strip()[:240] or "Ошибка сетевой команды")
    return result


def nl_fields(payload):
    """Decode bounded NLA records. Never accept a truncated snapshot."""
    fields = {}
    while payload:
        size, kind = struct.unpack_from("=HH", payload)
        if size < 4 or size > len(payload):
            raise ValueError("invalid netlink field")
        fields[kind & 0x3fff] = payload[4:size]
        payload = payload[(size + 3) & ~3:]
    return fields


def original_udp(payload, source):
    # CTA_TUPLE_ORIG, CTA_TUPLE_IP and CTA_TUPLE_PROTO. No reply tuples,
    # payloads, marks or credentials leave the helper.
    original = nl_fields(nl_fields(payload)[1])
    proto = nl_fields(original[2])
    if proto[1] != b"\x11" or proto[2] != struct.pack("!H", source):
        return None
    ips = nl_fields(original[1])
    return (str(ipaddress.IPv4Address(ips[1])), str(ipaddress.IPv4Address(ips[2])),
            struct.unpack("!H", proto[3])[0])


def tracked_udp(source):
    # NETLINK_NETFILTER / IPCTNL_MSG_CT_GET, request a read-only IPv4 dump.
    # Abort on loss or an incomplete dump, even if one match already exists.
    end = time.monotonic() + 0.45
    # During a route change Linux can retain the previous local source in
    # conntrack until it expires. Every flow must have the same remote
    # endpoint, and every source must still be local (checked below).
    endpoint = None
    sources = set()
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12) as sock:
        sock.bind((0, 0))
        sock.sendto(struct.pack("=IHHIIBBH", 20, 0x101, 0x301, 1, 0, socket.AF_INET, 0, 0), (0, 0))
        for _ in range(128):
            left = end - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(left)
            data, _, flags, sender = sock.recvmsg(65536)
            if sender[0] or flags & socket.MSG_TRUNC:
                return None
            while data:
                size, msg, flags, seq, _ = struct.unpack_from("=IHHII", data)
                if size < 16 or size > len(data) or seq != 1 or flags & 0x10:
                    return None
                if msg == 3:  # NLMSG_DONE
                    if size >= 20 and struct.unpack_from("=i", data, 16)[0]:
                        return None
                    return (frozenset(sources), *endpoint) if endpoint else ()
                if msg != 0x100 or size < 20 or data[16] != socket.AF_INET:
                    return None
                flow = original_udp(data[20:size], source)
                if flow:
                    src, host, port = flow
                    if endpoint is not None and endpoint != (host, port):
                        return None
                    endpoint = (host, port)
                    sources.add(src)
                    if len(sources) > LIMIT:
                        return None
                data = data[(size + 3) & ~3:]
    return None


def sole_socket(source, inode, table=Path("/proc/net/udp")):
    matches = []
    with table.open() as lines:
        next(lines, None)
        for line in lines:
            fields = line.split()
            if int(fields[1].split(":")[1], 16) == source:
                matches.append((fields[1].split(":")[0], fields[2], fields[9]))
    return matches == [("00000000", "00000000:0000", inode)]


def udp_destination(source, inode, recent=None):
    # Only the server unit can call this endpoint. Recheck ownership across
    # the snapshot and reject forwarded flows and non-public destinations.
    if type(source) is not int or not 1 <= source <= 65535 or not isinstance(inode, str) or not re.fullmatch("[1-9][0-9]{0,19}", inode):
        return {}
    # Empty, complete conntrack dumps are normal between keepalives. Bridge
    # a short idle period only for this exact socket. Any inconsistent or
    # ambiguous observation invalidates the hint, and hits never renew it.
    key = (source, inode)
    previous = recent.pop(key, None) if recent is not None else None
    try:
        if not sole_socket(source, inode):
            return {}
        flow = tracked_udp(source)
        if flow is None or not sole_socket(source, inode):
            return {}
        now = time.monotonic()
        idle = flow == ()
        if idle:
            if not previous or previous[0] <= now:
                return {}
            expiry, flow = previous
        else:
            expiry = now + 120
        sources, host, port = flow
        addr = ipaddress.IPv4Address(host)
        if not port or not addr.is_global or addr.is_multicast or addr.is_reserved:
            return {}
        links = json.loads(net.ip("-j", "addr", "show", "up"))
        local = {a.get("local") for link in links for a in link.get("addr_info", [])}
        if sources and sources <= local and sole_socket(source, inode):
            if recent is not None:
                if len(recent) >= LIMIT:
                    del recent[next(iter(recent))]
                recent[key] = (expiry, flow)
            if idle:
                return {"host": host, "port": port, "idle": True}
            return {"host": host, "port": port}
    except (OSError, ValueError, IndexError, KeyError, struct.error, subprocess.SubprocessError):
        pass
    return {}


def validate(targets):
    if type(targets) is not list or len(targets) > LIMIT:
        raise ValueError("Неверный список маршрутов")
    for t in targets:
        if type(t) is not dict or set(t) - {"kind", "device", "physical", "protocol", "port", "addresses", "pendingDNS", "prepared"}:
            raise ValueError("Неверные поля")
        kind, dev, ips = t.get("kind"), t.get("device", ""), t.get("addresses", [])
        port, proto = t.get("port", 0), t.get("protocol", "")
        if t == {"kind": "waiting"}:
            continue
        if kind not in ("gateway", "return", "dns", "peer") or type(port) is not int:
            raise ValueError("Неверный тип операции")
        if kind in ("return", "gateway"):
            if not 1 <= port <= 65535 or proto not in ("udp", "tcp"):
                raise ValueError("Нужен порт TCP или UDP")
        elif port or proto != ("udp" if kind == "peer" else ""):
            raise ValueError("Недопустимый порт")
        if type(ips) is not list or len(ips) > 16 or type(t.get("physical", False)) is not bool:
            raise ValueError("Неверные параметры интерфейса")
        if type(t.get("pendingDNS", False)) is not bool or t.get("pendingDNS") and (dev or kind == "return"):
            raise ValueError("Неверный статус DNS")
        if "prepared" in t and (t["prepared"] is not True or kind != "gateway"
                                or not dev or not t.get("physical") or len(ips) != 1):
            raise ValueError("Неверный предварительный маршрут")
        if dev == "":
            if ips or t.get("physical"):
                raise ValueError("Нет интерфейса")
            continue
        if kind == "return" or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", dev) or not ips:
            raise ValueError("Неверный интерфейс")
        for value in ips:
            ip = ipaddress.IPv4Address(value)
            if (str(ip) != value or ip.is_multicast or ip.is_loopback or ip.is_link_local or
                    ip.is_reserved or ip.packed[0] == 0 or kind != "dns" and not ip.is_global):
                raise ValueError("Недопустимый IPv4")
        if len(set(ips)) != len(ips) or kind == "peer" and len(ips) != 1:
            raise ValueError("Проверьте адрес шлюза")


def dns_chains(text):
    # Restrict exceptions to dedicated DNS blocking chains. Never change OUTPUT.
    chains = {}
    for line in text.splitlines():
        fields = shlex.split(line)
        if len(fields) > 2 and fields[0] == "-A" and re.fullmatch(r"[A-Za-z0-9_.-]{1,28}", fields[1]):
            name = fields[1]
            if name.lower().endswith(("blockdns", "dns-block", "dns_block")):
                chains.setdefault(name, []).append(fields[2:])
    return [name for name, rules in chains.items()
            if any("-j" in r and r[r.index("-j")+1] in ("DROP", "REJECT") for r in rules)]


def router_mac(dev, gateway):
    neighbors = json.loads(net.ip("-j", "neigh", "show", gateway, "dev", dev))
    macs = set()
    for n in neighbors:
        mac = (n.get("lladdr") or "").lower()
        if (n.get("dst") == gateway and n.get("dev", dev) == dev and
                re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac) and
                not int(mac[:2], 16) & 1 and mac != "00:00:00:00:00:00" and
                not set(n.get("state") or []) & {"INCOMPLETE", "FAILED", "1", "32", 1, 32}):
            macs.add(mac)
    return next(iter(macs)) if len(macs) == 1 else None


def pinned_resolver(pin, dev, src, addresses, routes=None):
    if (pin.get("device") != dev or pin.get("source") != src or
            sorted(addresses) != pin.get("resolvers", [pin.get("resolver")])):
        return False
    gateway = str(ipaddress.IPv4Address(pin.get("gateway") or pin.get("resolver")))
    if "gateway" in pin:
        path = net.plan(routes or [], 1, lambda name: name == dev)
        if not path or path[1][3] != gateway:
            return False
    try:
        return bool(pin.get("mac")) and router_mac(dev, gateway) == pin["mac"]
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        # Losing neighbour discovery must revoke just the DNS exception.
        return False


def interface_dns(dev):
    resolvers = []
    for tool, *args in (("/usr/bin/resolvectl", "dns", dev),
                        ("/usr/bin/nmcli", "-g", "IP4.DNS", "device", "show", dev)):
        if not Path(tool).exists():
            continue
        result = command(tool, *args, optional=True)
        if result.returncode == 0:
            values = set()
            for value in result.stdout.replace("|", " ").split():
                try:
                    values.add(str(ipaddress.IPv4Address(value)))
                except ValueError:
                    continue
            if values:
                resolvers.append(values)
    return resolvers


def detect_network(routes, links, targets):
    path = net.plan(routes, 1, net.physical)
    if not path:
        raise ValueError("Не найден роутер. Проверьте подключение сервера к Wi-Fi или кабелю.")
    dev, gateway = path[0][3], path[1][3]
    link = next((l for l in links if l.get("ifname") == dev and "UP" in l["flags"]), {})
    sources = [a["local"] for a in link.get("addr_info", []) if str(a["scope"]) in ("global", "0")]
    if not sources or path[2][path[2].index("from")+1] != sources[0] + "/32":
        raise ValueError("Не удалось однозначно определить IPv4 сервера.")
    available = interface_dns(dev)
    if not available:
        raise ValueError("Linux не подтвердил DNS этой сети. Проверьте подключение сервера.")
    addresses = [set(t["addresses"]) for t in targets if t["kind"] == "dns" and t.get("physical")]
    selected = addresses[0] if addresses else available[0]
    if (any(t.get("device") != dev for t in targets if t["kind"] == "dns" and t.get("physical"))
            or any(a != selected for a in addresses) or not selected <= set.union(*available)):
        raise ValueError("DNS маршрута не совпадает с DNS текущей сети. Проверьте подключение.")
    mac = router_mac(dev, gateway)
    if not mac:
        raise ValueError("Не удалось определить MAC роутера. Проверьте связь с ним и повторите проверку.")
    validate([dict(kind="dns", physical=True, device=dev, addresses=sorted(selected))])
    return dict(device=dev, source=sources[0], gateway=gateway, mac=mac, resolvers=sorted(selected))


def dns_rules(uid, dev, src, addresses):
    group = cgroup(uid)
    inode = (Path("/sys/fs/cgroup") / group).stat().st_ino
    if not set(addresses) <= set().union(*interface_dns(dev)):
        return [], "DNS не подтверждён для интерфейса"
    if not Path(IPT).exists():
        return [], "Нет iptables"
    chains = dns_chains(command(IPT, "-w", "2", "-S").stdout)
    if not chains:
        return [], "Нет блокировки DNS"
    if len(chains) != 1:
        return [], "Не найдена однозначная цепочка блокировки DNS"
    entries = []
    for ip in addresses:
        for proto in ("udp", "tcp"):
            entries.append(("dns", chains[0], "-s", src+"/32", "-d", ip+"/32", "-o", dev,
                            "-p", proto, "-m", proto, "--dport", "53", "-m", "cgroup", "--path", group,
                            "-m", "comment", "--comment", f"mp-net-{uid}-{inode}", "-j", "RETURN"))
    return entries, ""


def compile_targets(targets, uid, routes, rules, links, owned, physical=net.physical, dns=dns_rules, pin=None):
    validate(targets)
    entries, rows, selectors = [], [], set()
    for idx, t in enumerate(targets):
        table, pref = str(51900 + idx), str(8800 + idx)
        kind = t["kind"]
        proto, port = t.get("protocol"), str(t.get("port"))
        dev, addresses = t.get("device"), t.get("addresses", [])
        row = {"kind": kind, "device": dev or "", "addresses": addresses, "waiting": ""}
        rows.append(row)
        if kind == "waiting":
            row.update(kind="gateway", waiting="Шлюз VPN не определён")
            continue
        if kind == "gateway":
            row.update(protocol=proto, port=int(port))
            if t.get("prepared"):
                row["prepared"] = True
        if kind == "return":
            path = net.plan(routes, port, physical, table, pref, PROTO, proto)
            if not path:
                row["waiting"] = "Ожидание физического шлюза"
                continue
            dev = row["device"] = path[0][3]
            row["addresses"] = [path[1][3]]
            if any(str(r.get("priority")) == net.PRIORITY and str(r.get("sport")) == port
                   and proto == "tcp" for r in rules):
                raise ValueError("Порт уже обслуживает помощник SSH")
            if (kind, proto, port) in selectors:
                raise ValueError("Повтор порта")
            selectors.add((kind, proto, port))
            batch = path
        else:
            link = next((l for l in links if l["ifname"] == dev and "UP" in l["flags"]), None)
            if not link:
                row["waiting"] = "Ожидание подтверждённого адреса DNS" if t.get("pendingDNS") else "Ожидание интерфейса"
                continue
            sources = [a["local"] for a in link.get("addr_info", []) if str(a["scope"]) in ("global", "0")]
            if not sources or physical(dev) != t.get("physical", False) or (
                    not physical(dev) and "POINTOPOINT" not in link["flags"]):
                raise ValueError("Не подтверждён тип интерфейса")
            if kind == "dns":
                if (physical(dev) and pin is not None and
                        not pinned_resolver(pin, dev, sources[0], addresses, routes)):
                    row["waiting"] = "Домашний шлюз не подтверждён"
                    continue
                batch, row["waiting"] = dns(uid, dev, sources[0], addresses)
                if any(a in entries for a in batch):
                    raise ValueError("Повтор исключения DNS")
                entries.extend(batch)
                continue
            hop = ()
            if physical(dev):
                path = net.plan(routes, 1, lambda name: name == dev)
                if not path:
                    row["waiting"] = "Ожидание шлюза"
                    continue
                hop = ("via", path[1][3])
            batch = []
            for ip in addresses:
                if any(str(r.get("table")) in ("51874", "51875") and
                       r.get("dst", "").split("/")[0] == ip for r in routes):
                    raise ValueError("Шлюз уже обслуживает отдельная служба")
                if any(p == ip and q == proto and (port == v or "None" in (port, v))
                       for p, q, v in selectors):
                    raise ValueError("Совпали адреса двух шлюзов")
                selectors.add((ip, proto, port))
                dst = ip + "/32"
                match = ("uidrange", "0-0") if kind == "peer" else ("dport", port)
                # Keep a more expensive negative route while the selector is
                # installed. Losing the device must not fall through to main.
                batch.extend([("route", "unreachable", dst, "metric", "32000", "table", table, "protocol", PROTO),
                              ("route", dst, *hop, "dev", dev, "metric", "10", "table", table, "protocol", PROTO),
                              ("rule", "pref", pref, "to", dst, "iif", "lo", "ipproto", proto,
                               *match, "lookup", table, "protocol", PROTO)])
        for item in rules + routes:
            if str(item.get("priority")) == pref or str(item.get("table")) == table:
                if not any(matches(a, item) for a in owned):
                    raise ValueError("Приоритет или таблица заняты другой службой")
        entries.extend(batch)
    return entries, rows


def matches(entry, item):
    """ip -N emits numeric scopes, protocol names and host routes without /32."""
    def field(key, default=None):
        return entry[entry.index(key)+1] if key in entry else default

    if entry[0] == "dns" or str(item.get("protocol")) != PROTO:
        return False
    if entry[0] == "route":
        reject = entry[1] == "unreachable"
        types = ("7", "unreachable") if reject else ("1", "unicast")
        return ("priority" not in item and str(item.get("table")) == field("table") and
                item.get("dst", "").removesuffix("/32") == entry[2 if reject else 1].removesuffix("/32") and
                item.get("dev") == field("dev") and item.get("gateway") == field("via") and
                str(item.get("type", "1")) in types and str(item.get("metric", 0)) == field("metric", "0"))
    proto = field("ipproto")
    number = "6" if proto == "tcp" else "17"
    return (str(item.get("priority")) == field("pref") and str(item.get("table")) == field("lookup")
            and item.get("iif") == "lo" and str(item.get("ipproto")) in (proto, number, "ipproto-"+number)
            and item.get("src", "all").removesuffix("/32") == field("from", "all").removesuffix("/32")
            and item.get("dst", "all").removesuffix("/32") == field("to", "all").removesuffix("/32")
            and all(str(item.get(k, "")) == field(k, "") for k in ("sport", "dport"))
            and ((item.get("uid_start"), item.get("uid_end")) ==
                 ((0, 0) if "uidrange" in entry else (None, None))))


def present(a, rules, routes):
    if a[0] == "dns":
        return command(IPT, "-w", "2", "-C", *a[1:], optional=True).returncode == 0
    return any(matches(a, item) for item in (rules if a[0] == "rule" else routes))


def modify(entry, add):
    kind, *args = entry
    if kind == "dns":
        chain, *spec = args
        if add:
            command(IPT, "-w", "2", "-I", chain, "1", *spec)
        elif command(IPT, "-w", "2", "-C", chain, *spec, optional=True).returncode == 0:
            command(IPT, "-w", "2", "-D", chain, *spec)
    else:
        try:
            net.ip(kind, "add" if add else "del", *args)
        except RuntimeError as exc:
            if add or not any(s in str(exc) for s in ("No such process", "No such file", "Cannot find device", "No such device")):
                raise


class Manager:
    def __init__(self, uid, journal, change=modify, replies=None, pin=None, binding_file=None):
        self.replies, self.pin = replies, pin
        self.binding_file, self.policy_pin = binding_file, pin
        self.locked = pin is not None
        self.read_binding()
        self.uid, self.journal, self.change = uid, journal, change
        self.recent_udp = {}
        self.owned, self.rows, self.expiry = [], [], 0
        if journal.exists():
            self.owned = [tuple(a) for a in json.loads(journal.read_text())]
            self.replace([])

    def record(self):
        tmp = self.journal.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.owned))
        tmp.replace(self.journal)

    def replace(self, wanted):
        for a in reversed(self.owned[:]):
            if a not in wanted:
                self.change(a, False)
                self.owned.remove(a)
                self.record()
        for a in wanted:
            if a not in self.owned:
                self.change(a, True)
                self.owned.append(a)
                self.record()
        self.owned = wanted[:]

    def commit(self, wanted):
        old = self.owned[:]
        try:
            self.replace(wanted)
        except Exception:
            self.replace(old)
            raise

    def store_replies(self, targets):
        if self.replies is None:
            return
        pending = [t for t in targets if t["kind"] == "return"]
        data = json.dumps(pending, sort_keys=True)
        if self.replies.exists() and self.replies.read_text() == data:
            return
        tmp = self.replies.with_suffix(".tmp")
        tmp.write_text(data)
        tmp.replace(self.replies)

    def read_binding(self):
        if self.binding_file and self.binding_file.exists():
            saved = json.loads(self.binding_file.read_text())
            # Only Linux root can delegate an existing physicalDNS policy.
            if saved["policy"] == self.policy_pin:
                self.pin, self.locked = saved["pin"], False

    def binding(self, pin):
        if pin and "resolver" in pin:
            pin = dict(device=pin["device"], source=pin["source"], gateway=pin["resolver"],
                       mac=pin["mac"], resolvers=[pin["resolver"]])
        return {"pin": pin, "locked": self.locked}

    def store_binding(self, pin):
        tmp = self.binding_file.with_suffix(".tmp")
        tmp.write_text(json.dumps({"policy": self.policy_pin, "pin": pin}, sort_keys=True))
        tmp.replace(self.binding_file)
        self.pin = pin

    def offline(self):
        # The system operator may keep local service responses available
        # before login. Never persist a user-provided command, DNS or VPN.
        replies = []
        if self.replies is not None and self.replies.exists():
            replies = json.loads(self.replies.read_text())
            validate(replies)
            if any(t["kind"] != "return" for t in replies):
                raise ValueError("Разрешены только ответы локальных служб")
        if replies or self.owned:
            self.handle({"action": "apply", "targets": replies}, offline=True)
        self.rows = []
        self.expiry = time.monotonic() + 10

    def handle(self, q, offline=False):
        if self.locked and not offline:
            self.read_binding()
        if not offline and set(q) == {"action", "source", "inode"} and q["action"] == "udp":
            return udp_destination(q["source"], q["inode"], self.recent_udp)
        if q == {"action": "dnsStatus"} and not offline:
            # Only on opening the add form. Never query iptables in the
            # status path used to verify every new connection.
            if not Path(IPT).exists():
                return {"dnsBlock": "absent"}
            try:
                listing = subprocess.run([IPT, "-S"], capture_output=True, text=True, timeout=0.6, check=True)
                count = len(dns_chains(listing.stdout))
            except (OSError, ValueError, subprocess.SubprocessError):
                return {"dnsBlock": "unknown"}
            return {"dnsBlock": "absent" if not count else "detected" if count == 1 else "ambiguous"}
        if q == {"action": "status"}:
            return {"rows": self.rows, "binding": self.binding(self.pin), "automatic": True}
        if q.get("action") not in ("preview", "apply") or set(q) - {"action", "targets", "reviewed", "bindDNS"}:
            raise ValueError("Неверное действие")
        targets = q["targets"]
        validate(targets)
        routes = json.loads(net.ip("-j", "route", "show", "table", "all"))
        rules = json.loads(net.ip("-j", "rule", "show"))
        links = json.loads(net.ip("-j", "addr", "show", "up"))
        intent, pin = q.get("bindDNS", ""), self.pin
        if intent != "":
            if intent not in ("capture", "clear") or self.locked or not self.binding_file or offline:
                raise ValueError("Изменение привязки DNS недоступно")
            if intent == "clear" and pin is None:
                raise ValueError("Привязка уже снята")
            pin = detect_network(routes, links, targets) if intent == "capture" else None
        wanted, rows = compile_targets(targets, self.uid, routes, rules, links, self.owned,
                                       physical=net.physical, dns=dns_rules, pin=pin)
        plan = [targets, wanted, rows, self.pin, pin, intent]
        digest = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
        if q["action"] == "apply":
            if q.get("reviewed", None if intent else digest) != digest:
                raise ValueError("Сеть изменилась. Проверьте маршруты заново.")
            # A VPN may remove its routes or rebuild its firewall between leases.
            self.owned = [a for a in self.owned if present(a, rules, routes)]
            prior = self.owned[:]
            self.commit(wanted)
            if not offline:
                try:
                    if intent:
                        self.store_binding(pin)
                    else:
                        self.store_replies(targets)
                except Exception:
                    self.commit(prior)
                    raise
            self.rows, self.expiry = rows, time.monotonic() + 90
        return {"rows": rows, "reviewed": digest, "binding": self.binding(pin), "canPrepare": True}


def serve(uid):
    if uid <= 0 or int(os.environ["LISTEN_PID"]) != os.getpid() or os.environ["LISTEN_FDS"] != "1":
        raise RuntimeError("Запуск только через systemd")
    policy_file = Path(f"/etc/multipassport2/network-{uid}.json")
    policy = json.loads(policy_file.read_text()) if policy_file.exists() else {}
    replies = None
    if policy.get("persistentReplies") is True:
        replies = Path(f"/var/lib/multipassport-network-{uid}/replies.json")
    manager = Manager(uid, Path(f"/run/multipassport-network-{uid}/owned.json"),
                      replies=replies, pin=policy.get("physicalDNS"),
                      binding_file=Path(f"/var/lib/multipassport-network-{uid}/dns-binding.json"))
    listener = socket.socket(fileno=3)
    listener.settimeout(2)
    stopping = False

    def stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    try:
        while not stopping:
            if time.monotonic() > manager.expiry:
                try:
                    manager.offline()
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    print("Обратный маршрут:", error, file=sys.stderr)
                    manager.expiry = time.monotonic() + 5
            try:
                conn, _ = listener.accept()
            except socket.timeout:
                continue
            with conn:
                conn.settimeout(2)
                try:
                    pid, owner, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if owner != uid or f"0::/{cgroup(uid)}" not in Path(f"/proc/{pid}/cgroup").read_text().splitlines():
                        raise PermissionError("Только для службы сервера")
                    raw = conn.makefile("rb").readline(32769)
                    if len(raw) > 32768 or not raw.endswith(b"\n"):
                        raise ValueError("Неверный размер запроса")
                    reply = manager.handle(json.loads(raw))
                except Exception as exc:
                    reply = {"failure": str(exc)[:300]}
                try:
                    conn.sendall(json.dumps(reply).encode()+b"\n")
                except OSError:
                    pass
    finally:
        manager.replace([])


def delegate_dns(uid):
    # Called once via sudo on installations with a legacy root-only restriction.
    if os.geteuid() != 0 or uid <= 0:
        raise SystemExit("Запустите multipassport manage-dns от владельца профиля")
    policy = Path(f"/etc/multipassport2/network-{uid}.json")
    pin = json.loads(policy.read_text()).get("physicalDNS") if policy.exists() else None
    if not pin:
        raise SystemExit("Исходной привязки нет. Используйте веб-панель.")
    folder = Path(f"/var/lib/multipassport-network-{uid}")
    if not folder.is_dir() or folder.is_symlink() or folder.stat().st_uid or folder.stat().st_mode & 0o077:
        raise SystemExit("Сначала включите помощник и откройте системные маршруты")
    os.umask(0o077)
    grant_binding(folder / "dns-binding.json", pin)


def grant_binding(path, pin):
    if path.exists() and json.loads(path.read_text())["policy"] == pin:
        print("Управление уже доступно в панели")
        return
    tmp = path.with_suffix(".grant")
    tmp.write_text(json.dumps({"policy": pin, "pin": pin}, sort_keys=True))
    tmp.replace(path)
    print("Привязка DNS сохранена. Обновите страницу системных маршрутов.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--delegate-dns"]:
        delegate_dns(int(os.environ.get("SUDO_UID", "0")))
    else:
        serve(int(sys.argv[1]))
