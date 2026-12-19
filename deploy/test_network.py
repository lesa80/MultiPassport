import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import network as net


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.routes = [
            dict(dst="default", dev="lan", gateway="192.168.8.1", metric=20),
            dict(dst="192.168.8.0/24", dev="lan", scope="253", prefsrc="192.168.8.55"),
        ]
        self.links = [
            dict(ifname="lan", flags=["UP"], addr_info=[dict(scope="0", local="192.168.8.55")]),
            dict(ifname="vpn8", flags=["UP", "POINTOPOINT"], addr_info=[dict(scope="0", local="10.1.0.1")]),
        ]
        self.reply = dict(kind="return", port=2345, protocol="udp")
        self.peer = dict(kind="peer", device="vpn8", protocol="udp", addresses=["1.1.1.1"])
        self.gateway = dict(kind="gateway", device="lan", physical=True,
                            protocol="tcp", port=443, addresses=["8.8.8.8"])

    def plan(self, targets, rules=None, owned=None):
        return net.compile_targets(targets, 1000, self.routes, rules or [], self.links,
                                   owned or [], lambda d: d == "lan")

    def test_prepared_only_marks_a_single_physical_gateway(self):
        original, _ = self.plan([self.gateway])
        prepared = dict(self.gateway, prepared=True)
        steps, rows = self.plan([prepared])
        self.assertEqual(steps, original)
        self.assertTrue(rows[0]["prepared"])
        for invalid in [dict(prepared, physical=False), dict(prepared, prepared=1),
                        dict(prepared, addresses=["8.8.8.8", "1.1.1.1"]),
                        dict(self.reply, prepared=True), dict(self.peer, prepared=True)]:
            with self.assertRaises(ValueError):
                net.validate([invalid])

    def test_paths(self):
        steps, rows = self.plan([self.reply, self.peer, self.gateway])
        self.assertEqual([r["device"] for r in rows], ["lan", "vpn8", "lan"])
        self.assertIn("192.168.8.55/32", steps[2])
        self.assertIn("sport", steps[2])
        self.assertIn("2345", steps[2])
        self.assertIn("udp", steps[2])
        self.assertIn("unreachable", steps[3])
        self.assertIn("0-0", steps[5])
        self.assertIn("192.168.8.1", steps[7])
        self.assertIn("dport", steps[8])
        self.assertNotIn("main", str(steps))
        self.links.pop()
        steps, rows = self.plan([self.reply, self.peer])
        self.assertTrue(rows[1]["waiting"])
        self.assertEqual(steps, self.plan([self.reply])[0])

    def test_no_adoption_or_overlap(self):
        for targets in ([self.reply, self.reply], [self.gateway, self.gateway],
                        [dict(self.peer, addresses=["127.0.0.1"])], [dict(self.peer, device="../../x")],
                        [dict(self.reply, port=True)], [dict(self.reply, cmd="true")], [self.peer]*17):
            with self.assertRaises(ValueError):
                self.plan(targets)
        for item in (dict(table="51900"), dict(priority=8800), dict(table="51900", protocol="245")):
            with self.assertRaises(ValueError):
                self.plan([self.gateway], [item])
        self.routes.append(dict(table="51874", dst="8.8.8.8"))
        with self.assertRaises(ValueError):
            self.plan([self.gateway])

    def test_dns_status_read_only(self):
        with TemporaryDirectory() as tmp:
            journal = Path(tmp) / "owned"
            m = net.Manager(1000, journal, change=Mock())
            with patch.object(Path, "exists", return_value=True), patch.object(net.subprocess, "run") as run:
                for rules, expected in [("-A OTHER -j DROP", "absent"),
                                        ("-A X.blockDNS -j REJECT", "detected"),
                                        ("-A A.blockDNS -j DROP\n-A B.dns-block -j REJECT", "ambiguous")]:
                    run.return_value = Mock(stdout=rules)
                    self.assertEqual(m.handle({"action":"dnsStatus"}), {"dnsBlock":expected})
                    self.assertEqual(run.call_args[0][0], [net.IPT, "-S"])
                run.side_effect = OSError()
                self.assertEqual(m.handle({"action":"dnsStatus"}), {"dnsBlock":"unknown"})
                with self.assertRaises(ValueError):
                    m.handle({"action":"dnsStatus","targets":[]})
            m.change.assert_not_called()
            self.assertFalse(journal.exists())

    def test_dns_exact_scope(self):
        chain = "firewall.blockDNS"
        text = f"-A OUTPUT -j DROP\n-A {chain} -p udp --dport 53 -j REJECT"
        self.assertEqual(net.dns_chains(text), [chain])
        self.assertFalse(net.dns_chains("-A CUSTOM -j DROP"))
        def fake(tool, *args, **kwargs):
            return Mock(returncode=0, stdout=text if tool == net.IPT else "Link 2 (lan): 192.168.8.1")
        with patch.object(net, "command", fake), patch.object(Path, "exists", return_value=True), \
                patch.object(Path, "stat", return_value=Mock(st_ino=52)):
            entries, error = net.dns_rules(1000, "lan", "192.168.8.55", ["192.168.8.1"])
            self.assertFalse(error)
            self.assertEqual(len(entries), 2)
            for entry in entries:
                for value in (chain, "RETURN", "53", net.cgroup(1000), "192.168.8.1/32", "192.168.8.55/32"):
                    self.assertIn(value, entry)
            self.assertFalse(net.dns_rules(1000, "lan", "192.168.8.55", ["1.1.1.1"])[0])

    def test_rollback_and_restart(self):
        active = []
        def change(a, add):
            if add and a[0] == "rule" and "443" in a:
                raise RuntimeError("test")
            (active.append if add else active.remove)(a)
        with TemporaryDirectory() as folder:
            path = Path(folder)/"journal"
            manager = net.Manager(1000, path, change)
            old = self.plan([self.reply])[0]
            manager.commit(old)
            manager.commit(old)
            self.assertEqual(old, active)
            with self.assertRaises(RuntimeError):
                manager.commit(self.plan([self.gateway])[0])
            self.assertEqual(active, old)
            net.Manager(1000, path, change)
            self.assertEqual(active, [])

    def test_preview_stale(self):
        with TemporaryDirectory() as folder, patch.object(net.net, "ip", return_value=json.dumps([])):
            change = Mock()
            manager = net.Manager(1000, Path(folder)/"journal", change)
            result = manager.handle(dict(action="preview", targets=[self.reply]))
            self.assertTrue(result["rows"][0]["waiting"])
            with self.assertRaises(ValueError):
                manager.handle(dict(action="apply", targets=[], reviewed=result["reviewed"]))
            change.assert_not_called()

    def test_pinned_physical_dns(self):
        pin = dict(device="lan", source="192.168.8.55", resolver="192.168.8.1", mac="aa:bb:cc:dd:ee:ff")
        target = dict(kind="dns", device="lan", physical=True, addresses=[pin["resolver"]])
        dns = Mock(return_value=([], "ready"))
        with patch.object(net.net, "ip") as ip:
            for mac in ["aa:bb:cc:dd:ee:00", pin["mac"]]:
                ip.return_value = json.dumps([dict(dst=pin["resolver"], lladdr=mac)])
                _, rows = net.compile_targets([target], 1000, self.routes, [], self.links, [],
                                              lambda d: True, dns, pin)
                self.assertEqual(rows[0]["waiting"] == "ready", mac == pin["mac"])
            self.assertEqual(dns.call_count, 1)
            self.assertFalse(net.pinned_resolver(pin, "lan", pin["source"], ["1.1.1.1"]))

    def test_offline_keeps_only_replies(self):
        with TemporaryDirectory() as folder:
            p = Path(folder)
            m = net.Manager(1000, p/"journal", Mock(), replies=p/"replies.json")
            m.store_replies([self.reply, self.peer, self.gateway])
            with patch.object(m, "handle") as apply:
                m.offline()
                apply.assert_called_once_with({"action": "apply", "targets": [self.reply]}, offline=True)
            m.store_replies([])
            self.assertEqual(json.loads(m.replies.read_text()), [])
            m.replies.write_text(json.dumps([self.peer]))
            with self.assertRaises(ValueError):
                m.offline()

    def test_capture_reload_match_clear_and_rollback(self):
        target = dict(kind="dns", device="lan", physical=True, addresses=["192.168.8.1"])
        neighbors = [dict(dst="192.168.8.1", lladdr="aa:bb:cc:dd:ee:ff", state=["STALE"])]
        def kernel(*args):
            return json.dumps(dict(route=self.routes, rule=[], addr=self.links, neigh=neighbors)[args[1]])
        with TemporaryDirectory() as folder, patch.object(net.net, "ip", kernel), \
                patch.object(net.net, "physical", lambda dev: dev == "lan"), \
                patch.object(net, "interface_dns", return_value=[{"192.168.8.1"}]), \
                patch.object(net, "dns_rules", return_value=([], "Нет блокировки DNS")):
            p = Path(folder)
            def create(pin=None):
                return net.Manager(1000, p/"journal", Mock(), binding_file=p/"binding.json", pin=pin)
            m = create()
            capture = dict(action="preview", bindDNS="capture", targets=[target])
            plan = m.handle(capture)
            self.assertIsNone(m.pin)
            self.assertFalse(m.binding_file.exists())
            pin = plan["binding"]["pin"]
            self.assertEqual(pin, dict(device="lan", source="192.168.8.55", gateway="192.168.8.1",
                                       mac=neighbors[0]["lladdr"], resolvers=["192.168.8.1"]))
            apply = dict(capture, action="apply", reviewed=plan["reviewed"])
            with self.assertRaises(ValueError):
                m.handle(dict(capture, action="apply"))
            with self.assertRaises(ValueError):
                m.handle(dict(capture, mac="00:11:22:33:44:55"))
            neighbors[0]["lladdr"] = "aa:bb:cc:dd:ee:00"
            with self.assertRaises(ValueError):
                m.handle(apply)
            self.assertIsNone(m.pin)
            neighbors[0]["lladdr"] = pin["mac"]
            m.handle(apply)
            m = create()
            self.assertEqual(m.handle({"action":"status"})["binding"]["pin"], pin)
            self.assertFalse(m.locked)
            lease = dict(action="apply", targets=[target])
            neighbors[0]["state"] = ["FAILED"]
            self.assertEqual(m.handle(lease)["rows"][0]["waiting"], "Домашний шлюз не подтверждён")
            with self.assertRaises(ValueError):
                m.handle(capture)
            neighbors[0]["state"] = ["REACHABLE"]
            self.routes[0]["gateway"] = "192.168.8.2"
            self.assertEqual(m.handle(lease)["rows"][0]["waiting"], "Домашний шлюз не подтверждён")
            self.routes[0]["gateway"] = pin["gateway"]
            self.assertNotEqual(m.handle(lease)["rows"][0]["waiting"], "Домашний шлюз не подтверждён")
            self.assertEqual(create().pin, pin)
            clear = dict(capture, bindDNS="clear")
            approved = dict(clear, action="apply", reviewed=m.handle(clear)["reviewed"])
            with patch.object(m, "store_binding", side_effect=OSError("full")), self.assertRaises(OSError):
                m.handle(approved)
            self.assertEqual(create().pin, pin)
            m.handle(approved)
            self.assertIsNone(create().pin)
            legacy = dict(device="lan", source=pin["source"], mac=pin["mac"], resolver=pin["gateway"])
            m = create(legacy)
            self.assertTrue(m.locked)
            with self.assertRaises(ValueError):
                m.handle(clear)
            net.grant_binding(m.binding_file, legacy)
            state = m.handle({"action":"status"})["binding"]
            self.assertFalse(state["locked"])
            self.assertEqual(state["pin"], pin)
            self.assertTrue(create(dict(legacy, source="192.168.8.77")).locked)
            # Re-running the migration must not undo an explicit decision in the panel.
            m.store_binding(None)
            net.grant_binding(m.binding_file, legacy)
            self.assertIsNone(create(legacy).pin)

    def test_binding_checks_all_dns_and_never_applies_to_vpn(self):
        with patch.object(net.net, "physical", lambda dev: dev == "lan"), \
                patch.object(net, "router_mac", return_value="aa:bb:cc:dd:ee:ff"), \
                patch.object(net, "interface_dns", return_value=[{"192.168.8.2", "192.168.8.3"}]):
            pin = net.detect_network(self.routes, self.links, [])
            self.assertEqual(pin["resolvers"], ["192.168.8.2", "192.168.8.3"])
            self.assertTrue(net.pinned_resolver(pin,"lan",pin["source"],pin["resolvers"][::-1],self.routes))
            for key, value in (("source", "192.168.8.56"), ("device", "wlan"), ("mac", "aa:aa:aa:aa:aa:aa"),
                               ("resolvers", ["192.168.8.2"])):
                self.assertFalse(net.pinned_resolver(dict(pin, **{key:value}), "lan", pin["source"],
                                                     pin["resolvers"], self.routes))
            with self.assertRaises(ValueError):
                net.detect_network(self.routes, self.links, [dict(kind="dns", physical=True, device="lan", addresses=["8.8.8.8"])])
            vpn = dict(kind="dns", device="vpn8", addresses=["10.1.0.2"])
            dns = Mock(return_value=([], "ok"))
            _, rows = net.compile_targets([vpn], 1000, self.routes, [], self.links, [], lambda d: d=="lan", dns, pin)
            self.assertEqual(rows[0]["waiting"],"ok")


    def test_network_change_revokes_only_dns_exception(self):
        pin = dict(device="lan", source="192.168.8.55", gateway="192.168.8.1",
                   resolvers=["192.168.8.1"], mac="aa:bb:cc:dd:ee:ff")
        target = dict(kind="dns", device="lan", physical=True, addresses=pin["resolvers"])
        lease = dict(action="apply", targets=[self.reply, target])
        def kernel(*args):
            return json.dumps(dict(route=self.routes, rule=[], addr=self.links)[args[1]])
        active = []
        def modify(entry, add):
            (active.append if add else active.remove)(entry)
        entries = [("dns", "test", proto) for proto in ("tcp", "udp")]
        with TemporaryDirectory() as folder, patch.object(net.net, "ip", kernel), \
                patch.object(net.net, "physical", lambda dev: dev == "lan"), \
                patch.object(net, "router_mac", return_value=pin["mac"]) as mac, \
                patch.object(net, "present", return_value=True), \
                patch.object(net, "dns_rules", return_value=(entries, "")):
            m = net.Manager(1000, Path(folder)/"journal", modify, pin=pin)
            m.handle(lease)
            self.assertTrue(all(e in active for e in entries))
            mac.return_value = None
            m.handle(lease)
            self.assertEqual(active, self.plan([self.reply])[0])
            mac.return_value = pin["mac"]
            m.handle(lease)
            self.assertTrue(all(e in active for e in entries))

    def test_auto_waiting_and_switch(self):
        waiting = {"kind": "waiting"}
        steps, rows = self.plan([waiting, self.reply])
        self.assertTrue(rows[0]["waiting"])
        self.assertEqual(rows[0]["kind"], "gateway")
        self.assertIn("51901", steps[0])
        with self.assertRaises(ValueError):
            self.plan([dict(waiting, port=1)])
        old, rows = self.plan([self.gateway, self.reply])
        self.assertEqual((rows[0]["protocol"], rows[0]["port"]), ("tcp", 443))
        new, rows = self.plan([dict(self.gateway, addresses=["1.1.1.1"]), self.reply])
        self.assertNotIn("8.8.8.8/32", str(new))
        self.assertEqual(old[-len(steps):], steps)
        self.assertEqual(new[-len(steps):], steps)

    def test_kernel_udp_tuple(self):
        import struct

        def attr(kind, value):
            return struct.pack("=HH", len(value)+4, kind) + value + bytes((-len(value))%4)

        ip = attr(1, bytes([192,168,42,3])) + attr(2, bytes([1,1,1,1]))
        udp = attr(1, b"\x11") + attr(2, struct.pack("!H", 53001)) + attr(3, struct.pack("!H", 40123))
        original = attr(1, attr(1, ip) + attr(2, udp))
        self.assertEqual(net.original_udp(original, 53001), ("192.168.42.3", "1.1.1.1", 40123))
        self.assertIsNone(net.original_udp(original, 40123))
        with self.assertRaises(ValueError):
            net.original_udp(original[:-1], 53001)
        with patch.object(net, "sole_socket", side_effect=[True,False]), patch.object(net, "tracked_udp", return_value=(frozenset(["192.168.42.3"]),"1.1.1.1",40123)):
            self.assertEqual(net.udp_destination(53001, "246"), {})

    def test_udp_dump_requires_complete_unique_flow(self):
        import struct

        def attr(key, value):
            return struct.pack("=HH", len(value)+4, key) + value + bytes((-len(value))%4)

        def record(port, source=3, host=1):
            ip = attr(1, bytes([192, 168, 42, source])) + attr(2, bytes([1, 1, 1, host]))
            udp = attr(1, b"\x11") + attr(2, struct.pack("!H", 53001)) + attr(3, struct.pack("!H", port))
            data = attr(1, attr(1, ip) + attr(2, udp))
            return struct.pack("=IHHIIBBH", len(data)+20, 0x100, 2, 1, 0, 2, 0, 0) + data

        done = struct.pack("=IHHIIi", 20, 3, 2, 1, 0, 0)
        with patch.object(net.socket, "AF_NETLINK", 16, create=True), patch.object(net.socket, "socket") as create:
            sock = create.return_value.__enter__.return_value
            for data, expected in [(record(443)+done, ({"192.168.42.3"}, "1.1.1.1", 443)),
                                   (record(443)+record(443, 4)+done, ({"192.168.42.3", "192.168.42.4"}, "1.1.1.1", 443)),
                                   (record(443)+record(443, 4, 2)+done, None),
                                   (record(443)+record(8443)+done, None),
                                   (done, ())]:
                sock.recvmsg.return_value = (data, [], 0, (0, 0))
                self.assertEqual(net.tracked_udp(53001), expected)
            sock.recvmsg.return_value = (record(443)+done[:4], [], 0, (0, 0))
            with self.assertRaises(struct.error):
                net.tracked_udp(53001)
            sock.recvmsg.return_value = (record(443)+done, [], net.socket.MSG_TRUNC, (0, 0))
            self.assertIsNone(net.tracked_udp(53001))

    def test_udp_source_changes_only_between_local_addresses(self):
        with patch.object(net, "sole_socket", return_value=True) as own, \
                patch.object(net, "tracked_udp") as read, \
                patch.object(net.net, "ip", return_value=json.dumps(self.links)):
            read.return_value = ({"192.168.8.55", "10.1.0.1"}, "1.1.1.1", 443)
            self.assertEqual(net.udp_destination(53001, "246"), {"host": "1.1.1.1", "port": 443})
            read.return_value = ({"192.168.8.55", "10.1.0.8"}, "1.1.1.1", 443)
            self.assertEqual(net.udp_destination(53001, "246"), {})
            read.return_value = ({"192.168.8.55"}, "1.1.1.1", 443)
            own.side_effect = [True, True, False]
            self.assertEqual(net.udp_destination(53001, "246"), {})

    def test_idle_udp_requires_complete_snapshot_same_socket_and_bounded_age(self):
        cache = {}
        flow = ({"192.168.8.55"}, "1.1.1.1", 443)
        with patch.object(net, "sole_socket", return_value=True), \
                patch.object(net, "tracked_udp") as read, \
                patch.object(net.time, "monotonic") as clock, \
                patch.object(net.net, "ip", return_value=json.dumps(self.links)):
            clock.return_value = 1
            read.return_value = flow
            self.assertEqual(net.udp_destination(53001, "246", cache)["port"], 443)
            read.return_value = ()
            clock.return_value = 70
            self.assertEqual(net.udp_destination(53001, "247", cache), {})
            self.assertTrue(net.udp_destination(53001, "246", cache)["idle"])
            clock.return_value = 122
            self.assertEqual(net.udp_destination(53001, "246", cache), {})
            read.return_value = flow
            self.assertTrue(net.udp_destination(53001, "246", cache))
            read.return_value = None
            self.assertEqual(net.udp_destination(53001, "246", cache), {})
            read.return_value = ()
            self.assertEqual(net.udp_destination(53001, "246", cache), {})

    def test_automatic_lease_lifecycle(self):
        def kernel(*args):
            return json.dumps(self.routes if "route" in args else self.links if "addr" in args else [])

        active = []

        def modify(entry, add):
            (active.append if add else active.remove)(entry)

        with TemporaryDirectory() as tmp, patch.object(net.net, "ip", kernel), \
                patch.object(net.net, "physical", lambda name: name == "lan"), \
                patch.object(net, "present", return_value=True):
            manager = net.Manager(1000, Path(tmp)/"state", modify)

            def apply(target):
                manager.handle({"action": "apply", "targets": [self.reply, target]})

            apply(self.gateway)
            self.assertIn("8.8.8.8/32", str(active))
            apply(dict(self.gateway, addresses=["1.1.1.1"], port=10443))
            self.assertNotIn("8.8.8.8/32", str(active))
            self.assertIn("1.1.1.1/32", str(active))
            apply(dict(kind="waiting"))
            self.assertEqual(active, self.plan([self.reply])[0])
            apply(self.gateway)
            self.assertEqual(active, self.plan([self.reply, self.gateway])[0])
